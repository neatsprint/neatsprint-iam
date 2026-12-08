"""Browser-mediated desktop sign-in (ADR-021).

The agent starts a link, the user approves it in the browser through the Next.js BFF, and the
agent exchanges the approved link for tokens with a PKCE verifier plus an Ed25519 device proof.
"""

from __future__ import annotations

import asyncio
import logging
import secrets
import time
from typing import Annotated, Any
from uuid import UUID

from fastapi import APIRouter, Depends, Query, Request
from fastapi.responses import JSONResponse
from neatsprint_lib.auth import Principal, get_principal
from neatsprint_lib.errors import ApiError

from neatsprint_iam.api.deps import TenantSessionDep
from neatsprint_iam.api.responses import envelope
from neatsprint_iam.api.schemas import (
    DeviceLinkApproveRequest,
    DeviceLinkPollRequest,
    DeviceLinkStartRequest,
)
from neatsprint_iam.db.models import Notification, User
from neatsprint_iam.services.audit import audit
from neatsprint_iam.services.device_link import (
    MAX_ATTEMPTS,
    check_start_budget,
    consume_nonce,
    create_link,
    decide,
    destroy,
    link_id_for_code,
    load_by_id,
    mark_consumed,
    read_decision,
    record_failure,
    release_consumed,
    verify_verifier,
)
from neatsprint_iam.services.device_proof import (
    CLOCK_SKEW_SECONDS,
    body_hash,
    canonical_message,
    parse_proof,
    verify_signature,
)
from neatsprint_iam.services.mailer import send_device_link_notice
from neatsprint_iam.services.session_tokens import start_session

router = APIRouter(prefix="/auth/device-link", tags=["auth"])
CurrentPrincipal = Annotated[Principal, Depends(get_principal)]

logger = logging.getLogger(__name__)

POLL_PATH = "/api/v1/auth/device-link/poll"
POLL_STEP_SECONDS = 0.5

_tasks: set[asyncio.Task[None]] = set()


def _redis(request: Request) -> Any:
    redis = getattr(request.app.state, "redis", None)
    if redis is None:
        raise ApiError(503, "device_link_unavailable", "Device sign-in is unavailable.")
    return redis


def _now_iso() -> str:
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())


async def _verify_proof(
    request: Request, record: Any, raw_body: bytes, redis: Any, settings: Any
) -> None:
    header = request.headers.get("x-device-proof")
    if not header:
        raise ApiError(401, "device_proof_required", "A device proof is required.")
    proof = parse_proof(header)
    if abs(int(time.time()) - proof.timestamp) > CLOCK_SKEW_SECONDS:
        raise ApiError(401, "device_proof_expired", "The device proof has expired.")
    expected = body_hash(raw_body)
    if not secrets.compare_digest(proof.body_sha256, expected):
        raise ApiError(401, "device_proof_invalid", "The device proof does not match the body.")
    message = canonical_message("POST", POLL_PATH, proof.timestamp, proof.nonce, expected)
    verify_signature(record.public_key, message, proof.signature)
    await consume_nonce(redis, record.link_id, proof.nonce, settings.device_link_nonce_ttl_seconds)


async def _count_failure(redis: Any, record: Any, settings: Any) -> int:
    attempts = await record_failure(redis, record.link_id, settings.device_link_ttl_seconds)
    if attempts >= MAX_ATTEMPTS:
        await destroy(redis, record)
    return attempts


@router.post(
    "/start",
    status_code=201,
    summary="Start a browser-mediated desktop sign-in",
)
async def start_link(
    payload: DeviceLinkStartRequest,
    request: Request,
    session: TenantSessionDep,
) -> JSONResponse:
    redis = _redis(request)
    settings = request.app.state.settings
    ip = request.client.host if request.client else None
    await check_start_budget(
        redis,
        ip,
        limit=settings.device_link_start_budget,
        ttl=settings.device_link_ttl_seconds,
    )
    record = await create_link(
        redis,
        device_name=payload.device_name,
        platform=payload.platform,
        public_key=payload.public_key,
        code_challenge=payload.code_challenge,
        agent_version=payload.agent_version,
        ip=ip,
        user_agent=request.headers.get("user-agent"),
        ttl=settings.device_link_ttl_seconds,
    )
    await audit(
        session,
        tenant_id=None,
        actor_id=None,
        action="auth.device_link_started",
        target_type="device_link",
        target_id=record.link_id,
        after={
            "device_name": record.device_name,
            "platform": record.platform,
            "public_key_fingerprint": record.public_key_fingerprint,
        },
        request=request,
    )
    await session.commit()

    base = settings.web_base_url.rstrip("/")
    return JSONResponse(
        envelope(
            request,
            {
                "link_id": record.link_id,
                "user_code": record.user_code,
                "verification_url": f"{base}/device",
                "verification_url_complete": f"{base}/device?code={record.user_code}",
                "public_key_fingerprint": record.public_key_fingerprint,
                "expires_in": record.expires_in,
                "interval": settings.device_link_poll_wait_seconds,
                "server_time": _now_iso(),
            },
        ),
        status_code=201,
    )


@router.get("/codes/{user_code}", summary="Inspect a pending desktop sign-in code")
async def inspect_code(
    user_code: str,
    _principal: CurrentPrincipal,
    request: Request,
) -> JSONResponse:
    redis = _redis(request)
    link_id = await link_id_for_code(redis, user_code)
    if link_id is None:
        raise ApiError(410, "device_link_expired", "This code has expired.")
    record = await load_by_id(redis, link_id)
    if record is None:
        raise ApiError(410, "device_link_expired", "This code has expired.")
    decision = await read_decision(redis, link_id)
    payload = record.public_payload()
    payload["status"] = decision[0] if decision else "PENDING"
    return JSONResponse(envelope(request, payload))


@router.post("/approve", summary="Approve or deny a desktop sign-in code")
async def approve_code(
    payload: DeviceLinkApproveRequest,
    principal: CurrentPrincipal,
    request: Request,
    session: TenantSessionDep,
) -> JSONResponse:
    redis = _redis(request)
    link_id = await link_id_for_code(redis, payload.user_code)
    if link_id is None:
        raise ApiError(410, "device_link_expired", "This code has expired.")
    record = await load_by_id(redis, link_id)
    if record is None:
        raise ApiError(410, "device_link_expired", "This code has expired.")

    user = await session.get(User, principal.user_id)
    if user is None or user.status != "ACTIVE":
        raise ApiError(401, "invalid_credentials", "This account is not active.")

    decision = "APPROVED" if payload.decision == "APPROVE" else "DENIED"
    await decide(
        redis,
        link_id,
        decision=decision,
        user_id=str(principal.user_id),
        tenant_id=str(principal.tenant_id),
        ttl=record.expires_in,
    )
    await audit(
        session,
        tenant_id=principal.tenant_id,
        actor_id=principal.user_id,
        action=(
            "auth.device_link_approved" if decision == "APPROVED" else "auth.device_link_denied"
        ),
        target_type="device_link",
        target_id=link_id,
        after={
            "device_name": record.device_name,
            "platform": record.platform,
            "public_key_fingerprint": record.public_key_fingerprint,
            "request_ip": record.request_ip,
        },
        request=request,
    )
    await session.commit()

    return JSONResponse(
        envelope(
            request,
            {
                "status": decision,
                "device_name": record.device_name,
                "expires_in": record.expires_in,
            },
        )
    )


@router.post("/poll", summary="Exchange an approved desktop sign-in code")
async def poll_link(
    payload: DeviceLinkPollRequest,
    request: Request,
    session: TenantSessionDep,
    wait: int = Query(default=0, ge=0, le=20),
) -> JSONResponse:
    redis = _redis(request)
    settings = request.app.state.settings
    raw_body = await request.body()

    record = await load_by_id(redis, str(payload.link_id))
    if record is None:
        raise ApiError(410, "device_link_expired", "This code has expired.")

    try:
        await _verify_proof(request, record, raw_body, redis, settings)
    except ApiError:
        attempts = await _count_failure(redis, record, settings)
        if attempts >= MAX_ATTEMPTS:
            raise ApiError(410, "device_link_expired", "This code has expired.") from None
        raise

    if not verify_verifier(payload.code_verifier, record.code_challenge):
        attempts = await _count_failure(redis, record, settings)
        if attempts >= MAX_ATTEMPTS:
            raise ApiError(410, "device_link_expired", "This code has expired.") from None
        raise ApiError(401, "device_link_invalid", "The sign-in request is not valid.")

    deadline = time.monotonic() + min(wait, settings.device_link_poll_wait_seconds)
    decision = await read_decision(redis, record.link_id)
    while decision is None and time.monotonic() < deadline:
        await asyncio.sleep(POLL_STEP_SECONDS)
        decision = await read_decision(redis, record.link_id)

    if decision is None:
        return JSONResponse(
            envelope(
                request,
                {
                    "status": "PENDING",
                    "expires_in": record.expires_in,
                    "interval": settings.device_link_poll_wait_seconds,
                    "server_time": _now_iso(),
                },
            ),
            status_code=202,
        )

    state, user_id, _tenant_id = decision
    if state == "DENIED":
        raise ApiError(403, "device_link_denied", "This sign-in request was denied.")

    if not await mark_consumed(redis, record.link_id):
        raise ApiError(410, "device_link_expired", "This code has expired.")

    try:
        user = await session.get(User, UUID(user_id))
        if user is None or user.status != "ACTIVE":
            raise ApiError(401, "invalid_credentials", "This account is not active.")
        tokens = await start_session(
            request,
            session,
            user,
            device_name=record.device_name,
            action="auth.device_link_exchange",
        )
        session.add(
            Notification(
                tenant_id=user.tenant_id,
                user_id=user.id,
                type="DEVICE_LINKED",
                title="New device signed in",
                body=(
                    f"{record.device_name} ({record.platform.title()}) was linked from "
                    f"{record.request_ip or 'an unknown address'}. If this was not you, "
                    "revoke the device and change your password."
                ),
            )
        )
        await session.commit()
    except Exception:
        await release_consumed(redis, record.link_id)
        raise

    try:
        await destroy(redis, record)
    except Exception:  # noqa: BLE001 - TTL cleans up; the exchange already succeeded
        logger.warning("device_link_cleanup_failed", exc_info=True)

    task = asyncio.create_task(
        send_device_link_notice(
            request.app.state.settings,
            to=user.email,
            device_name=record.device_name,
            ip=record.request_ip,
        )
    )
    _tasks.add(task)
    task.add_done_callback(_tasks.discard)

    return JSONResponse(envelope(request, tokens.model_dump(mode="json")))
