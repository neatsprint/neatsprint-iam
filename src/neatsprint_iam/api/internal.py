from __future__ import annotations

import secrets
from typing import Annotated, Any
from uuid import UUID

from fastapi import APIRouter, Depends, Header, Request, Response
from fastapi.responses import JSONResponse
from neatsprint_lib.errors import ApiError
from neatsprint_lib.events import enqueue
from pydantic import BaseModel, Field
from sqlalchemy import delete, func, select, update

from neatsprint_iam.api.deps import AdminSessionDep, require_bootstrap
from neatsprint_iam.api.responses import envelope
from neatsprint_iam.api.schemas import BootstrapUserRequest, UserLookupRequest
from neatsprint_iam.db.models import RefreshToken, Role, Session, User, UserCredential, UserRole
from neatsprint_iam.security.passwords import hash_password
from neatsprint_iam.services.accounts import (
    ensure_system_roles,
    get_user_by_email,
    normalise_email,
    set_user_roles,
)
from neatsprint_iam.services.audit import audit
from neatsprint_iam.services.device_proof import enforce_device_proof
from neatsprint_iam.services.limits import enforce_user_seat_limit

router = APIRouter(prefix="/internal", tags=["internal"])

BootstrapDep = Annotated[None, Depends(require_bootstrap)]


async def require_service(
    request: Request,
    x_service_token: Annotated[str | None, Header()] = None,
) -> None:
    """Service-to-service guard (``X-Service-Token``).

    Lifecycle orchestration calls here from Core over the internal network. The operator bootstrap
    token is a different credential and is not accepted on this route.
    """

    settings = request.app.state.settings
    expected = settings.service_token or settings.bootstrap_token
    if not expected or not x_service_token or not secrets.compare_digest(
        x_service_token, expected
    ):
        raise ApiError(403, "permission_denied", "Invalid service token.")


ServiceDep = Annotated[None, Depends(require_service)]


class InternalAuditCreate(BaseModel):
    """Audit record appended by another service for a policy decision (ADR-049)."""

    actor_id: UUID | None = None
    action: str = Field(min_length=1, max_length=64)
    target_type: str | None = Field(default=None, max_length=32)
    target_id: str | None = Field(default=None, max_length=64)
    before: dict[str, Any] | None = None
    after: dict[str, Any] | None = None
    source_request_id: str | None = Field(default=None, max_length=64)


def _bearer(request: Request) -> str:
    header = request.headers.get("Authorization", "")
    scheme, _, token = header.partition(" ")
    if scheme.lower() != "bearer" or not token.strip():
        raise ApiError(401, "unauthenticated", "A bearer access token is required.")
    return token.strip()


@router.post(
    "/tenants/{tenant_id}/audit",
    status_code=201,
    summary="Append a tenant audit record (internal)",
)
async def internal_append_audit(
    tenant_id: str,
    payload: InternalAuditCreate,
    _: ServiceDep,
    request: Request,
    session: AdminSessionDep,
) -> JSONResponse:
    """Service-to-service audit write (Monitoring/Worklog agent policy decisions)."""

    try:
        parsed = UUID(tenant_id)
    except ValueError as exc:
        raise ApiError(422, "validation_failed", "Invalid tenant id.") from exc
    row = await audit(
        session,
        tenant_id=parsed,
        actor_id=payload.actor_id,
        action=payload.action,
        target_type=payload.target_type,
        target_id=payload.target_id,
        before=payload.before,
        after=payload.after,
        request_id=payload.source_request_id,
    )
    await session.commit()
    return JSONResponse(
        envelope(request, {"id": str(row.id), "action": row.action}),
        status_code=201,
    )


@router.get("/auth/verify", summary="ForwardAuth verification endpoint")
async def verify(request: Request) -> Response:
    verifier = request.app.state.token_verifier
    principal = await verifier.verify(_bearer(request))
    await enforce_device_proof(request, principal)
    return Response(
        status_code=200,
        headers={
            "X-User-ID": str(principal.user_id),
            "X-Tenant-ID": str(principal.tenant_id),
            "X-Roles": ",".join(principal.roles),
            "X-Permissions": " ".join(sorted(principal.permissions)),
        },
    )


@router.post("/tenants/{tenant_id}/bootstrap", summary="Create system roles for a tenant")
async def bootstrap_tenant(
    tenant_id: str, _: BootstrapDep, request: Request, session: AdminSessionDep
) -> JSONResponse:
    from uuid import UUID

    try:
        parsed = UUID(tenant_id)
    except ValueError as exc:
        raise ApiError(422, "validation_failed", "Invalid tenant id.") from exc
    roles = await ensure_system_roles(session, parsed)
    return JSONResponse(
        envelope(request, [{"id": str(role.id), "code": role.code} for role in roles])
    )


@router.post("/users/bootstrap", summary="Create or update a seed user")
async def bootstrap_user(
    payload: BootstrapUserRequest,
    _: BootstrapDep,
    request: Request,
    session: AdminSessionDep,
) -> JSONResponse:
    email = normalise_email(str(payload.email))
    existing = await get_user_by_email(session, email)

    role_rows = (
        await session.execute(
            select(Role).where(
                Role.tenant_id == payload.tenant_id, Role.code.in_(payload.role_codes)
            )
        )
    ).scalars()
    roles = list(role_rows)
    if len(roles) != len(set(payload.role_codes)):
        raise ApiError(422, "invalid_role", "Unknown role code for this tenant.")

    if existing is not None:
        if existing.tenant_id != payload.tenant_id:
            raise ApiError(409, "email_unavailable", "That email address cannot be used.")
        user = existing
        user.full_name = payload.full_name
        user.status = "ACTIVE"
        credential = await session.get(UserCredential, user.id)
        if credential is None:
            session.add(
                UserCredential(user_id=user.id, password_hash=hash_password(payload.password))
            )
        else:
            credential.password_hash = hash_password(payload.password)
    else:
        from neatsprint_lib.ids import new_id

        await enforce_user_seat_limit(session, request, payload.tenant_id)
        user = User(
            id=new_id(),
            tenant_id=payload.tenant_id,
            email=email,
            full_name=payload.full_name,
            status="ACTIVE",
        )
        session.add(user)
        await session.flush()
        session.add(
            UserCredential(user_id=user.id, password_hash=hash_password(payload.password))
        )

    await set_user_roles(
        session,
        user_id=user.id,
        tenant_id=payload.tenant_id,
        role_ids=[role.id for role in roles],
        assigned_by=None,
    )
    enqueue(
        session,
        event_type="user.created",
        tenant_id=payload.tenant_id,
        actor_id=user.id,
        payload={"user_id": str(user.id), "email": user.email, "source": "bootstrap"},
    )
    await session.commit()

    return JSONResponse(
        envelope(
            request,
            {
                "user_id": str(user.id),
                "tenant_id": str(user.tenant_id),
                "email": user.email,
                "roles": sorted(role.code for role in roles),
            },
        )
    )


@router.post("/users/lookup", summary="Batch user summaries for internal callers")
async def lookup_users(
    payload: UserLookupRequest,
    _: BootstrapDep,
    request: Request,
    session: AdminSessionDep,
) -> JSONResponse:
    rows = list(
        (
            await session.execute(
                select(User).where(
                    User.tenant_id == payload.tenant_id,
                    User.id.in_(payload.user_ids),
                    User.deleted_at.is_(None),
                )
            )
        ).scalars()
    )
    roles_by_user: dict[UUID, list[str]] = {}
    if rows:
        role_rows = (
            await session.execute(
                select(UserRole.user_id, Role.code)
                .join(Role, Role.id == UserRole.role_id)
                .where(
                    Role.tenant_id == payload.tenant_id,
                    UserRole.user_id.in_([user.id for user in rows]),
                )
            )
        ).all()
        for user_id, code in role_rows:
            roles_by_user.setdefault(user_id, []).append(str(code))
    return JSONResponse(
        envelope(
            request,
            [
                {
                    "id": str(user.id),
                    "email": user.email,
                    "full_name": user.full_name,
                    "status": user.status,
                    "roles": sorted(roles_by_user.get(user.id, [])),
                }
                for user in rows
            ],
        )
    )

@router.delete(
    "/tenants/{tenant_id}/sessions",
    summary="Revoke every session in a tenant (suspension)",
)
async def revoke_tenant_sessions(
    tenant_id: str, _: ServiceDep, request: Request, session: AdminSessionDep
) -> JSONResponse:
    try:
        parsed = UUID(tenant_id)
    except ValueError as exc:
        raise ApiError(422, "validation_failed", "Invalid tenant id.") from exc
    result = await session.execute(
        update(Session)
        .where(Session.tenant_id == parsed, Session.revoked_at.is_(None))
        .values(revoked_at=func.now(), revoke_reason="tenant_suspended")
    )
    sessions = select(Session.id).where(Session.tenant_id == parsed)
    await session.execute(
        delete(RefreshToken).where(RefreshToken.session_id.in_(sessions))
    )
    await session.commit()
    return JSONResponse(
        envelope(
            request, {"sessions_revoked": int(getattr(result, "rowcount", 0) or 0)}
        )
    )
