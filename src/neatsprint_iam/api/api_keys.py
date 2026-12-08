"""Tenant API keys: management plus the public token-exchange endpoint (P2-T14)."""

from __future__ import annotations

import logging
from datetime import UTC, datetime, timedelta
from typing import Annotated
from uuid import UUID

from fastapi import APIRouter, Depends, Header, Request, status
from fastapi.responses import JSONResponse, Response
from neatsprint_lib.auth import Principal, require_permission
from neatsprint_lib.errors import ApiError
from neatsprint_lib.ids import new_id
from sqlalchemy import select

from neatsprint_iam.api.deps import AdminSessionDep, TenantSessionDep
from neatsprint_iam.api.responses import envelope
from neatsprint_iam.api.schemas import (
    ApiKeyCreate,
    ApiKeyCreated,
    ApiKeyExchangeOut,
    ApiKeyOut,
)
from neatsprint_iam.db.models import ApiKey, User
from neatsprint_iam.security.tokens import create_access_token
from neatsprint_iam.services.api_keys import generate_key, hash_key, validate_scopes
from neatsprint_iam.services.audit import audit
from neatsprint_iam.settings import Settings

logger = logging.getLogger(__name__)

manage_router = APIRouter(prefix="/iam/api-keys", tags=["api-keys"])
exchange_router = APIRouter(prefix="/auth/api-key", tags=["api-keys"])

ManagePrincipal = Annotated[Principal, Depends(require_permission("core:apikey:manage"))]


def _status(key: ApiKey) -> str:
    if key.revoked_at is not None:
        return "REVOKED"
    if key.expires_at is not None and key.expires_at <= datetime.now(tz=UTC):
        return "EXPIRED"
    return "ACTIVE"


def _out(key: ApiKey) -> ApiKeyOut:
    return ApiKeyOut(
        id=key.id,
        name=key.name,
        prefix=key.prefix,
        scopes=list(key.scopes),
        owner_id=key.owner_id,
        created_at=key.created_at,
        last_used_at=key.last_used_at,
        expires_at=key.expires_at,
        revoked_at=key.revoked_at,
        status=_status(key),
    )


@manage_router.get("", summary="List tenant API keys")
async def list_api_keys(
    principal: ManagePrincipal, request: Request, session: TenantSessionDep
) -> JSONResponse:
    rows = (
        await session.execute(
            select(ApiKey)
            .where(ApiKey.tenant_id == principal.tenant_id)
            .order_by(ApiKey.created_at.desc())
        )
    ).scalars()
    return JSONResponse(
        envelope(request, [_out(row).model_dump(mode="json") for row in rows])
    )


@manage_router.post("", status_code=status.HTTP_201_CREATED, summary="Create an API key")
async def create_api_key(
    payload: ApiKeyCreate,
    principal: ManagePrincipal,
    request: Request,
    session: TenantSessionDep,
) -> JSONResponse:
    scopes = validate_scopes(payload.scopes, principal.permissions)
    raw, key_hash, prefix = generate_key()
    now = datetime.now(tz=UTC)
    key = ApiKey(
        id=new_id(),
        tenant_id=principal.tenant_id,
        owner_id=principal.user_id,
        name=payload.name.strip(),
        key_hash=key_hash,
        prefix=prefix,
        scopes=scopes,
        expires_at=(
            now + timedelta(days=payload.expires_in_days)
            if payload.expires_in_days
            else None
        ),
        created_by=principal.user_id,
    )
    session.add(key)
    await audit(
        session,
        tenant_id=principal.tenant_id,
        actor_id=principal.user_id,
        action="api_key.created",
        target_type="api_key",
        target_id=str(key.id),
        request=request,
        after={"name": key.name, "scopes": scopes},
    )
    await session.commit()
    created = ApiKeyCreated(**_out(key).model_dump(), key=raw)
    logger.info(
        "api_key_created",
        extra={"api_key_id": str(key.id), "tenant_id": str(key.tenant_id)},
    )
    return JSONResponse(
        envelope(request, created.model_dump(mode="json")),
        status_code=status.HTTP_201_CREATED,
    )


@manage_router.post(
    "/{key_id}/revoke",
    status_code=status.HTTP_204_NO_CONTENT,
    summary="Revoke an API key",
)
async def revoke_api_key(
    key_id: UUID,
    principal: ManagePrincipal,
    request: Request,
    session: TenantSessionDep,
) -> Response:
    key = await session.get(ApiKey, key_id)
    if key is None or key.tenant_id != principal.tenant_id:
        raise ApiError(404, "not_found", "API key not found.")
    if key.revoked_at is None:
        key.revoked_at = datetime.now(tz=UTC)
        key.updated_by = principal.user_id
        await audit(
            session,
            tenant_id=principal.tenant_id,
            actor_id=principal.user_id,
            action="api_key.revoked",
            target_type="api_key",
            target_id=str(key.id),
            request=request,
            after={"name": key.name},
        )
        await session.commit()
    return Response(status_code=status.HTTP_204_NO_CONTENT)


def _presented_key(request: Request, x_api_key: str | None) -> str:
    if x_api_key and x_api_key.strip():
        return x_api_key.strip()
    header = request.headers.get("Authorization", "")
    scheme, _, token = header.partition(" ")
    if scheme.lower() == "bearer" and token.strip().startswith("ns_live_"):
        return token.strip()
    raise ApiError(401, "unauthenticated", "An API key is required.")


@exchange_router.post("/exchange", summary="Exchange an API key for a short-lived token")
async def exchange_api_key(
    request: Request,
    session: AdminSessionDep,
    x_api_key: Annotated[str | None, Header(alias="X-API-Key")] = None,
) -> JSONResponse:
    settings: Settings = request.app.state.settings
    raw = _presented_key(request, x_api_key)
    row = (
        await session.execute(
            select(ApiKey, User)
            .join(User, User.id == ApiKey.owner_id)
            .where(ApiKey.key_hash == hash_key(raw))
        )
    ).first()
    key: ApiKey | None = row[0] if row else None
    owner: User | None = row[1] if row else None
    if (
        key is None
        or owner is None
        or key.revoked_at is not None
        or (key.expires_at is not None and key.expires_at <= datetime.now(tz=UTC))
        or owner.status != "ACTIVE"
        or owner.deleted_at is not None
    ):
        raise ApiError(401, "invalid_api_key", "That API key is not valid.")

    key.last_used_at = datetime.now(tz=UTC)
    await session.commit()
    token, expires_in = create_access_token(
        private_key=request.app.state.private_key,
        kid=request.app.state.jwt_kid,
        issuer=settings.jwt_issuer,
        audience=settings.jwt_audience,
        user_id=key.owner_id,
        tenant_id=key.tenant_id,
        session_id=key.id,
        roles=["API_KEY"],
        permissions=list(key.scopes),
        minutes=settings.api_key_token_minutes,
    )
    payload = ApiKeyExchangeOut(
        access_token=token,
        expires_in=expires_in,
        scopes=list(key.scopes),
        tenant_id=key.tenant_id,
    )
    return JSONResponse(
        envelope(request, payload.model_dump(mode="json")),
        headers={"Cache-Control": "no-store"},
    )
