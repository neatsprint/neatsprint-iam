"""Push-token registry for the signed-in user (P2-T07).

The registry is the delivery address book for mobile/web push. Actual provider calls
(FCM/APNs) arrive with the mobile clients; until then the tokens are stored, refreshed
on re-registration and listed without ever exposing the bearer value.
"""

from __future__ import annotations

from datetime import UTC, datetime
from typing import Annotated
from uuid import UUID

from fastapi import APIRouter, Depends, Request, Response, status
from fastapi.responses import JSONResponse
from neatsprint_lib.auth import Principal, get_principal
from neatsprint_lib.errors import ApiError
from neatsprint_lib.ids import new_id
from sqlalchemy import select

from neatsprint_iam.api.deps import TenantSessionDep
from neatsprint_iam.api.responses import envelope
from neatsprint_iam.api.schemas import PushTokenOut, PushTokenRegister
from neatsprint_iam.db.models import PushToken

router = APIRouter(prefix="/iam/me/push-tokens", tags=["notifications"])

CurrentPrincipal = Annotated[Principal, Depends(get_principal)]


def _out(row: PushToken) -> PushTokenOut:
    return PushTokenOut(
        id=row.id,
        provider=row.provider,
        platform=row.platform,
        device_name=row.device_name,
        last_seen_at=row.last_seen_at,
        created_at=row.created_at,
    )


@router.get("", summary="List my push tokens")
async def list_push_tokens(
    principal: CurrentPrincipal, request: Request, session: TenantSessionDep
) -> JSONResponse:
    rows = (
        await session.execute(
            select(PushToken)
            .where(
                PushToken.tenant_id == principal.tenant_id,
                PushToken.user_id == principal.user_id,
            )
            .order_by(PushToken.last_seen_at.desc())
        )
    ).scalars()
    return JSONResponse(
        envelope(request, [_out(row).model_dump(mode="json") for row in rows])
    )


@router.post("", summary="Register or refresh a push token")
async def register_push_token(
    payload: PushTokenRegister,
    principal: CurrentPrincipal,
    request: Request,
    session: TenantSessionDep,
) -> JSONResponse:
    now = datetime.now(tz=UTC)
    row = (
        await session.execute(
            select(PushToken).where(
                PushToken.user_id == principal.user_id,
                PushToken.token == payload.token,
            )
        )
    ).scalar_one_or_none()
    if row is None:
        row = PushToken(
            id=new_id(),
            tenant_id=principal.tenant_id,
            user_id=principal.user_id,
            token=payload.token,
            provider=payload.provider,
            platform=payload.platform,
            device_name=payload.device_name,
            last_seen_at=now,
        )
        session.add(row)
    else:
        row.provider = payload.provider
        row.platform = payload.platform
        row.device_name = payload.device_name
        row.last_seen_at = now
    await session.commit()
    return JSONResponse(envelope(request, _out(row).model_dump(mode="json")))


@router.delete(
    "/{token_id}",
    status_code=status.HTTP_204_NO_CONTENT,
    summary="Remove one of my push tokens",
)
async def delete_push_token(
    token_id: UUID,
    principal: CurrentPrincipal,
    request: Request,
    session: TenantSessionDep,
) -> Response:
    row = await session.get(PushToken, token_id)
    if (
        row is None
        or row.tenant_id != principal.tenant_id
        or row.user_id != principal.user_id
    ):
        raise ApiError(404, "not_found", "Push token not found.")
    await session.delete(row)
    await session.commit()
    return Response(status_code=status.HTTP_204_NO_CONTENT)
