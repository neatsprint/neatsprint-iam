"""Notification preferences for the signed-in user (P2-T17)."""

from __future__ import annotations

from datetime import UTC, datetime
from typing import Annotated

from fastapi import APIRouter, Depends, Request
from fastapi.responses import JSONResponse
from neatsprint_lib.auth import Principal, get_principal
from neatsprint_lib.errors import ApiError
from sqlalchemy import select

from neatsprint_iam.api.deps import TenantSessionDep
from neatsprint_iam.api.responses import envelope
from neatsprint_iam.api.schemas import (
    NotificationPreferenceOut,
    NotificationPreferenceUpdate,
)
from neatsprint_iam.db.models import NotificationPreference
from neatsprint_iam.services.notification_preferences import (
    NOTIFICATION_TYPES,
    effective,
)

router = APIRouter(prefix="/iam/me/notification-preferences", tags=["notifications"])

CurrentPrincipal = Annotated[Principal, Depends(get_principal)]


async def _rows(
    principal: Principal, session: TenantSessionDep
) -> list[NotificationPreference]:
    return list(
        (
            await session.execute(
                select(NotificationPreference).where(
                    NotificationPreference.tenant_id == principal.tenant_id,
                    NotificationPreference.user_id == principal.user_id,
                )
            )
        ).scalars()
    )


@router.get("", summary="My notification preferences")
async def get_preferences(
    principal: CurrentPrincipal, request: Request, session: TenantSessionDep
) -> JSONResponse:
    rows = await _rows(principal, session)
    return JSONResponse(
        envelope(
            request,
            [
                NotificationPreferenceOut.model_validate(item).model_dump(mode="json")
                for item in effective(rows)
            ],
        )
    )


@router.put("/{type_code}", summary="Update one notification type")
async def update_preference(
    type_code: str,
    payload: NotificationPreferenceUpdate,
    principal: CurrentPrincipal,
    request: Request,
    session: TenantSessionDep,
) -> JSONResponse:
    if type_code not in NOTIFICATION_TYPES:
        raise ApiError(422, "validation_failed", "Unknown notification type.")
    row = await session.get(
        NotificationPreference, {"user_id": principal.user_id, "type": type_code}
    )
    if row is None:
        row = NotificationPreference(
            tenant_id=principal.tenant_id,
            user_id=principal.user_id,
            type=type_code,
            in_app=payload.in_app,
            email=payload.email,
        )
        session.add(row)
    else:
        row.in_app = payload.in_app
        row.email = payload.email
        row.updated_at = datetime.now(tz=UTC)
    await session.commit()
    definition = NOTIFICATION_TYPES[type_code]
    updated = NotificationPreferenceOut(
        type=definition.code,
        label=definition.label,
        description=definition.description,
        in_app=payload.in_app,
        email=payload.email,
    )
    return JSONResponse(envelope(request, updated.model_dump(mode="json")))
