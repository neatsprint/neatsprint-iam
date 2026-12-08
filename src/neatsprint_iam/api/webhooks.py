"""Tenant outbound webhook management (P2-T14, ADR-029)."""

from __future__ import annotations

import secrets
from datetime import UTC, datetime
from typing import Annotated
from uuid import UUID

from fastapi import APIRouter, Depends, Query, Request, status
from fastapi.responses import JSONResponse, Response
from neatsprint_lib.auth import Principal, require_permission
from neatsprint_lib.errors import ApiError
from neatsprint_lib.ids import new_id
from sqlalchemy import select

from neatsprint_iam.api.deps import TenantSessionDep
from neatsprint_iam.api.responses import envelope
from neatsprint_iam.api.schemas import (
    WebhookCreate,
    WebhookCreated,
    WebhookDeliveryOut,
    WebhookOut,
    WebhookUpdate,
)
from neatsprint_iam.db.models import WebhookDelivery, WebhookEndpoint
from neatsprint_iam.services.audit import audit
from neatsprint_iam.services.integrations_crypto import seal_secret
from neatsprint_iam.services.webhooks import (
    WEBHOOK_EVENTS,
    validate_event_types,
    validate_url,
)
from neatsprint_iam.settings import Settings

router = APIRouter(prefix="/iam/webhooks", tags=["webhooks"])

ManagePrincipal = Annotated[Principal, Depends(require_permission("core:webhook:manage"))]


def _out(
    endpoint: WebhookEndpoint,
    last_at: datetime | None = None,
    last_status: str | None = None,
) -> WebhookOut:
    return WebhookOut(
        id=endpoint.id,
        name=endpoint.name,
        url=endpoint.url,
        description=endpoint.description,
        event_types=list(endpoint.event_types),
        active=endpoint.active,
        created_at=endpoint.created_at,
        last_delivery_at=last_at,
        last_delivery_status=last_status,
    )


def _delivery_out(delivery: WebhookDelivery) -> WebhookDeliveryOut:
    return WebhookDeliveryOut(
        id=delivery.id,
        event_id=delivery.event_id,
        event_type=delivery.event_type,
        status=delivery.status,
        attempts=delivery.attempts,
        response_status=delivery.response_status,
        last_error=delivery.last_error,
        next_attempt_at=delivery.next_attempt_at,
        delivered_at=delivery.delivered_at,
        created_at=delivery.created_at,
    )


async def _endpoint(
    session: TenantSessionDep, tenant_id: UUID, webhook_id: UUID
) -> WebhookEndpoint:
    endpoint = await session.get(WebhookEndpoint, webhook_id)
    if endpoint is None or endpoint.tenant_id != tenant_id:
        raise ApiError(404, "not_found", "Webhook not found.")
    return endpoint


@router.get("/event-types", summary="Events a webhook can subscribe to")
async def list_event_types(principal: ManagePrincipal, request: Request) -> JSONResponse:
    return JSONResponse(
        envelope(
            request,
            [{"type": key, "description": value} for key, value in WEBHOOK_EVENTS.items()],
        )
    )


@router.get("", summary="List webhook endpoints")
async def list_webhooks(
    principal: ManagePrincipal, request: Request, session: TenantSessionDep
) -> JSONResponse:
    endpoints = list(
        (
            await session.execute(
                select(WebhookEndpoint)
                .where(WebhookEndpoint.tenant_id == principal.tenant_id)
                .order_by(WebhookEndpoint.created_at)
            )
        ).scalars()
    )
    latest: dict[UUID, WebhookDelivery] = {}
    if endpoints:
        rows = (
            await session.execute(
                select(WebhookDelivery)
                .where(WebhookDelivery.tenant_id == principal.tenant_id)
                .order_by(WebhookDelivery.created_at.desc())
                .limit(500)
            )
        ).scalars()
        for delivery in rows:
            latest.setdefault(delivery.endpoint_id, delivery)
    payload = [
        _out(
            endpoint,
            latest[endpoint.id].created_at if endpoint.id in latest else None,
            latest[endpoint.id].status if endpoint.id in latest else None,
        ).model_dump(mode="json")
        for endpoint in endpoints
    ]
    return JSONResponse(envelope(request, payload))


@router.post("", status_code=status.HTTP_201_CREATED, summary="Create a webhook endpoint")
async def create_webhook(
    payload: WebhookCreate,
    principal: ManagePrincipal,
    request: Request,
    session: TenantSessionDep,
) -> JSONResponse:
    settings: Settings = request.app.state.settings
    url = validate_url(payload.url)
    events = validate_event_types(payload.event_types)
    secret = secrets.token_urlsafe(32)
    ciphertext, nonce = seal_secret(secret, settings.integration_encryption_key)
    endpoint = WebhookEndpoint(
        id=new_id(),
        tenant_id=principal.tenant_id,
        name=payload.name.strip(),
        url=url,
        description=payload.description,
        event_types=events,
        secret_ciphertext=ciphertext,
        secret_nonce=nonce,
        active=payload.active,
        created_by=principal.user_id,
    )
    session.add(endpoint)
    await audit(
        session,
        tenant_id=principal.tenant_id,
        actor_id=principal.user_id,
        action="webhook.created",
        target_type="webhook",
        target_id=str(endpoint.id),
        request=request,
        after={"name": endpoint.name, "url": url, "event_types": events},
    )
    await session.commit()
    created = WebhookCreated(**_out(endpoint).model_dump(), secret=secret)
    return JSONResponse(
        envelope(request, created.model_dump(mode="json")),
        status_code=status.HTTP_201_CREATED,
    )


@router.patch("/{webhook_id}", summary="Update a webhook endpoint")
async def update_webhook(
    webhook_id: UUID,
    payload: WebhookUpdate,
    principal: ManagePrincipal,
    request: Request,
    session: TenantSessionDep,
) -> JSONResponse:
    endpoint = await _endpoint(session, principal.tenant_id, webhook_id)
    fields = payload.model_dump(exclude_unset=True)
    if "url" in fields and fields["url"] is not None:
        fields["url"] = validate_url(str(fields["url"]))
    if "event_types" in fields and fields["event_types"] is not None:
        fields["event_types"] = validate_event_types(list(fields["event_types"]))
    if "name" in fields and fields["name"] is not None:
        fields["name"] = str(fields["name"]).strip()
    for key, value in fields.items():
        setattr(endpoint, key, value)
    endpoint.updated_by = principal.user_id
    await audit(
        session,
        tenant_id=principal.tenant_id,
        actor_id=principal.user_id,
        action="webhook.updated",
        target_type="webhook",
        target_id=str(endpoint.id),
        request=request,
        after={"fields": sorted(fields)},
    )
    await session.commit()
    return JSONResponse(envelope(request, _out(endpoint).model_dump(mode="json")))


@router.delete(
    "/{webhook_id}",
    status_code=status.HTTP_204_NO_CONTENT,
    summary="Delete a webhook endpoint",
)
async def delete_webhook(
    webhook_id: UUID,
    principal: ManagePrincipal,
    request: Request,
    session: TenantSessionDep,
) -> Response:
    endpoint = await _endpoint(session, principal.tenant_id, webhook_id)
    await audit(
        session,
        tenant_id=principal.tenant_id,
        actor_id=principal.user_id,
        action="webhook.deleted",
        target_type="webhook",
        target_id=str(endpoint.id),
        request=request,
        after={"name": endpoint.name, "url": endpoint.url},
    )
    await session.delete(endpoint)
    await session.commit()
    return Response(status_code=status.HTTP_204_NO_CONTENT)


@router.post(
    "/{webhook_id}/test",
    status_code=status.HTTP_202_ACCEPTED,
    summary="Queue a test delivery",
)
async def test_webhook(
    webhook_id: UUID,
    principal: ManagePrincipal,
    request: Request,
    session: TenantSessionDep,
) -> JSONResponse:
    endpoint = await _endpoint(session, principal.tenant_id, webhook_id)
    now = datetime.now(tz=UTC)
    delivery = WebhookDelivery(
        id=new_id(),
        tenant_id=principal.tenant_id,
        endpoint_id=endpoint.id,
        event_id=new_id(),
        event_type="webhook.test",
        payload={
            "id": str(new_id()),
            "type": "webhook.test",
            "occurred_at": now.isoformat(),
            "tenant_id": str(principal.tenant_id),
            "data": {"message": "This is a test delivery from NeatSprint."},
        },
        status="PENDING",
        attempts=0,
        next_attempt_at=now,
        created_by=principal.user_id,
    )
    session.add(delivery)
    await session.commit()
    return JSONResponse(
        envelope(request, _delivery_out(delivery).model_dump(mode="json")),
        status_code=status.HTTP_202_ACCEPTED,
    )


@router.get("/{webhook_id}/deliveries", summary="Recent deliveries for an endpoint")
async def list_deliveries(
    webhook_id: UUID,
    principal: ManagePrincipal,
    request: Request,
    session: TenantSessionDep,
    limit: int = Query(default=50, ge=1, le=200),
) -> JSONResponse:
    await _endpoint(session, principal.tenant_id, webhook_id)
    rows = (
        await session.execute(
            select(WebhookDelivery)
            .where(
                WebhookDelivery.tenant_id == principal.tenant_id,
                WebhookDelivery.endpoint_id == webhook_id,
            )
            .order_by(WebhookDelivery.created_at.desc())
            .limit(limit)
        )
    ).scalars()
    return JSONResponse(
        envelope(request, [_delivery_out(row).model_dump(mode="json") for row in rows])
    )
