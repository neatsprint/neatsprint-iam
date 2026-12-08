"""Outbound webhook subscriptions, fan-out and delivery (P2-T14, ADR-029).

A tenant registers endpoints (URL + event types). The IAM event consumer records one
`webhook_deliveries` row per matching endpoint and the delivery worker POSTs the event
with an HMAC-SHA256 signature, retrying with exponential backoff.
"""

from __future__ import annotations

import asyncio
import hashlib
import hmac
import ipaddress
import json
import logging
import socket
from datetime import UTC, datetime, timedelta
from typing import Any
from urllib.parse import urlparse
from uuid import UUID

import httpx
from neatsprint_lib.errors import ApiError
from neatsprint_lib.ids import new_id
from sqlalchemy import select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from neatsprint_iam.db.models import WebhookDelivery, WebhookEndpoint
from neatsprint_iam.services.integrations_crypto import unseal_secret
from neatsprint_iam.settings import Settings

logger = logging.getLogger(__name__)

SIGNATURE_HEADER = "X-NeatSprint-Signature"
EVENT_HEADER = "X-NeatSprint-Event"
DELIVERY_HEADER = "X-NeatSprint-Delivery"
MAX_ATTEMPTS = 5
RETRY_DELAYS_SECONDS = (30, 120, 600, 3600, 21600)
BATCH_SIZE = 20
REQUEST_TIMEOUT_SECONDS = 10
ALLOWED_SCHEMES = ("http", "https")

WEBHOOK_EVENTS: dict[str, str] = {
    "item.created": "A backlog item was created",
    "item.updated": "A backlog item was edited",
    "item.transitioned": "A backlog item changed status",
    "item.assigned": "A backlog item was assigned",
    "item.deleted": "A backlog item was deleted",
    "sprint.started": "A sprint started",
    "sprint.completed": "A sprint was completed",
    "time_entry.recorded": "A time entry was recorded",
    "work.session_started": "A work session started",
    "work.session_stopped": "A work session stopped",
    "screenshot.deleted": "A screenshot was deleted by its owner",
}


def validate_url(url: str) -> str:
    value = url.strip()
    parsed = urlparse(value)
    if parsed.scheme not in ALLOWED_SCHEMES or not parsed.hostname:
        raise ApiError(
            422, "validation_failed", "Use an absolute http:// or https:// URL."
        )
    if parsed.username or parsed.password:
        raise ApiError(422, "validation_failed", "Credentials in the URL are not allowed.")
    if len(value) > 1024:
        raise ApiError(422, "validation_failed", "That URL is too long.")
    return value


def validate_event_types(requested: list[str]) -> list[str]:
    events = sorted({event.strip() for event in requested if event.strip()})
    if not events:
        raise ApiError(422, "validation_failed", "Choose at least one event.")
    unknown = [event for event in events if event not in WEBHOOK_EVENTS]
    if unknown:
        raise ApiError(
            422, "validation_failed", f"Unknown events: {', '.join(unknown)}."
        )
    return events


def signature(secret: str, body: bytes) -> str:
    return hmac.new(secret.encode(), body, hashlib.sha256).hexdigest()


def backoff_seconds(attempts: int) -> int:
    index = max(0, min(attempts - 1, len(RETRY_DELAYS_SECONDS) - 1))
    return RETRY_DELAYS_SECONDS[index]


def is_blocked_address(value: str) -> bool:
    try:
        address = ipaddress.ip_address(value)
    except ValueError:
        return True
    return (
        address.is_private
        or address.is_loopback
        or address.is_link_local
        or address.is_multicast
        or address.is_reserved
        or address.is_unspecified
    )


async def ensure_safe_destination(url: str, *, allow_private: bool) -> None:
    """Reject non-public destinations unless the deployment explicitly allows them."""
    if allow_private:
        return
    parsed = urlparse(url)
    if parsed.scheme not in ALLOWED_SCHEMES or not parsed.hostname:
        raise ValueError("Only http:// and https:// URLs are supported.")
    port = parsed.port or (443 if parsed.scheme == "https" else 80)
    try:
        infos = await asyncio.to_thread(
            socket.getaddrinfo, parsed.hostname, port, type=socket.SOCK_STREAM
        )
    except OSError as exc:
        raise ValueError("The webhook host could not be resolved.") from exc
    if not infos:
        raise ValueError("The webhook host could not be resolved.")
    for info in infos:
        if is_blocked_address(str(info[4][0])):
            raise ValueError("The webhook host resolves to a private address.")


def build_event_payload(fields: dict[str, Any]) -> dict[str, Any]:
    try:
        data = json.loads(fields.get("data") or "{}")
    except (TypeError, ValueError):
        data = {}
    return {
        "id": fields.get("event_id"),
        "type": fields.get("event_type"),
        "occurred_at": fields.get("occurred_at"),
        "tenant_id": fields.get("tenant_id"),
        "aggregate_id": fields.get("aggregate_id"),
        "actor_id": fields.get("actor_id"),
        "version": fields.get("event_version"),
        "data": data,
    }


def _uuid(value: object) -> UUID | None:
    try:
        return UUID(str(value))
    except (TypeError, ValueError):
        return None


async def fanout_deliveries(session: AsyncSession, fields: dict[str, Any]) -> int:
    """Record a PENDING delivery per active endpoint subscribed to the event."""
    event_type = str(fields.get("event_type") or "")
    event_id = _uuid(fields.get("event_id"))
    tenant_id = _uuid(fields.get("tenant_id"))
    if not event_type or event_id is None or tenant_id is None:
        return 0
    endpoints = (
        await session.execute(
            select(WebhookEndpoint).where(
                WebhookEndpoint.tenant_id == tenant_id,
                WebhookEndpoint.active.is_(True),
                WebhookEndpoint.event_types.contains([event_type]),
            )
        )
    ).scalars()
    payload = build_event_payload(fields)
    created = 0
    for endpoint in endpoints:
        try:
            async with session.begin_nested():
                session.add(
                    WebhookDelivery(
                        id=new_id(),
                        tenant_id=tenant_id,
                        endpoint_id=endpoint.id,
                        event_id=event_id,
                        event_type=event_type,
                        payload=payload,
                        status="PENDING",
                        attempts=0,
                        next_attempt_at=datetime.now(tz=UTC),
                    )
                )
            created += 1
        except IntegrityError:
            # The unique (endpoint_id, event_id) key means it was already fanned out.
            continue
    if created:
        await session.commit()
    return created


async def deliver_due(
    session: AsyncSession, settings: Settings, client: httpx.AsyncClient
) -> int:
    now = datetime.now(tz=UTC)
    rows = (
        await session.execute(
            select(WebhookDelivery, WebhookEndpoint)
            .join(WebhookEndpoint, WebhookEndpoint.id == WebhookDelivery.endpoint_id)
            .where(
                WebhookDelivery.status == "PENDING",
                WebhookDelivery.next_attempt_at <= now,
                WebhookEndpoint.active.is_(True),
            )
            .order_by(WebhookDelivery.next_attempt_at)
            .limit(BATCH_SIZE)
            .with_for_update(skip_locked=True)
        )
    ).all()
    delivered = 0
    for delivery, endpoint in rows:
        await _deliver_one(session, settings, client, delivery, endpoint)
        delivered += 1
    if delivered:
        await session.commit()
    return delivered


async def _deliver_one(
    session: AsyncSession,
    settings: Settings,
    client: httpx.AsyncClient,
    delivery: WebhookDelivery,
    endpoint: WebhookEndpoint,
) -> None:
    try:
        secret = unseal_secret(
            endpoint.secret_ciphertext,
            endpoint.secret_nonce,
            settings.integration_encryption_key,
        )
    except ApiError as exc:
        _fail(delivery, str(exc.detail))
        return
    body = json.dumps(
        delivery.payload, separators=(",", ":"), ensure_ascii=False
    ).encode()
    headers = {
        "Content-Type": "application/json",
        "User-Agent": "NeatSprint-Webhooks/1.0",
        EVENT_HEADER: delivery.event_type,
        DELIVERY_HEADER: str(delivery.id),
        SIGNATURE_HEADER: f"sha256={signature(secret, body)}",
    }
    try:
        await ensure_safe_destination(
            endpoint.url, allow_private=settings.webhook_allow_private_hosts
        )
        response = await client.post(
            endpoint.url, content=body, headers=headers, timeout=REQUEST_TIMEOUT_SECONDS
        )
    except (ValueError, httpx.HTTPError) as exc:
        _fail(delivery, str(exc))
        logger.warning(
            "webhook_delivery_failed",
            extra={"delivery_id": str(delivery.id), "error": str(exc)[:200]},
        )
        return
    delivery.response_status = response.status_code
    if 200 <= response.status_code < 300:
        delivery.status = "DELIVERED"
        delivery.delivered_at = datetime.now(tz=UTC)
        delivery.last_error = None
        return
    _fail(delivery, f"HTTP {response.status_code}: {response.text[:180]}")


def _fail(delivery: WebhookDelivery, message: str) -> None:
    delivery.attempts = delivery.attempts + 1
    delivery.last_error = message[:500]
    if delivery.attempts >= MAX_ATTEMPTS:
        delivery.status = "FAILED"
        return
    delivery.next_attempt_at = datetime.now(tz=UTC) + timedelta(
        seconds=backoff_seconds(delivery.attempts)
    )


async def run_worker(
    session_factory: async_sessionmaker[AsyncSession],
    stop: asyncio.Event,
    *,
    settings: Settings,
) -> None:
    async with httpx.AsyncClient() as client:
        while not stop.is_set():
            try:
                async with session_factory() as session:
                    handled = await deliver_due(session, settings, client)
            except asyncio.CancelledError:
                raise
            except Exception:  # noqa: BLE001 - the worker must survive transient failures
                logger.exception("webhook_worker_error")
                handled = 0
            if handled:
                continue
            try:
                await asyncio.wait_for(
                    stop.wait(), timeout=settings.webhook_poll_seconds
                )
            except TimeoutError:
                continue
