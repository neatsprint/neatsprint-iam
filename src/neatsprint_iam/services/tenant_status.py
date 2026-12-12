"""Tenant status lookup used to refuse sign-in for suspended workspaces.

Fail-open on transport errors: a Core hiccup must not lock every user out. The status is cached in
Redis for 30 seconds so sign-in does not add a round trip per attempt.
"""

from __future__ import annotations

import logging
from uuid import UUID

import httpx
from fastapi import Request

logger = logging.getLogger(__name__)

CACHE_TTL_SECONDS = 30


async def tenant_is_active(request: Request, tenant_id: UUID) -> bool:
    settings = request.app.state.settings
    redis = getattr(request.app.state, "redis", None)
    cache_key = f"tenant:status:{tenant_id}"
    if redis is not None:
        cached = await redis.get(cache_key)
        if cached is not None:
            value = cached.decode() if isinstance(cached, bytes) else str(cached)
            return value == "ACTIVE"
    token = getattr(settings, "bootstrap_token", None)
    if not token:
        return True
    try:
        async with httpx.AsyncClient(timeout=5) as client:
            response = await client.get(
                f"{settings.core_internal_url}/internal/tenants/{tenant_id}",
                headers={"X-Bootstrap-Token": token},
            )
        if response.status_code == 404:
            status = "MISSING"
        elif response.status_code == 200:
            status = str((response.json().get("data") or {}).get("status") or "ACTIVE")
        else:
            logger.warning(
                "tenant status lookup failed", extra={"status": response.status_code}
            )
            return True
    except httpx.HTTPError as exc:
        logger.warning("tenant status lookup error", extra={"error": str(exc)})
        return True
    # Only a positive answer is cached: a suspension must never outlive a restore.
    if redis is not None and status == "ACTIVE":
        await redis.set(cache_key, status, ex=CACHE_TTL_SECONDS)
    return status == "ACTIVE"
