"""Self-service GDPR export and erasure (NFR-SEC-07).

Export assembles the caller's IAM data plus paginated work entries and capture
metadata from the owning services over the internal service-token API.

Erasure anonymises the identity and credentials in IAM, then asks Monitoring to
destroy captures, heartbeats, sessions and devices. Work history is retained against
the anonymised user id so tenant reports stay consistent. The job runs in the
background and is observable through ``GET /iam/me/erasure/{id}``.
"""

from __future__ import annotations

import logging
from datetime import UTC, datetime
from typing import Any
from uuid import UUID

import httpx
from fastapi import Request
from neatsprint_lib.auth import Principal
from neatsprint_lib.db import bind_tenant
from neatsprint_lib.errors import ApiError
from neatsprint_lib.ids import new_id
from sqlalchemy import delete, func, select
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from neatsprint_iam.db.models import (
    ErasureRequest,
    Notification,
    PasswordResetToken,
    RefreshToken,
    Role,
    Session,
    SocialAccount,
    User,
    UserCredential,
    UserRole,
)
from neatsprint_iam.services.accounts import (
    effective_permissions,
    get_user,
)
from neatsprint_iam.services.audit import audit
from neatsprint_iam.settings import Settings

logger = logging.getLogger(__name__)

PAGE_SIZE = 500
MAX_PAGES = 20


def anonymised_email(user_id: UUID) -> str:
    """Stable, non-routable replacement email for an erased identity."""
    return f"erased+{user_id}@erased.neatsprint.invalid"


def _service_token(settings: Settings) -> str:
    token = settings.service_token or settings.bootstrap_token
    if not token:
        raise RuntimeError("A service token is required for cross-service erasure.")
    return token


async def _fetch_pages(
    base_url: str,
    path: str,
    *,
    token: str,
    tenant_id: UUID,
    user_id: UUID,
) -> list[dict[str, Any]]:
    rows: list[dict[str, Any]] = []
    async with httpx.AsyncClient(timeout=15) as client:
        for page in range(MAX_PAGES):
            response = await client.get(
                f"{base_url}{path}",
                params={
                    "tenant_id": str(tenant_id),
                    "user_id": str(user_id),
                    "offset": page * PAGE_SIZE,
                    "limit": PAGE_SIZE,
                },
                headers={"X-Service-Token": token},
            )
            if response.status_code != 200:
                raise RuntimeError(
                    f"{base_url}{path} returned {response.status_code}"
                )
            batch = response.json().get("data") or []
            rows.extend(batch)
            if len(batch) < PAGE_SIZE:
                break
    return rows


async def build_export(
    session: AsyncSession, principal: Principal, settings: Settings
) -> dict[str, Any]:
    """Caller's personal data as a JSON-serialisable document."""
    user = await get_user(
        session, tenant_id=principal.tenant_id, user_id=principal.user_id
    )
    if user is None:
        raise ApiError(404, "not_found", "User not found.")
    roles, permissions = await effective_permissions(session, user.id)
    sessions = (
        await session.execute(
            select(Session)
            .where(
                Session.tenant_id == principal.tenant_id,
                Session.user_id == user.id,
            )
            .order_by(Session.created_at)
        )
    ).scalars()
    unavailable: list[str] = []
    token = _service_token(settings)
    try:
        work_entries = await _fetch_pages(
            settings.worklog_internal_url,
            "/internal/entries",
            token=token,
            tenant_id=principal.tenant_id,
            user_id=user.id,
        )
    except Exception as exc:  # noqa: BLE001 - the export reports partial sources
        logger.warning("worklog export failed", exc_info=exc)
        unavailable.append("worklog")
        work_entries = []
    try:
        captures = await _fetch_pages(
            settings.monitoring_internal_url,
            "/internal/screenshots",
            token=token,
            tenant_id=principal.tenant_id,
            user_id=user.id,
        )
    except Exception as exc:  # noqa: BLE001
        logger.warning("monitoring export failed", exc_info=exc)
        unavailable.append("monitoring")
        captures = []
    return {
        "exported_at": datetime.now(UTC).isoformat(),
        "format": "neatsprint.dsar.v1",
        "subject": {
            "user_id": str(user.id),
            "tenant_id": str(user.tenant_id),
        },
        "profile": {
            "email": user.email,
            "full_name": user.full_name,
            "job_title": user.job_title,
            "timezone": user.timezone,
            "locale": user.locale,
            "status": user.status,
            "avatar_url": user.avatar_url,
            "last_login_at": user.last_login_at.isoformat()
            if user.last_login_at
            else None,
            "created_at": user.created_at.isoformat(),
        },
        "roles": roles,
        "permissions": permissions,
        "sessions": [
            {
                "id": str(row.id),
                "device_id": row.device_id,
                "bound_device_id": str(row.bound_device_id)
                if row.bound_device_id
                else None,
                "ip": row.ip,
                "user_agent": row.user_agent,
                "created_at": row.created_at.isoformat(),
                "last_used_at": row.last_used_at.isoformat()
                if row.last_used_at
                else None,
                "revoked_at": row.revoked_at.isoformat() if row.revoked_at else None,
            }
            for row in sessions
        ],
        "work_entries": work_entries,
        "capture_metadata": captures,
        "unavailable_sources": unavailable,
    }


async def _is_last_owner(
    session: AsyncSession, tenant_id: UUID, user_id: UUID
) -> bool:
    """True when the user is the only active OWNER in the tenant."""
    owners = (
        await session.execute(
            select(func.count())
            .select_from(User)
            .join(UserRole, UserRole.user_id == User.id)
            .join(Role, Role.id == UserRole.role_id)
            .where(
                User.tenant_id == tenant_id,
                Role.code == "OWNER",
                User.status == "ACTIVE",
                User.deleted_at.is_(None),
            )
        )
    ).scalar_one()
    if owners > 1:
        return False
    has_owner = (
        await session.execute(
            select(func.count())
            .select_from(UserRole)
            .join(Role, Role.id == UserRole.role_id)
            .where(
                UserRole.user_id == user_id,
                Role.code == "OWNER",
                Role.tenant_id == tenant_id,
            )
        )
    ).scalar_one()
    return bool(has_owner)


async def request_erasure(
    session: AsyncSession, principal: Principal, request: Request
) -> ErasureRequest:
    user = await get_user(
        session, tenant_id=principal.tenant_id, user_id=principal.user_id
    )
    if user is None:
        raise ApiError(404, "not_found", "User not found.")
    existing = (
        await session.execute(
            select(ErasureRequest).where(
                ErasureRequest.tenant_id == principal.tenant_id,
                ErasureRequest.user_id == principal.user_id,
                ErasureRequest.status.in_(("PENDING", "RUNNING")),
            )
        )
    ).scalar_one_or_none()
    if existing is not None:
        return existing
    if await _is_last_owner(session, principal.tenant_id, principal.user_id):
        raise ApiError(
            409,
            "last_owner",
            "Transfer ownership to another user before erasing this account.",
        )
    job = ErasureRequest(
        id=new_id(),
        tenant_id=principal.tenant_id,
        user_id=principal.user_id,
        status="PENDING",
    )
    session.add(job)
    await audit(
        session,
        tenant_id=principal.tenant_id,
        actor_id=principal.user_id,
        action="user.erasure_requested",
        target_type="user",
        target_id=str(principal.user_id),
        request=request,
    )
    await session.commit()
    await session.refresh(job)
    return job


async def execute_erasure(
    request_id: UUID,
    session_factory: async_sessionmaker[AsyncSession],
    settings: Settings,
) -> None:
    """Background worker: anonymise identity, then purge monitoring data."""
    async with session_factory() as session:
        job = await session.get(ErasureRequest, request_id)
        if job is None or job.status not in {"PENDING", "RUNNING"}:
            return
        job.status = "RUNNING"
        job.started_at = datetime.now(UTC)
        await session.commit()
        tenant_id = job.tenant_id
        user_id = job.user_id
        bind_tenant(session, tenant_id)
        try:
            user = await session.get(User, user_id)
            if user is None or user.tenant_id != tenant_id:
                raise RuntimeError("The user no longer exists.")
            session_ids = select(Session.id).where(Session.user_id == user_id)
            await session.execute(
                delete(RefreshToken).where(RefreshToken.session_id.in_(session_ids))
            )
            await session.execute(delete(Session).where(Session.user_id == user_id))
            await session.execute(
                delete(UserCredential).where(UserCredential.user_id == user_id)
            )
            await session.execute(
                delete(SocialAccount).where(SocialAccount.user_id == user_id)
            )
            await session.execute(
                delete(PasswordResetToken).where(
                    PasswordResetToken.user_id == user_id
                )
            )
            await session.execute(
                delete(Notification).where(Notification.user_id == user_id)
            )
            await session.execute(delete(UserRole).where(UserRole.user_id == user_id))
            user.email = anonymised_email(user.id)
            user.full_name = "Deleted User"
            user.avatar_url = None
            user.avatar_key = None
            user.job_title = None
            user.timezone = "UTC"
            user.locale = "en"
            user.status = "DISABLED"
            user.deleted_at = datetime.now(UTC)
            await audit(
                session,
                tenant_id=tenant_id,
                actor_id=user_id,
                action="user.erased",
                target_type="user",
                target_id=str(user_id),
                after={"email": user.email, "full_name": user.full_name},
            )
            await session.commit()

            token = _service_token(settings)
            async with httpx.AsyncClient(timeout=30) as client:
                response = await client.post(
                    f"{settings.monitoring_internal_url}"
                    f"/internal/users/{user_id}/erase",
                    params={"tenant_id": str(tenant_id)},
                    headers={"X-Service-Token": token},
                )
            if response.status_code != 200:
                raise RuntimeError(
                    f"monitoring erase returned {response.status_code}: "
                    f"{response.text[:200]}"
                )
            job = await session.get(ErasureRequest, request_id)
            if job is not None:
                job.status = "COMPLETED"
                job.completed_at = datetime.now(UTC)
                job.detail = response.json().get("data", {}).get("summary")
            await session.commit()
        except Exception as exc:  # noqa: BLE001 - status endpoint reports the failure
            logger.exception("erasure job failed", extra={"erasure_id": str(request_id)})
            await session.rollback()
            job = await session.get(ErasureRequest, request_id)
            if job is not None:
                job.status = "FAILED"
                job.completed_at = datetime.now(UTC)
                job.detail = str(exc)[:1000]
                await session.commit()
