"""Self-service privacy endpoints: GDPR export and erasure (NFR-SEC-07)."""

from __future__ import annotations

import asyncio
from typing import Annotated
from uuid import UUID

from fastapi import APIRouter, Depends, Request
from fastapi.responses import JSONResponse
from neatsprint_lib.auth import Principal, get_principal
from neatsprint_lib.errors import ApiError
from sqlalchemy import select

from neatsprint_iam.api.deps import TenantSessionDep
from neatsprint_iam.api.responses import envelope
from neatsprint_iam.db.models import ErasureRequest
from neatsprint_iam.services.privacy import (
    build_export,
    execute_erasure,
    request_erasure,
)

router = APIRouter(prefix="/iam/me", tags=["privacy"])

SelfPrincipal = Annotated[Principal, Depends(get_principal)]

_tasks: set[asyncio.Task[None]] = set()


def _job_payload(job: ErasureRequest) -> dict[str, object]:
    return {
        "id": str(job.id),
        "status": job.status,
        "requested_at": job.requested_at.isoformat(),
        "started_at": job.started_at.isoformat() if job.started_at else None,
        "completed_at": job.completed_at.isoformat() if job.completed_at else None,
        "detail": job.detail,
    }


@router.get("/export", summary="Download my personal data (GDPR access/portability)")
async def export_my_data(
    principal: SelfPrincipal, request: Request, session: TenantSessionDep
) -> JSONResponse:
    data = await build_export(session, principal, request.app.state.settings)
    return JSONResponse(envelope(request, data))


@router.post(
    "/erasure",
    status_code=202,
    summary="Request erasure of my account and monitoring data",
)
async def create_erasure(
    principal: SelfPrincipal, request: Request, session: TenantSessionDep
) -> JSONResponse:
    job = await request_erasure(session, principal, request)
    if job.status == "PENDING":
        task = asyncio.create_task(
            execute_erasure(
                job.id,
                request.app.state.session_factory,
                request.app.state.settings,
            )
        )
        _tasks.add(task)
        task.add_done_callback(_tasks.discard)
    return JSONResponse(envelope(request, _job_payload(job)), status_code=202)


@router.get("/erasure/{request_id}", summary="Erasure request status")
async def erasure_status(
    request_id: UUID,
    principal: SelfPrincipal,
    request: Request,
    session: TenantSessionDep,
) -> JSONResponse:
    job = (
        await session.execute(
            select(ErasureRequest).where(
                ErasureRequest.id == request_id,
                ErasureRequest.tenant_id == principal.tenant_id,
                ErasureRequest.user_id == principal.user_id,
            )
        )
    ).scalar_one_or_none()
    if job is None:
        raise ApiError(404, "not_found", "Erasure request not found.")
    return JSONResponse(envelope(request, _job_payload(job)))
