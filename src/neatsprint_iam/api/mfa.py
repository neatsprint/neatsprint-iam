"""Account-level TOTP MFA management (FR-IAM-10 / IMP-T22)."""

from __future__ import annotations

from datetime import UTC, datetime
from typing import Annotated
from uuid import UUID

from fastapi import APIRouter, Depends, Request, Response, status
from fastapi.responses import JSONResponse
from neatsprint_lib.auth import Principal, get_principal, require_permission
from neatsprint_lib.errors import ApiError
from sqlalchemy.ext.asyncio import AsyncSession

from neatsprint_iam.api.deps import TenantSessionDep
from neatsprint_iam.api.responses import envelope
from neatsprint_iam.api.schemas import (
    MfaConfirmOut,
    MfaConfirmRequest,
    MfaPasswordCodeRequest,
    MfaStartOut,
    MfaStatusOut,
)
from neatsprint_iam.db.models import User, UserCredential, UserMfa
from neatsprint_iam.security.mfa_crypto import seal_secret, unseal_secret
from neatsprint_iam.security.passwords import verify_password
from neatsprint_iam.services.accounts import get_user, roles_for_user
from neatsprint_iam.services.audit import audit
from neatsprint_iam.services.mfa import (
    generate_recovery_codes,
    get_mfa,
    new_secret,
    provisioning_uri,
    qr_svg,
    required_for_roles,
    verify_totp,
)

router = APIRouter(prefix="/iam", tags=["mfa"])

PrincipalDep = Annotated[Principal, Depends(get_principal)]
UpdatePrincipal = Annotated[Principal, Depends(require_permission("core:user:update"))]


async def _active_user(session: AsyncSession, principal: Principal) -> User:
    user = await session.get(User, principal.user_id)
    if user is None or user.status != "ACTIVE":
        raise ApiError(401, "invalid_credentials", "This account is not active.")
    return user


async def _verify_password(session: AsyncSession, user: User, password: str | None) -> None:
    credential = await session.get(UserCredential, user.id)
    if credential is None:
        return  # social-only account: the TOTP code is the proof of possession
    if not password or not verify_password(credential.password_hash, password):
        raise ApiError(403, "invalid_password", "The password is not correct.")


@router.get("/me/mfa", summary="My multi-factor status")
async def mfa_status(
    principal: PrincipalDep, request: Request, session: TenantSessionDep
) -> JSONResponse:
    settings = request.app.state.settings
    user = await _active_user(session, principal)
    row = await get_mfa(session, user.id)
    roles = [role.code for role in await roles_for_user(session, user.id)]
    data = MfaStatusOut(
        enrolled=row is not None,
        confirmed=bool(row and row.confirmed_at),
        required=required_for_roles(roles, settings),
        enforcement=settings.mfa_enforcement,
        recovery_codes_remaining=len(row.recovery_hashes) if row else 0,
    )
    return JSONResponse(envelope(request, data.model_dump(mode="json")))


@router.post("/me/mfa/totp/start", summary="Begin TOTP enrolment")
async def start_enrolment(
    principal: PrincipalDep, request: Request, session: TenantSessionDep
) -> JSONResponse:
    settings = request.app.state.settings
    user = await _active_user(session, principal)
    row = await get_mfa(session, user.id)
    if row is not None and row.confirmed_at is not None:
        raise ApiError(409, "mfa_already_enrolled", "Multi-factor is already enabled.")

    secret = new_secret()
    ciphertext, nonce = seal_secret(secret, settings.mfa_encryption_key)
    if row is None:
        row = UserMfa(
            user_id=user.id,
            tenant_id=user.tenant_id,
            secret_ciphertext=ciphertext,
            secret_nonce=nonce,
        )
        session.add(row)
    else:
        row.secret_ciphertext = ciphertext
        row.secret_nonce = nonce
        row.last_used_step = None
        row.recovery_hashes = []
        row.updated_at = datetime.now(tz=UTC)

    uri = provisioning_uri(secret, user.email, settings.mfa_issuer)
    await audit(
        session,
        tenant_id=user.tenant_id,
        actor_id=user.id,
        action="mfa.enrolment_started",
        target_type="user",
        target_id=str(user.id),
        request=request,
    )
    await session.commit()
    data = MfaStartOut(secret=secret, otpauth_url=uri, qr_svg=qr_svg(uri))
    return JSONResponse(envelope(request, data.model_dump(mode="json")))


@router.post("/me/mfa/totp/confirm", summary="Activate TOTP enrolment")
async def confirm_enrolment(
    payload: MfaConfirmRequest,
    principal: PrincipalDep,
    request: Request,
    session: TenantSessionDep,
) -> JSONResponse:
    settings = request.app.state.settings
    user = await _active_user(session, principal)
    row = await get_mfa(session, user.id)
    if row is None:
        raise ApiError(409, "mfa_not_enrolled", "Start enrolment first.")
    if row.confirmed_at is not None:
        raise ApiError(409, "mfa_already_enrolled", "Multi-factor is already enabled.")

    secret = unseal_secret(row.secret_ciphertext, row.secret_nonce, settings.mfa_encryption_key)
    step = verify_totp(secret, payload.code, None)
    if step is None:
        await audit(
            session,
            tenant_id=user.tenant_id,
            actor_id=user.id,
            action="mfa.challenge_failed",
            target_type="user",
            target_id=str(user.id),
            request=request,
        )
        await session.commit()
        raise ApiError(401, "invalid_mfa_code", "That code is not valid. Try the next one.")

    codes, hashes = generate_recovery_codes(settings.mfa_recovery_codes)
    now = datetime.now(tz=UTC)
    row.confirmed_at = now
    row.last_used_step = step
    row.recovery_hashes = hashes
    row.updated_at = now
    await audit(
        session,
        tenant_id=user.tenant_id,
        actor_id=user.id,
        action="mfa.enrolled",
        target_type="user",
        target_id=str(user.id),
        request=request,
    )
    await session.commit()
    data = MfaConfirmOut(recovery_codes=codes)
    return JSONResponse(envelope(request, data.model_dump(mode="json")))


@router.post("/me/mfa/totp/disable", summary="Disable TOTP")
async def disable_mfa(
    payload: MfaPasswordCodeRequest,
    principal: PrincipalDep,
    request: Request,
    session: TenantSessionDep,
) -> Response:
    settings = request.app.state.settings
    user = await _active_user(session, principal)
    row = await get_mfa(session, user.id)
    if row is None or row.confirmed_at is None:
        raise ApiError(409, "mfa_not_enrolled", "Multi-factor is not enabled.")
    await _verify_password(session, user, payload.password)
    secret = unseal_secret(row.secret_ciphertext, row.secret_nonce, settings.mfa_encryption_key)
    if verify_totp(secret, payload.code, None) is None:
        raise ApiError(401, "invalid_mfa_code", "That code is not valid.")
    await session.delete(row)
    await audit(
        session,
        tenant_id=user.tenant_id,
        actor_id=user.id,
        action="mfa.disabled",
        target_type="user",
        target_id=str(user.id),
        request=request,
    )
    await session.commit()
    return Response(status_code=status.HTTP_204_NO_CONTENT)


@router.post("/me/mfa/recovery-codes", summary="Regenerate recovery codes")
async def regenerate_codes(
    payload: MfaPasswordCodeRequest,
    principal: PrincipalDep,
    request: Request,
    session: TenantSessionDep,
) -> JSONResponse:
    settings = request.app.state.settings
    user = await _active_user(session, principal)
    row = await get_mfa(session, user.id)
    if row is None or row.confirmed_at is None:
        raise ApiError(409, "mfa_not_enrolled", "Multi-factor is not enabled.")
    await _verify_password(session, user, payload.password)
    secret = unseal_secret(row.secret_ciphertext, row.secret_nonce, settings.mfa_encryption_key)
    if verify_totp(secret, payload.code, None) is None:
        raise ApiError(401, "invalid_mfa_code", "That code is not valid.")

    codes, hashes = generate_recovery_codes(settings.mfa_recovery_codes)
    row.recovery_hashes = hashes
    row.updated_at = datetime.now(tz=UTC)
    await audit(
        session,
        tenant_id=user.tenant_id,
        actor_id=user.id,
        action="mfa.codes_regenerated",
        target_type="user",
        target_id=str(user.id),
        request=request,
    )
    await session.commit()
    data = MfaConfirmOut(recovery_codes=codes)
    return JSONResponse(envelope(request, data.model_dump(mode="json")))


@router.post(
    "/users/{user_id}/mfa/reset",
    status_code=status.HTTP_204_NO_CONTENT,
    summary="Reset a user's MFA (admin)",
)
async def admin_reset_mfa(
    user_id: UUID,
    principal: UpdatePrincipal,
    request: Request,
    session: TenantSessionDep,
) -> Response:
    target = await get_user(session, tenant_id=principal.tenant_id, user_id=user_id)
    if target is None:
        raise ApiError(404, "not_found", "User not found.")
    row = await get_mfa(session, target.id)
    if row is not None:
        await session.delete(row)
    await audit(
        session,
        tenant_id=principal.tenant_id,
        actor_id=principal.user_id,
        action="mfa.reset",
        target_type="user",
        target_id=str(target.id),
        request=request,
    )
    await session.commit()
    return Response(status_code=status.HTTP_204_NO_CONTENT)


__all__ = ["router"]
