from __future__ import annotations

import secrets
from datetime import UTC, datetime, timedelta
from typing import Annotated, Any
from uuid import UUID

from fastapi import APIRouter, Depends, Request, Response, status
from fastapi.responses import JSONResponse
from neatsprint_lib.auth import Principal, get_principal
from neatsprint_lib.errors import ApiError
from neatsprint_lib.events import enqueue
from neatsprint_lib.ids import new_id
from sqlalchemy import select, update
from sqlalchemy.ext.asyncio import AsyncSession

from neatsprint_iam.api.deps import TenantSessionDep
from neatsprint_iam.api.responses import envelope
from neatsprint_iam.api.schemas import (
    ChangePasswordRequest,
    DeviceSessionRequest,
    ForgotPasswordRequest,
    LoginRequest,
    MfaLoginRequest,
    ProfileOut,
    ProfileUpdateRequest,
    RefreshRequest,
    ResetPasswordRequest,
    SessionOut,
)
from neatsprint_iam.db.models import (
    PasswordResetToken,
    RefreshToken,
    Session,
    User,
    UserCredential,
)
from neatsprint_iam.security.mfa_crypto import unseal_secret
from neatsprint_iam.security.passwords import (
    hash_password,
    needs_rehash,
    password_problems,
    verify_password,
)
from neatsprint_iam.security.tokens import (
    hash_token,
    new_refresh_token,
)
from neatsprint_iam.services.accounts import (
    compose_full_name,
    effective_permissions,
    get_user_by_email,
    normalise_email,
    roles_for_user,
    split_full_name,
)
from neatsprint_iam.services.audit import audit
from neatsprint_iam.services.captcha import verify_captcha
from neatsprint_iam.services.device_proof import body_hash, enforce_device_proof
from neatsprint_iam.services.lockout import clear as clear_lockout
from neatsprint_iam.services.lockout import is_locked, record_failure
from neatsprint_iam.services.mailer import send_password_reset
from neatsprint_iam.services.mfa import (
    clear_mfa_failures,
    create_challenge_token,
    get_mfa,
    is_mfa_locked,
    match_recovery_code,
    record_mfa_failure,
    required_for_roles,
    verify_challenge_token,
    verify_totp,
)
from neatsprint_iam.services.session_tokens import issue_tokens, start_session
from neatsprint_iam.services.tenant_status import tenant_is_active

router = APIRouter(prefix="/auth", tags=["auth"])

PrincipalDep = Annotated[Principal, Depends(get_principal)]


@router.post("/login", response_model=None, summary="Exchange credentials for tokens")
async def login(
    payload: LoginRequest, request: Request, session: TenantSessionDep
) -> JSONResponse:
    await verify_captcha(request, payload.captcha_token)
    settings = request.app.state.settings
    redis = getattr(request.app.state, "redis", None)
    email = normalise_email(str(payload.email))
    if await is_locked(redis, email, settings.login_max_failures):
        raise ApiError(
            429,
            "account_locked",
            "Too many failed sign-in attempts. Try again later.",
        )
    user = await get_user_by_email(session, str(payload.email))
    credential = await session.get(UserCredential, user.id) if user else None

    if (
        user is None
        or credential is None
        or user.status != "ACTIVE"
        or not verify_password(credential.password_hash, payload.password)
    ):
        await record_failure(
            redis,
            email,
            max_failures=settings.login_max_failures,
            window_seconds=settings.login_failure_window_minutes * 60,
        )
        await audit(
            session,
            tenant_id=user.tenant_id if user else None,
            actor_id=None,
            action="auth.login_failed",
            target_type="user",
            target_id=normalise_email(str(payload.email)),
            request=request,
        )
        await session.commit()
        raise ApiError(401, "invalid_credentials", "Invalid email or password.")

    if not await tenant_is_active(request, user.tenant_id):
        raise ApiError(
            403,
            "tenant_suspended",
            "This workspace is suspended. Contact your platform administrator.",
        )

    if needs_rehash(credential.password_hash):
        from neatsprint_iam.security.passwords import hash_password

        credential.password_hash = hash_password(payload.password)

    await clear_lockout(redis, email)
    mfa = await get_mfa(session, user.id)
    if mfa is not None and mfa.confirmed_at is not None:
        challenge, expires_in = create_challenge_token(
            request, user.id, user.tenant_id, settings
        )
        await session.commit()
        return JSONResponse(
            envelope(
                request,
                {"mfa_required": True, "mfa_token": challenge, "expires_in": expires_in},
            )
        )
    tokens = await start_session(
        request,
        session,
        user,
        device_name=payload.device.name if payload.device else None,
        action="auth.login",
    )
    return JSONResponse(envelope(request, tokens.model_dump(mode="json")))


@router.post("/login/mfa", response_model=None, summary="Complete an MFA challenge")
async def login_mfa(
    payload: MfaLoginRequest, request: Request, session: TenantSessionDep
) -> JSONResponse:
    settings = request.app.state.settings
    redis = getattr(request.app.state, "redis", None)
    user_id, tenant_id = verify_challenge_token(request, payload.mfa_token, settings)
    if await is_mfa_locked(redis, user_id, settings):
        raise ApiError(429, "mfa_rate_limited", "Too many codes. Try again later.")

    user = await session.get(User, user_id)
    if user is None or user.status != "ACTIVE" or user.tenant_id != tenant_id:
        raise ApiError(401, "invalid_credentials", "This account is not active.")
    mfa = await get_mfa(session, user.id)
    if mfa is None or mfa.confirmed_at is None:
        raise ApiError(409, "mfa_not_enrolled", "Multi-factor is not enabled.")

    now = datetime.now(tz=UTC)
    verified = False
    recovery_used = False
    if payload.recovery_code:
        remaining = match_recovery_code(list(mfa.recovery_hashes), payload.recovery_code)
        if remaining is not None:
            mfa.recovery_hashes = remaining
            mfa.updated_at = now
            verified = True
            recovery_used = True
    elif payload.code:
        secret = unseal_secret(
            mfa.secret_ciphertext, mfa.secret_nonce, settings.mfa_encryption_key
        )
        step = verify_totp(secret, payload.code, mfa.last_used_step)
        if step is not None:
            mfa.last_used_step = step
            mfa.updated_at = now
            verified = True

    if not verified:
        await record_mfa_failure(redis, user.id, settings)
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
        raise ApiError(401, "invalid_mfa_code", "That code is not valid.")

    await clear_mfa_failures(redis, user.id)
    await audit(
        session,
        tenant_id=user.tenant_id,
        actor_id=user.id,
        action="mfa.recovery_used" if recovery_used else "mfa.challenge_ok",
        target_type="user",
        target_id=str(user.id),
        request=request,
    )
    tokens = await start_session(
        request,
        session,
        user,
        device_name=payload.device.name if payload.device else None,
        action="auth.mfa_login",
    )
    return JSONResponse(envelope(request, tokens.model_dump(mode="json")))


@router.post("/refresh", summary="Rotate a refresh token")
async def refresh(
    payload: RefreshRequest, request: Request, session: TenantSessionDep
) -> JSONResponse:
    settings = request.app.state.settings
    token_hash = hash_token(payload.refresh_token)
    result = await session.execute(
        select(RefreshToken).where(RefreshToken.token_hash == token_hash)
    )
    stored = result.scalar_one_or_none()
    now = datetime.now(tz=UTC)

    if stored is None:
        raise ApiError(401, "invalid_refresh_token", "The refresh token is invalid.")

    session_row = await session.get(Session, stored.session_id)
    if session_row is None or session_row.revoked_at is not None:
        raise ApiError(401, "session_revoked", "This session has ended. Sign in again.")

    if stored.used_at is not None:
        # Reuse detection: revoke the whole session family.
        session_row.revoked_at = now
        session_row.revoke_reason = "refresh_reuse"
        await session.execute(
            update(RefreshToken)
            .where(RefreshToken.session_id == stored.session_id, RefreshToken.revoked_at.is_(None))
            .values(revoked_at=now)
        )
        await audit(
            session,
            tenant_id=session_row.tenant_id,
            actor_id=session_row.user_id,
            action="auth.refresh_reuse",
            target_type="session",
            target_id=str(session_row.id),
            request=request,
        )
        await session.commit()
        raise ApiError(401, "refresh_reuse", "This session was revoked for security reasons.")

    if stored.revoked_at is not None or stored.expires_at <= now:
        raise ApiError(401, "invalid_refresh_token", "The refresh token has expired.")

    user = await session.get(User, session_row.user_id)
    if user is None or user.status != "ACTIVE":
        raise ApiError(401, "invalid_credentials", "This account is not active.")

    stored.used_at = now
    raw_refresh, refresh_hash = new_refresh_token()
    new_row = RefreshToken(
        id=new_id(),
        session_id=session_row.id,
        token_hash=refresh_hash,
        expires_at=now + timedelta(days=settings.refresh_token_days),
    )
    session.add(new_row)
    stored.replaced_by = new_row.id
    session_row.last_used_at = now

    roles = [role.code for role in await roles_for_user(session, user.id)]
    _, permissions = await effective_permissions(session, user.id)
    await session.commit()

    tokens = issue_tokens(
        request,
        user=user,
        session_id=session_row.id,
        roles=roles,
        permissions=permissions,
        refresh_token=raw_refresh,
        device_id=session_row.bound_device_id,
    )
    return JSONResponse(envelope(request, tokens.model_dump(mode="json")))


@router.post("/device-session", summary="Bind this session to a registered device")
async def device_session(
    payload: DeviceSessionRequest,
    principal: PrincipalDep,
    request: Request,
    session: TenantSessionDep,
) -> JSONResponse:
    raw = await request.body()
    device = await enforce_device_proof(
        request,
        principal,
        device_id=payload.device_id,
        method="POST",
        path="/api/v1/auth/device-session",
        body_sha256=body_hash(raw),
    )
    if device is None:  # pragma: no cover - explicit device id always checks
        raise ApiError(401, "device_proof_required", "A device proof is required.")

    user = await session.get(User, principal.user_id)
    if user is None or user.status != "ACTIVE":
        raise ApiError(401, "invalid_credentials", "This account is not active.")

    if principal.session_id:
        previous = await session.get(Session, UUID(principal.session_id))
        if previous is not None and previous.revoked_at is None:
            previous.revoked_at = datetime.now(tz=UTC)
            previous.revoke_reason = "device_bound"
            await session.commit()

    tokens = await start_session(
        request,
        session,
        user,
        device_name=str(device.get("name") or "Desktop agent"),
        device_id=payload.device_id,
        action="auth.device_bound",
    )
    return JSONResponse(envelope(request, tokens.model_dump(mode="json")))


@router.post("/logout", status_code=status.HTTP_204_NO_CONTENT, summary="Revoke the session")
async def logout(principal: PrincipalDep, request: Request, session: TenantSessionDep) -> Response:
    if principal.session_id:
        session_row = await session.get(Session, principal.session_id)
        if session_row is not None and session_row.revoked_at is None:
            now = datetime.now(tz=UTC)
            session_row.revoked_at = now
            session_row.revoke_reason = "logout"
            await session.execute(
                update(RefreshToken)
                .where(RefreshToken.session_id == session_row.id, RefreshToken.revoked_at.is_(None))
                .values(revoked_at=now)
            )
            await audit(
                session,
                tenant_id=session_row.tenant_id,
                actor_id=session_row.user_id,
                action="auth.logout",
                target_type="session",
                target_id=str(session_row.id),
                request=request,
            )
            await session.commit()
    return Response(status_code=status.HTTP_204_NO_CONTENT)


async def _profile_out(
    session: AsyncSession, request: Request, user: User
) -> ProfileOut:
    settings = request.app.state.settings
    roles = [role.code for role in await roles_for_user(session, user.id)]
    _, permissions = await effective_permissions(session, user.id)
    mfa = await get_mfa(session, user.id)
    credential = await session.get(UserCredential, user.id)
    first_name, last_name = split_full_name(user.full_name)
    return ProfileOut(
        id=user.id,
        email=user.email,
        full_name=user.full_name,
        first_name=first_name,
        last_name=last_name,
        tenant_id=user.tenant_id,
        status=user.status,
        job_title=user.job_title,
        timezone=user.timezone,
        locale=user.locale,
        roles=roles,
        permissions=permissions,
        last_login_at=user.last_login_at,
        has_password=credential is not None,
        mfa_required=required_for_roles(roles, settings),
        mfa_enrolled=bool(mfa and mfa.confirmed_at is not None),
        avatar_url=user.avatar_url,
    )


@router.get("/me", summary="Current user profile and permissions")
async def me(principal: PrincipalDep, request: Request, session: TenantSessionDep) -> JSONResponse:
    user = await session.get(User, principal.user_id)
    if user is None or user.status != "ACTIVE":
        raise ApiError(401, "invalid_credentials", "This account is not active.")
    profile = await _profile_out(session, request, user)
    return JSONResponse(envelope(request, profile.model_dump(mode="json")))


@router.patch("/me", summary="Update my first and last name")
async def update_me(
    payload: ProfileUpdateRequest,
    principal: PrincipalDep,
    request: Request,
    session: TenantSessionDep,
) -> JSONResponse:
    user = await session.get(User, principal.user_id)
    if user is None or user.status != "ACTIVE":
        raise ApiError(401, "invalid_credentials", "This account is not active.")
    first_name = " ".join(payload.first_name.split())
    last_name = " ".join(payload.last_name.split())
    if not first_name:
        raise ApiError(
            422,
            "validation_failed",
            "Enter a first name.",
            errors=[
                {
                    "field": "first_name",
                    "code": "required",
                    "message": "Enter a first name.",
                }
            ],
        )
    full_name = compose_full_name(first_name, last_name)
    if len(full_name) > 160:
        raise ApiError(
            422,
            "validation_failed",
            "The name is too long.",
            errors=[
                {
                    "field": "last_name",
                    "code": "too_long",
                    "message": "First and last name together must be 160 characters or fewer.",
                }
            ],
        )
    before = {"full_name": user.full_name}
    user.full_name = full_name
    await audit(
        session,
        tenant_id=principal.tenant_id,
        actor_id=principal.user_id,
        action="user.profile_updated",
        target_type="user",
        target_id=str(user.id),
        before=before,
        after={"full_name": full_name},
        request=request,
    )
    enqueue(
        session,
        event_type="user.updated",
        tenant_id=principal.tenant_id,
        actor_id=principal.user_id,
        payload={"user_id": str(user.id), "status": user.status},
    )
    await session.commit()
    profile = await _profile_out(session, request, user)
    return JSONResponse(envelope(request, profile.model_dump(mode="json")))


@router.post(
    "/me/password",
    status_code=status.HTTP_204_NO_CONTENT,
    summary="Change my password",
)
async def change_password(
    payload: ChangePasswordRequest,
    principal: PrincipalDep,
    request: Request,
    session: TenantSessionDep,
) -> Response:
    user = await session.get(User, principal.user_id)
    if user is None or user.status != "ACTIVE":
        raise ApiError(401, "invalid_credentials", "This account is not active.")
    credential = await session.get(UserCredential, user.id)
    if credential is None:
        raise ApiError(
            409,
            "password_not_set",
            "This account signs in with Google and has no password to change.",
        )
    if not verify_password(credential.password_hash, payload.current_password):
        raise ApiError(403, "invalid_password", "The current password is not correct.")
    problems = password_problems(
        payload.new_password, min_length=request.app.state.settings.password_min_length
    )
    if problems:
        raise ApiError(
            422,
            "validation_failed",
            "The password does not meet the policy.",
            errors=[
                {"field": "new_password", "code": "weak_password", "message": item}
                for item in problems
            ],
        )
    if verify_password(credential.password_hash, payload.new_password):
        raise ApiError(
            422,
            "password_unchanged",
            "Choose a password different from your current one.",
        )

    credential.password_hash = hash_password(payload.new_password)
    now = datetime.now(tz=UTC)
    query = select(Session).where(
        Session.user_id == user.id, Session.revoked_at.is_(None)
    )
    current_session = None
    if principal.session_id:
        try:
            current_session = UUID(principal.session_id)
        except ValueError:
            current_session = None
    if current_session is not None:
        query = query.where(Session.id != current_session)
    other_sessions = list((await session.execute(query)).scalars())
    for row in other_sessions:
        row.revoked_at = now
        row.revoke_reason = "password_changed"
    if other_sessions:
        await session.execute(
            update(RefreshToken)
            .where(
                RefreshToken.session_id.in_([row.id for row in other_sessions]),
                RefreshToken.revoked_at.is_(None),
            )
            .values(revoked_at=now)
        )
    await audit(
        session,
        tenant_id=principal.tenant_id,
        actor_id=principal.user_id,
        action="auth.password_changed",
        target_type="user",
        target_id=str(user.id),
        request=request,
    )
    await session.commit()
    return Response(status_code=status.HTTP_204_NO_CONTENT)


@router.post(
    "/forgot-password",
    status_code=status.HTTP_202_ACCEPTED,
    summary="Request a password reset",
)
async def forgot_password(
    payload: ForgotPasswordRequest, request: Request, session: TenantSessionDep
) -> JSONResponse:
    await verify_captcha(request, payload.captcha_token)
    user = await get_user_by_email(session, str(payload.email))
    if user is not None and user.status == "ACTIVE":
        raw_token = secrets.token_urlsafe(32)
        session.add(
            PasswordResetToken(
                id=new_id(),
                user_id=user.id,
                token_hash=hash_token(raw_token),
                expires_at=datetime.now(tz=UTC) + timedelta(minutes=30),
            )
        )
        enqueue(
            session,
            event_type="auth.password_reset_requested",
            tenant_id=user.tenant_id,
            actor_id=user.id,
            payload={"user_id": str(user.id)},
        )
        await audit(
            session,
            tenant_id=user.tenant_id,
            actor_id=user.id,
            action="auth.password_reset_requested",
            target_type="user",
            target_id=str(user.id),
            request=request,
        )
        await session.commit()
        await send_password_reset(request.app.state.settings, to=user.email, token=raw_token)

    # Always the same response: no account enumeration.
    return JSONResponse(
        envelope(request, {"status": "accepted"}),
        status_code=status.HTTP_202_ACCEPTED,
    )


@router.post(
    "/reset-password",
    status_code=status.HTTP_204_NO_CONTENT,
    summary="Complete a password reset",
)
async def reset_password(
    payload: ResetPasswordRequest, request: Request, session: TenantSessionDep
) -> Response:
    await verify_captcha(request, payload.captcha_token)
    token_hash = hash_token(payload.token)
    token = (
        await session.execute(
            select(PasswordResetToken).where(PasswordResetToken.token_hash == token_hash)
        )
    ).scalar_one_or_none()
    now = datetime.now(tz=UTC)

    if token is None or token.used_at is not None or token.expires_at <= now:
        raise ApiError(410, "reset_token_invalid", "This reset link is invalid or expired.")

    problems = password_problems(
        payload.password, min_length=request.app.state.settings.password_min_length
    )
    if problems:
        raise ApiError(
            422,
            "validation_failed",
            "The password does not meet the policy.",
            errors=[
                {"field": "password", "code": "weak_password", "message": item}
                for item in problems
            ],
        )

    credential = await session.get(UserCredential, token.user_id)
    if credential is None:
        raise ApiError(410, "reset_token_invalid", "This reset link is invalid or expired.")

    credential.password_hash = hash_password(payload.password)
    token.used_at = now

    sessions = (
        await session.execute(
            select(Session).where(Session.user_id == token.user_id, Session.revoked_at.is_(None))
        )
    ).scalars()
    for session_row in sessions:
        session_row.revoked_at = now
        session_row.revoke_reason = "password_reset"
    await session.execute(
        update(RefreshToken)
        .where(
            RefreshToken.session_id.in_(
                select(Session.id).where(Session.user_id == token.user_id)
            ),
            RefreshToken.revoked_at.is_(None),
        )
        .values(revoked_at=now)
    )

    await audit(
        session,
        tenant_id=None,
        actor_id=token.user_id,
        action="auth.password_reset",
        target_type="user",
        target_id=str(token.user_id),
        request=request,
    )
    enqueue(
        session,
        event_type="auth.password_reset",
        tenant_id=None,
        actor_id=token.user_id,
        payload={"user_id": str(token.user_id)},
    )
    await session.commit()
    return Response(status_code=status.HTTP_204_NO_CONTENT)


@router.get("/sessions", summary="List my active sessions")
async def list_sessions(
    principal: PrincipalDep, request: Request, session: TenantSessionDep
) -> JSONResponse:
    rows = (
        await session.execute(
            select(Session)
            .where(Session.user_id == principal.user_id, Session.revoked_at.is_(None))
            .order_by(Session.created_at.desc())
        )
    ).scalars()
    data = [
        SessionOut(
            id=row.id,
            device_id=row.device_id,
            ip=row.ip,
            user_agent=row.user_agent,
            created_at=row.created_at,
            last_used_at=row.last_used_at,
            expires_at=row.expires_at,
            current=str(row.id) == principal.session_id,
        ).model_dump(mode="json")
        for row in rows
    ]
    return JSONResponse(envelope(request, data))


@router.delete(
    "/sessions/{session_id}",
    status_code=status.HTTP_204_NO_CONTENT,
    summary="Revoke one of my sessions",
)
async def revoke_session(
    session_id: UUID, principal: PrincipalDep, request: Request, session: TenantSessionDep
) -> Response:
    row = await session.get(Session, session_id)
    if row is None or row.user_id != principal.user_id:
        raise ApiError(404, "not_found", "Session not found.")
    if row.revoked_at is None:
        now = datetime.now(tz=UTC)
        row.revoked_at = now
        row.revoke_reason = "user_revoked"
        await session.execute(
            update(RefreshToken)
            .where(RefreshToken.session_id == row.id, RefreshToken.revoked_at.is_(None))
            .values(revoked_at=now)
        )
        await audit(
            session,
            tenant_id=row.tenant_id,
            actor_id=principal.user_id,
            action="auth.session_revoked",
            target_type="session",
            target_id=str(row.id),
            request=request,
        )
        await session.commit()
    return Response(status_code=status.HTTP_204_NO_CONTENT)


@router.post(
    "/logout-all",
    status_code=status.HTTP_204_NO_CONTENT,
    summary="Revoke every session for my account",
)
async def logout_all(
    principal: PrincipalDep, request: Request, session: TenantSessionDep
) -> Response:
    now = datetime.now(tz=UTC)
    sessions = (
        await session.execute(
            select(Session).where(
                Session.user_id == principal.user_id, Session.revoked_at.is_(None)
            )
        )
    ).scalars()
    for row in sessions:
        row.revoked_at = now
        row.revoke_reason = "logout_all"
    await session.execute(
        update(RefreshToken)
        .where(
            RefreshToken.session_id.in_(
                select(Session.id).where(Session.user_id == principal.user_id)
            ),
            RefreshToken.revoked_at.is_(None),
        )
        .values(revoked_at=now)
    )
    await audit(
        session,
        tenant_id=principal.tenant_id,
        actor_id=principal.user_id,
        action="auth.logout_all",
        target_type="user",
        target_id=str(principal.user_id),
        request=request,
    )
    await session.commit()
    return Response(status_code=status.HTTP_204_NO_CONTENT)


@router.get("/.well-known/jwks.json", summary="JSON Web Key Set")
async def jwks_endpoint(request: Request) -> dict[str, Any]:
    return request.app.state.jwks  # type: ignore[no-any-return]
