"""TOTP MFA helpers: verification, recovery codes and challenge tokens (IMP-T22)."""

from __future__ import annotations

import hmac
import io
import secrets
import time
from datetime import UTC, datetime, timedelta
from uuid import UUID, uuid4

import jwt
import pyotp
import qrcode
import qrcode.image.svg
from fastapi import Request
from neatsprint_lib.errors import ApiError
from redis.asyncio import Redis
from sqlalchemy.ext.asyncio import AsyncSession

from neatsprint_iam.db.models import UserMfa
from neatsprint_iam.security.passwords import hash_password, verify_password
from neatsprint_iam.settings import Settings

STEP_SECONDS = 30


def required_for_roles(roles: list[str] | set[str], settings: Settings) -> bool:
    return bool(set(roles) & settings.mfa_required_role_codes)


async def get_mfa(session: AsyncSession, user_id: UUID) -> UserMfa | None:
    return await session.get(UserMfa, user_id)


def new_secret() -> str:
    return pyotp.random_base32()


def provisioning_uri(secret: str, email: str, issuer: str) -> str:
    return pyotp.TOTP(secret).provisioning_uri(name=email, issuer_name=issuer)


def qr_svg(uri: str) -> str:
    image = qrcode.make(uri, image_factory=qrcode.image.svg.SvgPathImage)
    buffer = io.BytesIO()
    image.save(buffer)
    return buffer.getvalue().decode("utf-8")


def _current_step(now: float | None = None) -> int:
    return int((now if now is not None else time.time()) // STEP_SECONDS)


def verify_totp(secret: str, code: str, last_step: int | None) -> int | None:
    """Return the matched time step, or None. Rejects an already-used step."""
    normalised = code.strip().replace(" ", "")
    if not normalised.isdigit():
        return None
    totp = pyotp.TOTP(secret)
    step = _current_step()
    for offset in (-1, 0, 1):
        candidate = step + offset
        expected = totp.at(candidate * STEP_SECONDS)
        if (
            hmac.compare_digest(expected, normalised)
            and (last_step is None or candidate > last_step)
        ):
            return candidate
    return None


def _canonical_recovery(code: str) -> str:
    value = code.strip().lower().replace(" ", "").replace("-", "")
    return f"{value[:5]}-{value[5:]}" if len(value) == 10 else value


def generate_recovery_codes(count: int) -> tuple[list[str], list[str]]:
    codes: list[str] = []
    for _ in range(count):
        raw = secrets.token_hex(5)
        codes.append(f"{raw[:5]}-{raw[5:]}")
    return codes, [hash_password(code) for code in codes]


def match_recovery_code(hashes: list[str], code: str) -> list[str] | None:
    """Return the remaining hashes when the code matches, else None."""
    canonical = _canonical_recovery(code)
    for index, stored in enumerate(hashes):
        if verify_password(stored, canonical):
            return hashes[:index] + hashes[index + 1 :]
    return None


def create_challenge_token(
    request: Request, user_id: UUID, tenant_id: UUID, settings: Settings
) -> tuple[str, int]:
    now = datetime.now(tz=UTC)
    expires = now + timedelta(minutes=settings.mfa_challenge_minutes)
    payload = {
        "iss": settings.jwt_issuer,
        "aud": f"{settings.jwt_audience}-mfa",
        "sub": str(user_id),
        "tid": str(tenant_id),
        "jti": str(uuid4()),
        "purpose": "mfa",
        "iat": now,
        "exp": expires,
    }
    token = jwt.encode(
        payload,
        request.app.state.private_key,
        algorithm="RS256",
        headers={"kid": request.app.state.jwt_kid},
    )
    return token, settings.mfa_challenge_minutes * 60


def verify_challenge_token(request: Request, token: str, settings: Settings) -> tuple[UUID, UUID]:
    try:
        payload = jwt.decode(
            token,
            request.app.state.public_key,
            algorithms=["RS256"],
            audience=f"{settings.jwt_audience}-mfa",
            issuer=settings.jwt_issuer,
        )
    except jwt.PyJWTError as exc:
        raise ApiError(
            401, "mfa_token_expired", "This sign-in attempt expired. Start again."
        ) from exc
    if payload.get("purpose") != "mfa":
        raise ApiError(401, "mfa_token_expired", "This sign-in attempt expired. Start again.")
    return UUID(str(payload["sub"])), UUID(str(payload["tid"]))


def _failure_key(user_id: UUID) -> str:
    return f"mfa:fail:{user_id}"


async def is_mfa_locked(redis: Redis | None, user_id: UUID, settings: Settings) -> bool:
    if redis is None:
        return False
    raw = await redis.get(_failure_key(user_id))
    return raw is not None and int(raw) >= settings.mfa_max_failures


async def record_mfa_failure(redis: Redis | None, user_id: UUID, settings: Settings) -> None:
    if redis is None:
        return
    key = _failure_key(user_id)
    count = await redis.incr(key)
    if count == 1:
        await redis.expire(key, settings.mfa_failure_window_minutes * 60)


async def clear_mfa_failures(redis: Redis | None, user_id: UUID) -> None:
    if redis is not None:
        await redis.delete(_failure_key(user_id))
