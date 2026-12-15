from __future__ import annotations

from datetime import datetime
from typing import Literal
from uuid import UUID

from pydantic import BaseModel, EmailStr, Field


class DeviceInfo(BaseModel):
    name: str | None = Field(default=None, max_length=120)
    platform: str | None = Field(default=None, max_length=32)
    app_version: str | None = Field(default=None, max_length=32)


class LoginRequest(BaseModel):
    email: EmailStr
    password: str = Field(min_length=1, max_length=256)
    device: DeviceInfo | None = None
    captcha_token: str | None = None


class DeviceSessionRequest(BaseModel):
    device_id: UUID


class RefreshRequest(BaseModel):
    refresh_token: str = Field(min_length=16, max_length=512)


class ForgotPasswordRequest(BaseModel):
    email: EmailStr
    captcha_token: str | None = None


class ResetPasswordRequest(BaseModel):
    token: str = Field(min_length=16, max_length=512)
    password: str = Field(min_length=10, max_length=256)
    captcha_token: str | None = None


class ProfileUpdateRequest(BaseModel):
    first_name: str = Field(min_length=1, max_length=80)
    last_name: str = Field(default="", max_length=80)


class ChangePasswordRequest(BaseModel):
    current_password: str = Field(min_length=1, max_length=256)
    new_password: str = Field(min_length=10, max_length=256)


class GoogleLoginRequest(BaseModel):
    id_token: str = Field(min_length=20, max_length=8192)
    device: DeviceInfo | None = None
    captcha_token: str | None = None


class SessionOut(BaseModel):
    id: UUID
    device_id: str | None
    ip: str | None
    user_agent: str | None
    created_at: datetime
    last_used_at: datetime | None
    expires_at: datetime
    current: bool


class SessionUser(BaseModel):
    id: UUID
    email: str
    full_name: str
    tenant_id: UUID
    roles: list[str]
    permissions: list[str]


class TokenPair(BaseModel):
    access_token: str
    token_type: str = "Bearer"  # noqa: S105 - token type, not a secret
    expires_in: int
    refresh_token: str
    user: SessionUser


class ProfileOut(BaseModel):
    id: UUID
    email: str
    full_name: str
    first_name: str = ""
    last_name: str = ""
    tenant_id: UUID
    status: str
    job_title: str | None
    timezone: str
    locale: str
    roles: list[str]
    permissions: list[str]
    last_login_at: datetime | None
    has_password: bool = True
    mfa_required: bool = False
    mfa_enrolled: bool = False
    # Relative path to the current avatar; null until the user sets one.
    avatar_url: str | None = None


class MfaStatusOut(BaseModel):
    enrolled: bool
    confirmed: bool
    required: bool
    enforcement: Literal["off", "grace", "on"]
    recovery_codes_remaining: int


class MfaStartOut(BaseModel):
    secret: str
    otpauth_url: str
    qr_svg: str


class MfaConfirmRequest(BaseModel):
    code: str = Field(min_length=6, max_length=8)


class MfaConfirmOut(BaseModel):
    recovery_codes: list[str]


class MfaCodeRequest(BaseModel):
    code: str = Field(min_length=6, max_length=8)


class MfaPasswordCodeRequest(BaseModel):
    password: str | None = Field(default=None, max_length=256)
    code: str = Field(min_length=6, max_length=8)


class MfaLoginRequest(BaseModel):
    mfa_token: str = Field(min_length=20, max_length=4096)
    code: str | None = Field(default=None, max_length=32)
    recovery_code: str | None = Field(default=None, max_length=32)
    device: DeviceInfo | None = None


class MfaChallengeOut(BaseModel):
    mfa_required: bool = True
    mfa_token: str
    expires_in: int


class PushTokenRegister(BaseModel):
    token: str = Field(min_length=16, max_length=512)
    provider: Literal["FCM", "APNS", "WEB"]
    platform: str = Field(min_length=2, max_length=16)
    device_name: str | None = Field(default=None, max_length=120)


class PushTokenOut(BaseModel):
    id: UUID
    provider: str
    platform: str
    device_name: str | None
    last_seen_at: datetime
    created_at: datetime


class UserOut(BaseModel):
    id: UUID
    email: str
    full_name: str
    status: str
    job_title: str | None
    roles: list[str]
    last_login_at: datetime | None


class AssignRolesRequest(BaseModel):
    role_ids: list[UUID] = Field(min_length=1)


class AvatarPresignRequest(BaseModel):
    content_type: str = Field(min_length=3, max_length=64)


class AvatarConfirmRequest(BaseModel):
    object_key: str = Field(min_length=10, max_length=512)


class AvatarOut(BaseModel):
    avatar_url: str


class InvitationCreate(BaseModel):
    email: EmailStr
    role_ids: list[UUID] = Field(min_length=1)
    team_ids: list[UUID] = Field(default_factory=list)


class InvitationAccept(BaseModel):
    token: str = Field(min_length=16, max_length=512)
    full_name: str = Field(min_length=1, max_length=160)
    password: str = Field(min_length=10, max_length=256)
    device: DeviceInfo | None = None
    captcha_token: str | None = None


class InvitationOut(BaseModel):
    id: UUID
    email: str
    role_ids: list[UUID]
    team_ids: list[UUID]
    expires_at: datetime
    accepted_at: datetime | None
    revoked_at: datetime | None
    dev_token: str | None = None


class RoleOut(BaseModel):
    id: UUID
    code: str
    name: str
    description: str | None
    is_system: bool
    permissions: list[str]


class RoleCreate(BaseModel):
    code: str = Field(pattern=r"^[A-Z][A-Z0-9_]{1,31}$")
    name: str = Field(min_length=1, max_length=80)
    description: str | None = Field(default=None, max_length=500)
    permissions: list[str] = Field(min_length=1)


class RoleUpdate(BaseModel):
    name: str | None = Field(default=None, min_length=1, max_length=80)
    description: str | None = Field(default=None, max_length=500)
    permissions: list[str] | None = None


class PermissionOut(BaseModel):
    code: str
    description: str | None


class BootstrapUserRequest(BaseModel):
    tenant_id: UUID
    email: EmailStr
    full_name: str
    password: str = Field(min_length=10, max_length=256)
    role_codes: list[str] = Field(default_factory=lambda: ["MEMBER"])


class UserLookupRequest(BaseModel):
    tenant_id: UUID
    user_ids: list[UUID] = Field(min_length=1, max_length=200)


class DeviceLinkStartRequest(BaseModel):
    device_name: str = Field(min_length=1, max_length=64)
    platform: Literal["WINDOWS", "MACOS", "LINUX"]
    public_key: str = Field(min_length=40, max_length=128)
    code_challenge: str = Field(min_length=43, max_length=43)
    agent_version: str | None = Field(default=None, max_length=32)


class DeviceLinkApproveRequest(BaseModel):
    user_code: str = Field(min_length=8, max_length=16)
    decision: Literal["APPROVE", "DENY"]


class DeviceLinkPollRequest(BaseModel):
    link_id: UUID
    code_verifier: str = Field(min_length=32, max_length=128)


class ApiKeyCreate(BaseModel):
    name: str = Field(min_length=1, max_length=120)
    scopes: list[str] = Field(min_length=1, max_length=64)
    expires_in_days: int | None = Field(default=None, ge=1, le=365)


class ApiKeyOut(BaseModel):
    id: UUID
    name: str
    prefix: str
    scopes: list[str]
    owner_id: UUID
    created_at: datetime
    last_used_at: datetime | None
    expires_at: datetime | None
    revoked_at: datetime | None
    status: str


class ApiKeyCreated(ApiKeyOut):
    key: str


class ApiKeyExchangeOut(BaseModel):
    access_token: str
    token_type: str = "bearer"  # noqa: S105 - OAuth token type, not a secret
    expires_in: int
    scopes: list[str]
    tenant_id: UUID


class WebhookCreate(BaseModel):
    name: str = Field(min_length=1, max_length=120)
    url: str = Field(min_length=8, max_length=1024)
    description: str | None = Field(default=None, max_length=500)
    event_types: list[str] = Field(min_length=1, max_length=32)
    active: bool = True


class WebhookUpdate(BaseModel):
    name: str | None = Field(default=None, min_length=1, max_length=120)
    url: str | None = Field(default=None, min_length=8, max_length=1024)
    description: str | None = Field(default=None, max_length=500)
    event_types: list[str] | None = Field(default=None, min_length=1, max_length=32)
    active: bool | None = None


class WebhookOut(BaseModel):
    id: UUID
    name: str
    url: str
    description: str | None
    event_types: list[str]
    active: bool
    created_at: datetime
    last_delivery_at: datetime | None = None
    last_delivery_status: str | None = None


class WebhookCreated(WebhookOut):
    secret: str


class WebhookDeliveryOut(BaseModel):
    id: UUID
    event_id: UUID
    event_type: str
    status: str
    attempts: int
    response_status: int | None
    last_error: str | None
    next_attempt_at: datetime
    delivered_at: datetime | None
    created_at: datetime


class NotificationPreferenceOut(BaseModel):
    type: str
    label: str
    description: str
    in_app: bool
    email: bool


class NotificationPreferenceUpdate(BaseModel):
    in_app: bool
    email: bool
