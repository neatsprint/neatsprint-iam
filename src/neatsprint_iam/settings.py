from __future__ import annotations

from typing import Literal, Self

from neatsprint_lib.settings import ServiceSettings
from pydantic import model_validator


class Settings(ServiceSettings):
    service_name: str = "iam"
    api_prefix: str = "iam"

    jwt_private_key_path: str = "./.keys/jwt-private.pem"
    jwt_public_key_path: str = "./.keys/jwt-public.pem"
    access_token_minutes: int = 15
    refresh_token_days: int = 7
    password_min_length: int = 10
    login_max_failures: int = 5
    login_failure_window_minutes: int = 15

    # Account-level TOTP MFA (FR-IAM-10 / IMP-T22). "off" issues tokens normally,
    # "grace" warns required users, "on" is the public-launch posture.
    mfa_enforcement: Literal["off", "grace", "on"] = "off"
    mfa_required_roles: str = "OWNER,ADMIN"
    mfa_encryption_key: str | None = None
    mfa_issuer: str = "NeatSprint"
    mfa_challenge_minutes: int = 5
    mfa_max_failures: int = 5
    mfa_failure_window_minutes: int = 15
    mfa_recovery_codes: int = 10

    # Public API keys and outbound webhooks (P2-T14, ADR-029).
    api_key_token_minutes: int = 15
    integration_encryption_key: str | None = None
    webhook_poll_seconds: int = 5
    webhook_allow_private_hosts: bool = True
    webhook_worker_enabled: bool = True

    # Push delivery settings (P2-T10, ADR-039). Disabled until a Firebase service account is
    # configured, exactly like email; missing credentials never block the event consumer.
    push_enabled: bool = False
    fcm_service_account_json: str | None = None
    push_timeout_seconds: float = 5.0

    bootstrap_token: str | None = None
    core_internal_url: str = "http://neatsprint-core:8000"
    monitoring_internal_url: str = "http://neatsprint-monitoring:8000"
    worklog_internal_url: str = "http://neatsprint-worklog:8000"
    service_token: str | None = None
    outbox_enabled: bool = True
    outbox_stream: str = "neatsprint.events"
    events_consumer_enabled: bool = True
    events_consumer_group: str = "iam-notifications"
    web_base_url: str = "http://localhost:3000"

    device_link_ttl_seconds: int = 300
    device_link_poll_wait_seconds: int = 20
    device_link_nonce_ttl_seconds: int = 120
    device_link_start_budget: int = 10

    smtp_host: str = "mailpit"
    smtp_port: int = 1025
    smtp_from: str = "NeatSprint <no-reply@neatsprint.local>"
    # Authenticated SMTP providers (SMTP username/password plus STARTTLS on port 587 or implicit
    # TLS on port 465). Local Mailpit uses no authentication and no TLS.
    smtp_username: str | None = None
    smtp_password: str | None = None
    smtp_start_tls: bool = False
    smtp_use_tls: bool = False
    smtp_timeout_seconds: float = 10.0
    email_enabled: bool = True

    captcha_secret: str | None = None
    captcha_verify_url: str = "https://challenges.cloudflare.com/turnstile/v0/siteverify"

    google_client_id: str | None = None

    s3_endpoint: str | None = None
    s3_public_endpoint: str | None = None
    s3_bucket: str = "neatsprint"
    s3_access_key: str | None = None
    s3_secret_key: str | None = None
    s3_region: str = "us-east-1"

    @model_validator(mode="after")
    def validate_smtp_settings(self) -> Self:
        if self.smtp_start_tls and self.smtp_use_tls:
            raise ValueError("SMTP_START_TLS and SMTP_USE_TLS are mutually exclusive")
        if bool(self.smtp_username) != bool(self.smtp_password):
            raise ValueError("SMTP_USERNAME and SMTP_PASSWORD must be set together")
        return self

    @property
    def mfa_required_role_codes(self) -> frozenset[str]:
        return frozenset(
            code.strip().upper()
            for code in self.mfa_required_roles.split(",")
            if code.strip()
        )


settings = Settings()
