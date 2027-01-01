"""Transactional email helpers (Mailpit locally, SES/SMTP elsewhere)."""

from __future__ import annotations

import logging
from email.message import EmailMessage

import aiosmtplib

from neatsprint_iam.settings import Settings

logger = logging.getLogger(__name__)


async def send_email(
    settings: Settings,
    *,
    to: str,
    subject: str,
    body: str,
    html: str | None = None,
) -> None:
    if not settings.email_enabled:
        return
    message = EmailMessage()
    message["From"] = settings.smtp_from
    message["To"] = to
    message["Subject"] = subject
    message.set_content(body)
    if html:
        message.add_alternative(html, subtype="html")
    try:
        await aiosmtplib.send(
            message,
            hostname=settings.smtp_host,
            port=settings.smtp_port,
            username=settings.smtp_username or None,
            password=settings.smtp_password or None,
            start_tls=settings.smtp_start_tls,
            use_tls=settings.smtp_use_tls,
            timeout=settings.smtp_timeout_seconds,
        )
    except Exception:  # noqa: BLE001 - email failure must not break the API
        logger.exception("email_delivery_failed", extra={"to": to, "subject": subject})


async def send_invitation(settings: Settings, *, to: str, token: str) -> None:
    link = f"{settings.web_base_url}/accept-invitation?token={token}"
    await send_email(
        settings,
        to=to,
        subject="You have been invited to NeatSprint",
        body=(
            "You have been invited to join a NeatSprint workspace.\n\n"
            f"Accept the invitation: {link}\n\n"
            "If you were not expecting this, you can ignore this email."
        ),
    )


async def send_password_reset(settings: Settings, *, to: str, token: str) -> None:
    link = f"{settings.web_base_url}/reset-password?token={token}"
    await send_email(
        settings,
        to=to,
        subject="Reset your NeatSprint password",
        body=(
            "A password reset was requested for your account.\n\n"
            f"Reset your password: {link}\n\n"
            "The link expires in 30 minutes. If you did not request it, ignore this email."
        ),
    )


async def send_device_link_notice(
    settings: Settings, *, to: str, device_name: str, ip: str | None
) -> None:
    await send_email(
        settings,
        to=to,
        subject="New device signed in to NeatSprint",
        body=(
            "A desktop agent was just linked to your account.\n\n"
            f"Device: {device_name}\n"
            f"Address: {ip or 'unknown'}\n\n"
            "If this was you, no action is needed. If it was not, revoke the device and change "
            "your password immediately."
        ),
    )
