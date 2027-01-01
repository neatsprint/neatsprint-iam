from __future__ import annotations

import logging
from email.message import EmailMessage
from typing import Any

import pytest
from pydantic import ValidationError

from neatsprint_iam.services import mailer
from neatsprint_iam.services.mailer import send_email, send_invitation
from neatsprint_iam.settings import Settings


class _Recorder:
    def __init__(self) -> None:
        self.calls: list[tuple[EmailMessage, dict[str, Any]]] = []

    async def __call__(self, message: EmailMessage, **kwargs: Any) -> tuple[dict[str, Any], str]:
        self.calls.append((message, kwargs))
        return {}, "OK"


@pytest.fixture
def recorder(monkeypatch: pytest.MonkeyPatch) -> _Recorder:
    fake = _Recorder()
    monkeypatch.setattr(mailer.aiosmtplib, "send", fake)
    return fake


async def test_mailpit_defaults_use_no_auth_or_tls(recorder: _Recorder) -> None:
    settings = Settings(email_enabled=True)

    await send_email(settings, to="user@example.test", subject="Hello", body="Body")

    assert len(recorder.calls) == 1
    message, kwargs = recorder.calls[0]
    assert message["From"] == "NeatSprint <no-reply@neatsprint.local>"
    assert message["To"] == "user@example.test"
    assert message["Subject"] == "Hello"
    assert kwargs == {
        "hostname": "mailpit",
        "port": 1025,
        "username": None,
        "password": None,
        "start_tls": False,
        "use_tls": False,
        "timeout": 10.0,
    }


async def test_zoho_starttls_uses_credentials_and_production_origin(
    recorder: _Recorder,
) -> None:
    settings = Settings(
        email_enabled=True,
        web_base_url="https://tasksapp.neatsprint.com",
        smtp_host="smtp.zoho.com",
        smtp_port=587,
        smtp_from="NeatSprint <admin@neatsprint.com>",
        smtp_username="admin@neatsprint.com",
        smtp_password="zoho-app-password",
        smtp_start_tls=True,
    )

    await send_invitation(settings, to="laksiri@neatsprint.com", token="invite-token")

    message, kwargs = recorder.calls[0]
    assert message["From"] == "NeatSprint <admin@neatsprint.com>"
    assert kwargs["hostname"] == "smtp.zoho.com"
    assert kwargs["port"] == 587
    assert kwargs["username"] == "admin@neatsprint.com"
    assert kwargs["password"] == "zoho-app-password"
    assert kwargs["start_tls"] is True
    assert kwargs["use_tls"] is False
    assert (
        "https://tasksapp.neatsprint.com/accept-invitation?token=invite-token"
        in message.get_content()
    )


async def test_port_465_uses_implicit_tls(recorder: _Recorder) -> None:
    settings = Settings(
        email_enabled=True,
        smtp_host="smtp.zoho.com",
        smtp_port=465,
        smtp_username="admin@neatsprint.com",
        smtp_password="zoho-app-password",
        smtp_use_tls=True,
    )

    await send_email(settings, to="user@example.test", subject="Hello", body="Body")

    _, kwargs = recorder.calls[0]
    assert kwargs["use_tls"] is True
    assert kwargs["start_tls"] is False


async def test_disabled_email_skips_delivery(recorder: _Recorder) -> None:
    settings = Settings(email_enabled=False)

    await send_email(settings, to="user@example.test", subject="Hello", body="Body")

    assert recorder.calls == []


async def test_delivery_failure_is_logged_and_not_raised(
    monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
) -> None:
    async def failing_send(message: EmailMessage, **kwargs: Any) -> None:
        raise RuntimeError("smtp unavailable")

    monkeypatch.setattr(mailer.aiosmtplib, "send", failing_send)
    settings = Settings(email_enabled=True)

    with caplog.at_level(logging.ERROR):
        await send_email(settings, to="user@example.test", subject="Hello", body="Body")

    assert "email_delivery_failed" in caplog.text


def test_tls_modes_are_mutually_exclusive() -> None:
    with pytest.raises(ValidationError, match="mutually exclusive"):
        Settings(smtp_start_tls=True, smtp_use_tls=True)


@pytest.mark.parametrize(
    ("username", "password"),
    [("admin@neatsprint.com", None), (None, "zoho-app-password")],
)
def test_smtp_credentials_must_be_configured_together(
    username: str | None, password: str | None
) -> None:
    with pytest.raises(ValidationError, match="must be set together"):
        Settings(smtp_username=username, smtp_password=password)


def test_smtp_environment_variables_are_loaded(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("SMTP_HOST", "smtp.zoho.com")
    monkeypatch.setenv("SMTP_PORT", "587")
    monkeypatch.setenv("SMTP_FROM", "NeatSprint <admin@neatsprint.com>")
    monkeypatch.setenv("SMTP_USERNAME", "admin@neatsprint.com")
    monkeypatch.setenv("SMTP_PASSWORD", "zoho-app-password")
    monkeypatch.setenv("SMTP_START_TLS", "true")
    monkeypatch.setenv("SMTP_USE_TLS", "false")

    settings = Settings()

    assert settings.smtp_host == "smtp.zoho.com"
    assert settings.smtp_port == 587
    assert settings.smtp_from == "NeatSprint <admin@neatsprint.com>"
    assert settings.smtp_username == "admin@neatsprint.com"
    assert settings.smtp_password == "zoho-app-password"
    assert settings.smtp_start_tls is True
    assert settings.smtp_use_tls is False
