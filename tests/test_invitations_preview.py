from __future__ import annotations

from collections.abc import AsyncIterator
from datetime import UTC, datetime, timedelta
from types import SimpleNamespace
from typing import Any

import pytest
from fastapi.testclient import TestClient

from neatsprint_iam.api.deps import get_tenant_optional_session
from neatsprint_iam.main import app

TENANT = "018f0a00-0000-7000-8000-000000000001"


class _Result:
    def __init__(self, value: Any) -> None:
        self.value = value

    def scalar_one_or_none(self) -> Any:
        return self.value


class _Session:
    def __init__(self, value: Any) -> None:
        self.value = value

    async def execute(self, statement: object) -> _Result:
        return _Result(self.value)


def _invitation(**overrides: Any) -> SimpleNamespace:
    values: dict[str, Any] = {
        "email": "new@acme-labs.com",
        "tenant_id": TENANT,
        "expires_at": datetime.now(tz=UTC) + timedelta(days=1),
        "accepted_at": None,
        "revoked_at": None,
    }
    values.update(overrides)
    return SimpleNamespace(**values)


@pytest.fixture(autouse=True)
def _settings(monkeypatch: pytest.MonkeyPatch) -> None:
    # No Core token, so the tenant-name lookup is skipped in the unit test.
    monkeypatch.setattr(app.state.settings, "service_token", None)
    monkeypatch.setattr(app.state.settings, "bootstrap_token", None)
    yield
    app.dependency_overrides.clear()


def _client(invitation: Any) -> TestClient:
    async def _session() -> AsyncIterator[_Session]:
        yield _Session(invitation)

    app.dependency_overrides[get_tenant_optional_session] = _session
    return TestClient(app)


def _preview(invitation: Any, invite_code: str = "invite-code") -> Any:
    return _client(invitation).get(
        "/api/v1/iam/invitations/preview", params={"token": invite_code}
    )


def test_preview_returns_the_invited_email_and_status() -> None:
    response = _preview(_invitation())
    assert response.status_code == 200
    data = response.json()["data"]
    assert data["email"] == "new@acme-labs.com"
    assert data["status"] == "VALID"
    assert data["tenant_name"] is None


def test_preview_reports_a_used_invitation() -> None:
    response = _preview(_invitation(accepted_at=datetime.now(tz=UTC)))
    assert response.status_code == 200
    assert response.json()["data"]["status"] == "USED"


def test_preview_reports_an_expired_invitation() -> None:
    response = _preview(
        _invitation(expires_at=datetime.now(tz=UTC) - timedelta(minutes=1))
    )
    assert response.status_code == 200
    assert response.json()["data"]["status"] == "EXPIRED"


def test_preview_rejects_an_unknown_token() -> None:
    response = _preview(None, invite_code="unknown")
    assert response.status_code == 404
