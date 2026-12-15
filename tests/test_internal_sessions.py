from __future__ import annotations

from collections.abc import AsyncIterator
from typing import Any

import pytest
from fastapi.testclient import TestClient
from neatsprint_lib.db import get_session

from neatsprint_iam.main import app

TENANT = "018f0a00-0000-7000-8000-000000000001"


class _FakeScalars:
    def __iter__(self) -> Any:
        return iter([])


class _FakeResult:
    rowcount = 0

    def scalars(self) -> _FakeScalars:
        return _FakeScalars()


class _FakeSession:
    async def execute(self, statement: object) -> _FakeResult:
        return _FakeResult()

    async def commit(self) -> None:
        return None


async def _fake_session() -> AsyncIterator[_FakeSession]:
    yield _FakeSession()


@pytest.fixture(autouse=True)
def _settings(monkeypatch: pytest.MonkeyPatch) -> AsyncIterator[None]:
    monkeypatch.setattr(app.state.settings, "bootstrap_token", "test-token")
    monkeypatch.setattr(app.state.settings, "service_token", "service-token")
    app.dependency_overrides[get_session] = _fake_session
    yield
    app.dependency_overrides.clear()


def test_sessions_require_the_service_token() -> None:
    client = TestClient(app)
    path = f"/internal/tenants/{TENANT}/sessions"

    assert client.delete(path).status_code == 403
    assert client.delete(path, headers={"X-Service-Token": "wrong"}).status_code == 403
    # Core calls this route with X-Service-Token; the operator bootstrap token is not accepted.
    assert (
        client.delete(path, headers={"X-Bootstrap-Token": "test-token"}).status_code == 403
    )


def test_sessions_revoke_with_the_service_token() -> None:
    response = TestClient(app).delete(
        f"/internal/tenants/{TENANT}/sessions",
        headers={"X-Service-Token": "service-token"},
    )
    assert response.status_code == 200
    assert response.json()["data"] == {"sessions_revoked": 0}
