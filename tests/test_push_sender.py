"""FCM push sender tests (`P2-T10`)."""

from __future__ import annotations

import json
import uuid

import httpx
import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa

from neatsprint_iam.services import push_delivery
from neatsprint_iam.services.push_sender import (
    FcmSender,
    PushMessage,
    ServiceAccount,
    build_message,
    is_unregistered,
    load_service_account,
)
from neatsprint_iam.settings import Settings


@pytest.fixture(scope="module")
def private_key() -> str:
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    return key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.NoEncryption(),
    ).decode()


def account(private_key: str) -> ServiceAccount:
    return ServiceAccount(
        project_id="neatsprint-test",
        client_email="push@neatsprint-test.iam.gserviceaccount.com",
        private_key=private_key,
    )


CREDENTIALS = {
    "project_id": "neatsprint-test",
    "client_email": "push@neatsprint-test.iam.gserviceaccount.com",
    "private_key": "-----BEGIN PRIVATE KEY-----\nnot-a-real-key\n-----END PRIVATE KEY-----\n",
}


def test_load_service_account_parses_valid_json() -> None:
    parsed = load_service_account(json.dumps(CREDENTIALS))
    assert parsed is not None
    assert parsed.project_id == "neatsprint-test"
    assert parsed.token_uri == "https://oauth2.googleapis.com/token"


def test_load_service_account_rejects_missing_and_malformed_input() -> None:
    assert load_service_account(None) is None
    assert load_service_account("   ") is None
    assert load_service_account("not json") is None
    assert load_service_account(json.dumps({"project_id": "x"})) is None


def test_load_service_account_honours_custom_token_uri() -> None:
    payload = {**CREDENTIALS, "token_uri": "https://example.test/token"}
    parsed = load_service_account(json.dumps(payload))
    assert parsed is not None
    assert parsed.token_uri == "https://example.test/token"


def test_build_message_carries_the_link_for_deep_routing(private_key: str) -> None:
    message = build_message(
        account(private_key),
        "device-token",
        PushMessage(
            title="AUTH-1 assigned to you",
            body="Sign-in page",
            link="/projects/abc/backlog?item=def",
            type="ITEM_ASSIGNED",
        ),
    )
    body = message["message"]
    assert body["token"] == "device-token"
    assert body["notification"] == {"title": "AUTH-1 assigned to you", "body": "Sign-in page"}
    assert body["data"] == {
        "type": "ITEM_ASSIGNED",
        "link": "/projects/abc/backlog?item=def",
    }
    assert body["android"]["priority"] == "HIGH"
    assert body["android"]["notification"]["channel_id"] == "work"


def test_build_message_omits_empty_optional_fields(private_key: str) -> None:
    message = build_message(
        account(private_key),
        "device-token",
        PushMessage(title="Reminder", body=None, link=None, type="SPRINT_REMINDER"),
    )
    body = message["message"]
    assert "body" not in body["notification"]
    assert body["data"] == {"type": "SPRINT_REMINDER"}


@pytest.mark.parametrize(
    ("status", "payload", "expected"),
    [
        (404, {}, True),
        (500, {}, False),
        (400, {"error": {"details": [{"errorCode": "UNREGISTERED"}]}}, True),
        (400, {"error": {"details": [{"errorCode": "INVALID_ARGUMENT"}]}}, False),
        (400, {"error": {"details": "nope"}}, False),
    ],
)
def test_is_unregistered(status: int, payload: dict[str, object], expected: bool) -> None:
    response = httpx.Response(status, json=payload)
    assert is_unregistered(response) is expected


def test_is_unregistered_handles_non_json() -> None:
    response = httpx.Response(400, text="<html>bad request</html>")
    assert is_unregistered(response) is False


@pytest.mark.asyncio
async def test_sender_exchanges_credentials_once_and_posts(private_key: str) -> None:
    calls: list[httpx.Request] = []
    tokens_issued = 0

    def handler(request: httpx.Request) -> httpx.Response:
        nonlocal tokens_issued
        calls.append(request)
        if request.url.path == "/token":
            tokens_issued += 1
            return httpx.Response(200, json={"access_token": "ya29.test", "expires_in": 3600})
        return httpx.Response(200, json={"name": "projects/neatsprint-test/messages/1"})

    now = [1_700_000_000.0]
    sender = FcmSender(
        account(private_key),
        transport=httpx.MockTransport(handler),
        now=lambda: now[0],
    )
    message = PushMessage(title="Hi", body=None, link=None, type="ITEM_ASSIGNED")

    first = await sender.send("device-a", message)
    second = await sender.send("device-b", message)

    assert first.status_code == 200
    assert second.status_code == 200
    assert tokens_issued == 1, "the access token must be cached between sends"

    token_request, *sends = calls
    assert token_request.url == "https://oauth2.googleapis.com/token"
    assert "jwt-bearer" in (token_request.content.decode())
    for request in sends:
        assert request.url.path == "/v1/projects/neatsprint-test/messages:send"
        assert request.headers["authorization"] == "Bearer ya29.test"
        assert request.headers["content-type"] == "application/json"

    # Past the token lifetime, a new token is minted.
    now[0] += 3_700
    await sender.send("device-c", message)
    assert tokens_issued == 2


def test_sender_for_returns_none_without_credentials() -> None:
    push_delivery.reset_senders()
    settings = Settings(push_enabled=True, fcm_service_account_json=None)
    assert push_delivery.sender_for(settings) is None


def test_sender_for_caches_by_account() -> None:
    push_delivery.reset_senders()
    settings = Settings(push_enabled=True, fcm_service_account_json=json.dumps(CREDENTIALS))
    first = push_delivery.sender_for(settings)
    second = push_delivery.sender_for(settings)
    assert first is not None
    assert first is second
    push_delivery.reset_senders()


@pytest.mark.asyncio
async def test_send_push_for_user_skips_when_disabled() -> None:
    push_delivery.reset_senders()
    settings = Settings(push_enabled=False)

    class NeverUsedSession:
        async def execute(self, *args: object, **kwargs: object) -> object:
            raise AssertionError("the database must not be touched when push is disabled")

    result = await push_delivery.send_push_for_user(
        settings,
        NeverUsedSession(),  # type: ignore[arg-type]
        tenant_id=uuid.UUID(int=1),
        user_id=uuid.UUID(int=2),
        message=PushMessage(title="Hi", body=None, link=None, type="ITEM_ASSIGNED"),
    )
    assert (result.sent, result.skipped, result.removed) == (0, 0, 0)
