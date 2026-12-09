"""FCM HTTP v1 push delivery (`P2-T10`).

The push-token registry (`P2-T07`) already stores each device's FCM/APNs token. This module
turns a notification into an FCM message and posts it with an OAuth2 access token minted from
the service account.

Design notes:

- Disabled unless credentials are configured, exactly like email: a missing service account
  logs `push_delivery_skipped` and never blocks the request or the event consumer.
- Tokens are bearer secrets: they are never logged, and FCM's `UNREGISTERED`/404 answer deletes
  the stale registry row.
- APNs tokens are stored by the registry but not sent here; iOS delivery goes through APNs with
  its own key. Revisit when the iOS release build exists (`P2-T13`).
"""

from __future__ import annotations

import json
import logging
import time
from dataclasses import dataclass
from typing import Any

import httpx
import jwt

logger = logging.getLogger(__name__)

FCM_SCOPE = "https://www.googleapis.com/auth/firebase.messaging"
DEFAULT_TOKEN_URI = "https://oauth2.googleapis.com/token"  # noqa: S105 - public endpoint
FCM_ENDPOINT = "https://fcm.googleapis.com/v1/projects/{project_id}/messages:send"
TOKEN_SKEW_SECONDS = 60


@dataclass(frozen=True)
class ServiceAccount:
    project_id: str
    client_email: str
    private_key: str
    token_uri: str = DEFAULT_TOKEN_URI


@dataclass(frozen=True)
class PushMessage:
    """One notification, mirrored from the in-app row."""

    title: str
    body: str | None
    link: str | None
    type: str


def load_service_account(raw: str | None) -> ServiceAccount | None:
    """Parse the service-account JSON, returning `None` for missing or malformed input."""
    if not raw or not raw.strip():
        return None
    try:
        data = json.loads(raw)
    except ValueError:
        logger.warning("fcm_credentials_invalid", extra={"reason": "not_json"})
        return None
    if not isinstance(data, dict):
        return None
    project_id = data.get("project_id")
    client_email = data.get("client_email")
    private_key = data.get("private_key")
    if not (
        isinstance(project_id, str)
        and isinstance(client_email, str)
        and isinstance(private_key, str)
    ):
        logger.warning("fcm_credentials_invalid", extra={"reason": "missing_fields"})
        return None
    token_uri = data.get("token_uri")
    return ServiceAccount(
        project_id=project_id,
        client_email=client_email,
        private_key=private_key,
        token_uri=token_uri if isinstance(token_uri, str) and token_uri else DEFAULT_TOKEN_URI,
    )


def build_message(account: ServiceAccount, token: str, message: PushMessage) -> dict[str, Any]:
    """FCM v1 message body for one device token.

    `data` carries the deep link for the mobile router; `notification` renders when the app is
    backgrounded. Values in `data` must be strings.
    """
    notification: dict[str, str] = {"title": message.title}
    if message.body:
        notification["body"] = message.body
    data = {"type": message.type}
    if message.link:
        data["link"] = message.link
    return {
        "message": {
            "token": token,
            "notification": notification,
            "data": data,
            "android": {
                "priority": "HIGH",
                "notification": {"channel_id": "work"},
            },
        }
    }


def _signed_assertion(account: ServiceAccount, now: float) -> str:
    issued_at = int(now)
    return jwt.encode(
        {
            "iss": account.client_email,
            "scope": FCM_SCOPE,
            "aud": account.token_uri,
            "iat": issued_at,
            "exp": issued_at + 3600,
        },
        account.private_key,
        algorithm="RS256",
    )


def is_unregistered(response: httpx.Response) -> bool:
    """FCM answers 404 for tokens the app uninstalled or that were rotated away."""
    if response.status_code == 404:
        return True
    if response.status_code != 400:
        return False
    try:
        body = response.json()
    except ValueError:
        return False
    error = body.get("error") if isinstance(body, dict) else None
    details = error.get("details") if isinstance(error, dict) else None
    if not isinstance(details, list):
        return False
    return any(
        isinstance(detail, dict) and detail.get("errorCode") == "UNREGISTERED"
        for detail in details
    )


class FcmSender:
    """Sends one FCM message per call, caching the OAuth2 access token."""

    def __init__(
        self,
        account: ServiceAccount,
        *,
        transport: httpx.AsyncBaseTransport | None = None,
        now: Any = time.time,
        timeout: float = 5.0,
    ) -> None:
        self.account = account
        self._transport = transport
        self._now = now
        self._timeout = timeout
        self._token: str | None = None
        self._token_expires_at = 0.0

    async def access_token(self) -> str:
        now = float(self._now())
        if self._token is not None and now < self._token_expires_at - TOKEN_SKEW_SECONDS:
            return self._token
        assertion = _signed_assertion(self.account, now)
        async with httpx.AsyncClient(timeout=self._timeout, transport=self._transport) as client:
            response = await client.post(
                self.account.token_uri,
                data={
                    "grant_type": "urn:ietf:params:oauth:grant-type:jwt-bearer",
                    "assertion": assertion,
                },
            )
        if response.status_code >= 400:
            raise PushDeliveryError(f"token exchange failed ({response.status_code})")
        payload = response.json()
        token = payload.get("access_token")
        if not isinstance(token, str) or not token:
            raise PushDeliveryError("token exchange returned no access_token")
        expires_in = payload.get("expires_in")
        lifetime = float(expires_in) if isinstance(expires_in, (int, float)) else 3600.0
        self._token = token
        self._token_expires_at = now + lifetime
        return token

    async def send(self, token: str, message: PushMessage) -> httpx.Response:
        access_token = await self.access_token()
        body = build_message(self.account, token, message)
        async with httpx.AsyncClient(timeout=self._timeout, transport=self._transport) as client:
            return await client.post(
                FCM_ENDPOINT.format(project_id=self.account.project_id),
                json=body,
                headers={"Authorization": f"Bearer {access_token}"},
            )


class PushDeliveryError(RuntimeError):
    """Raised when FCM rejects the request or the credentials cannot mint a token."""
