from __future__ import annotations

import json
from types import SimpleNamespace
from uuid import UUID, uuid4

import pytest
from pydantic import ValidationError

from neatsprint_iam.services import event_consumer
from neatsprint_iam.services.assignment_email import (
    AssignmentNotice,
    render_assignment_digest,
)
from neatsprint_iam.settings import Settings

TENANT_ID: UUID = uuid4()
ASSIGNEE_ID: UUID = uuid4()
PROJECT_ID: UUID = uuid4()
SETTINGS = Settings(email_enabled=False)


class _FakeResult:
    def __init__(self, scalars: list[object] | None = None) -> None:
        self._scalars = scalars or []

    def first(self) -> None:
        return None

    def scalars(self) -> list[object]:
        return self._scalars


class _FakeSession:
    def __init__(
        self, user: object | None = None, preferences: list[object] | None = None
    ) -> None:
        self.user = user
        self.preferences = preferences or []
        self.added: list[object] = []
        self.committed = False

    async def execute(self, statement: object) -> _FakeResult:
        return _FakeResult(self.preferences)

    async def get(self, model: object, key: object) -> object | None:
        return self.user

    def add(self, instance: object) -> None:
        self.added.append(instance)

    async def commit(self) -> None:
        self.committed = True

    async def rollback(self) -> None:
        return None


def _user() -> SimpleNamespace:
    return SimpleNamespace(
        tenant_id=TENANT_ID,
        deleted_at=None,
        full_name="Mia Member",
        email="mia@example.test",
    )


def _assignment_fields(**overrides: str) -> dict[str, str]:
    values = {
        "event_type": "item.assigned",
        "event_id": str(uuid4()),
        "tenant_id": str(TENANT_ID),
        "actor_id": str(uuid4()),
        "data": json.dumps(
            {
                "item_id": str(uuid4()),
                "project_id": str(PROJECT_ID),
                "project_name": "Authentication",
                "key": "AUTH-1",
                "title": "Device-bound sessions",
                "assignee_id": str(ASSIGNEE_ID),
            }
        ),
    }
    values.update(overrides)
    return values


async def test_assignment_event_creates_notification() -> None:
    session = _FakeSession(_user())
    fields = _assignment_fields()

    created = await event_consumer.handle_event(session, fields, SETTINGS)

    assert created is True
    assert session.committed is True
    assert len(session.added) == 1
    notification = session.added[0]
    assert notification.user_id == ASSIGNEE_ID
    assert "AUTH-1" in notification.title
    # The item id rides on the link so the mobile app can open the item, not just the backlog.
    assert notification.link == (
        f"/projects/{PROJECT_ID}/backlog?item={json.loads(fields['data'])['item_id']}"
    )


async def test_assignment_event_pushes_to_the_assignee(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    pushes: list[tuple[object, object, object]] = []

    async def record_push(settings: object, session: object, **kwargs: object) -> None:
        pushes.append((kwargs["tenant_id"], kwargs["user_id"], kwargs["message"]))

    monkeypatch.setattr(event_consumer, "send_push_for_user", record_push)
    fields = _assignment_fields()
    payload = json.loads(fields["data"])
    session = _FakeSession(_user())

    created = await event_consumer.handle_event(session, fields, SETTINGS)

    assert created is True
    assert len(pushes) == 1
    tenant_id, user_id, message = pushes[0]
    assert tenant_id == TENANT_ID
    assert user_id == ASSIGNEE_ID
    assert message.type == "ITEM_ASSIGNED"
    assert message.title == "AUTH-1 assigned to you"
    assert message.body == "Device-bound sessions"
    assert message.link == f"/projects/{PROJECT_ID}/backlog?item={payload['item_id']}"


async def test_self_assignment_is_ignored() -> None:
    actor = uuid4()
    fields = _assignment_fields(actor_id=str(actor))
    payload = json.loads(fields["data"])
    payload["assignee_id"] = str(actor)
    fields["data"] = json.dumps(payload)
    session = _FakeSession(_user())

    assert await event_consumer.handle_event(session, fields, SETTINGS) is False
    assert session.added == []


async def test_unknown_assignee_is_ignored() -> None:
    session = _FakeSession(None)

    assert await event_consumer.handle_event(session, _assignment_fields(), SETTINGS) is False
    assert session.added == []


async def test_other_events_are_ignored() -> None:
    session = _FakeSession(_user())

    assert (
        await event_consumer.handle_event(
            session, _assignment_fields(event_type="item.created"), SETTINGS
        )
        is False
    )
    assert session.added == []


def _notice(key: str = "AUTH-1") -> AssignmentNotice:
    return AssignmentNotice(
        item_key=key,
        item_title="Device-bound sessions",
        project_name="Authentication",
        link="https://app.neatsprint.test/projects/1/backlog",
    )


def test_assignment_email_handles_a_single_item() -> None:
    content = render_assignment_digest(
        recipient_name="Mia Member",
        actor_name="Olivia Owner",
        notices=[_notice()],
        settings_url="https://app.neatsprint.test/settings",
    )

    assert content.subject == "1 item assigned to you"
    assert "AUTH-1 Device-bound sessions" in content.text
    assert "https://app.neatsprint.test/projects/1/backlog" in content.text


def test_assignment_email_batches_and_escapes() -> None:
    notice = AssignmentNotice(
        item_key="AUTH-2",
        item_title="<script>alert(1)</script>",
        project_name="Authentication & Access",
        link="https://app.neatsprint.test/projects/1/backlog",
    )
    content = render_assignment_digest(
        recipient_name="Mia Member",
        actor_name="Olivia Owner",
        notices=[_notice(), notice],
        settings_url="https://app.neatsprint.test/settings",
    )

    assert content.subject == "2 items assigned to you"
    assert "&lt;script&gt;" in content.html
    assert "<script>" not in content.html


def test_assignment_email_requires_absolute_links() -> None:
    bad = AssignmentNotice(
        item_key="AUTH-3",
        item_title="Relative",
        project_name="Authentication",
        link="/projects/1/backlog",
    )
    with pytest.raises(ValueError):
        render_assignment_digest(
            recipient_name="Mia",
            actor_name="Olivia",
            notices=[bad],
            settings_url="https://app.neatsprint.test/settings",
        )
    with pytest.raises(ValueError):
        render_assignment_digest(
            recipient_name="Mia",
            actor_name="Olivia",
            notices=[],
            settings_url="https://app.neatsprint.test/settings",
        )


async def test_assignment_event_sends_digest_email(monkeypatch: pytest.MonkeyPatch) -> None:
    captured: dict[str, object] = {}

    async def fake_send(
        settings: object,
        *,
        to: str,
        subject: str,
        body: str,
        html: str | None = None,
    ) -> None:
        captured.update({"to": to, "subject": subject, "body": body, "html": html})

    monkeypatch.setattr(event_consumer, "send_email", fake_send)
    settings = Settings(email_enabled=True, web_base_url="https://app.neatsprint.test")
    session = _FakeSession(_user())

    created = await event_consumer.handle_event(session, _assignment_fields(), settings)

    assert created is True
    assert captured["to"] == "mia@example.test"
    assert captured["subject"] == "1 item assigned to you"
    assert "Authentication" in str(captured["body"])
    assert "https://app.neatsprint.test/projects/" in str(captured["body"])


def test_push_token_provider_is_validated() -> None:
    from neatsprint_iam.api.schemas import PushTokenRegister

    token = PushTokenRegister(token="t" * 20, provider="FCM", platform="ANDROID")
    assert token.provider == "FCM"
    with pytest.raises(ValidationError):
        PushTokenRegister(token="t" * 20, provider="SMS", platform="IOS")


async def test_disabled_preferences_skip_notification_and_email() -> None:
    preferences = [SimpleNamespace(type="ITEM_ASSIGNED", in_app=False, email=False)]
    session = _FakeSession(_user(), preferences)

    assert await event_consumer.handle_event(session, _assignment_fields(), SETTINGS) is False
    assert session.added == []
    assert session.committed is False


async def test_email_only_preference_sends_without_in_app(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    captured: dict[str, object] = {}

    async def fake_send(
        settings: object,
        *,
        to: str,
        subject: str,
        body: str,
        html: str | None = None,
    ) -> None:
        captured["to"] = to

    monkeypatch.setattr(event_consumer, "send_email", fake_send)
    preferences = [SimpleNamespace(type="ITEM_ASSIGNED", in_app=False, email=True)]
    session = _FakeSession(_user(), preferences)
    settings = Settings(email_enabled=True, web_base_url="https://app.neatsprint.test")

    assert await event_consumer.handle_event(session, _assignment_fields(), settings) is True
    assert session.added == []
    assert captured["to"] == "mia@example.test"
