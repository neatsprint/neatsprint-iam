from __future__ import annotations

from uuid import uuid4

from neatsprint_iam.services.privacy import anonymised_email


def test_anonymised_email_is_stable_and_non_routable() -> None:
    user_id = uuid4()

    email = anonymised_email(user_id)

    assert email == anonymised_email(user_id)
    assert email.startswith("erased+")
    assert email.endswith("@erased.neatsprint.invalid")
    assert str(user_id) in email
