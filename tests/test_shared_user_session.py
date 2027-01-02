"""The shared account follows the session that a refresh rotation creates.

``regular_user`` is one account for the whole run. ``test_d06`` rotates its
refresh token until the issuer answers ``429``, and each rotation supersedes the
previous access token on a single-session issuer. The tests that follow must
present the current one.

The suites are imported inside the tests, after ``configure()``: see
``test_signature_bypass_regression``.
"""

from __future__ import annotations

from typing import Any

import pytest

from security_tests_m8 import configure


class _Rotation:
    """The issuer's answer to one refresh; without a token it is a ``429``."""

    def __init__(self, token: str | None) -> None:
        self.status_code = 429 if token is None else 200
        self.cookies = {} if token is None else {"refresh_token": f"refresh-{token}"}
        self._token = token

    def json(self) -> dict[str, str | None]:
        return {"access_token": self._token}


@pytest.fixture(autouse=True)
def _configured_service_url() -> None:
    configure(service_base_url="http://service")


def _rotate(monkeypatch: pytest.MonkeyPatch, *tokens: str | None) -> dict[str, Any]:
    """Run ``test_d06`` against an issuer that gives *tokens*; return the account."""
    from security_tests_m8.suites import universal

    answers = iter([_Rotation(token) for token in tokens])
    monkeypatch.setattr(universal.requests, "post", lambda *_a, **_k: next(answers))
    user: dict[str, Any] = {
        "email": "redteam_1@redteam-test.com",
        "token": "t1",
        "cookies": {"refresh_token": "refresh-t1"},
        "headers": {"Authorization": "Bearer t1"},
    }
    held_by_a_fixture = user["headers"]
    universal.RateLimitingSuite().test_d06_refresh_rotation_rate_limited(user)
    assert user["headers"] is held_by_a_fixture
    return user


def test_the_account_follows_the_last_rotation(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    assert _rotate(monkeypatch, "t2", "t3", None) == {
        "email": "redteam_1@redteam-test.com",
        "token": "t3",
        "cookies": {"refresh_token": "refresh-t3"},
        "headers": {"Authorization": "Bearer t3"},
    }


def test_a_refused_rotation_leaves_the_account_alone(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    user = _rotate(monkeypatch, None)

    assert user["token"] == "t1"
    assert user["cookies"] == {"refresh_token": "refresh-t1"}
    assert user["headers"] == {"Authorization": "Bearer t1"}
