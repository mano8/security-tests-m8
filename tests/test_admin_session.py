"""The shared admin token is re-minted after the suite's own admin logins (#53)."""

from __future__ import annotations

import pytest

from security_tests_m8._admin_session import ADMIN_SESSION, AdminSession, is_admin_login

_BASE = "https://localhost:4430/user"
_ADMIN = "tester@example.com"


def _login_sequence(*tokens: str):
    issued = iter(tokens)
    return lambda: next(issued)


class TestIsAdminLogin:
    def _check(self, **overrides: object) -> bool:
        args: dict[str, object] = {
            "method": "POST",
            "url": f"{_BASE}/login/access-token",
            "data": {"username": _ADMIN, "password": "x"},
            "status_code": 200,
        }
        args.update(overrides)
        return is_admin_login(
            args["method"],  # type: ignore[arg-type]
            args["url"],
            args["data"],
            args["status_code"],  # type: ignore[arg-type]
            auth_base_url=_BASE,
            admin_email=_ADMIN,
        )

    def test_successful_admin_login(self) -> None:
        assert self._check()

    def test_trailing_slash_and_case_are_ignored(self) -> None:
        assert self._check(
            method="post",
            url=f"{_BASE}/login/access-token/",
            data={"username": " Tester@Example.com ", "password": "x"},
        )

    @pytest.mark.parametrize(
        "overrides",
        [
            {"status_code": 400},
            {"method": "GET"},
            {"url": f"{_BASE}/login/refresh-token/"},
            {"url": "https://elsewhere/user/login/access-token"},
            {"data": "username=tester@example.com"},
            {"data": None},
            {"data": {"username": "redteam_1@redteam-test.com", "password": "x"}},
            {"data": {"password": "x"}},
        ],
    )
    def test_anything_else_is_not_an_admin_login(self, overrides: dict) -> None:
        assert not self._check(**overrides)

    def test_unconfigured_base_or_email_never_matches(self) -> None:
        data = {"username": _ADMIN}
        url = f"{_BASE}/login/access-token"
        assert not is_admin_login(
            "POST", url, data, 200, auth_base_url="", admin_email=_ADMIN
        )
        assert not is_admin_login(
            "POST", url, {"username": " "}, 200, auth_base_url=_BASE, admin_email=" "
        )


class TestAdminSession:
    def test_ensure_mints_once_and_returns_the_same_dict(self) -> None:
        session = AdminSession()
        headers = session.ensure(_login_sequence("t1"))
        assert headers == {"Authorization": "Bearer t1"}
        assert session.token == "t1"
        assert session.ensure(_login_sequence()) is headers

    def test_login_before_the_first_mint_supersedes_nothing(self) -> None:
        session = AdminSession()
        session.note_admin_login()
        assert not session.superseded
        assert not session.refresh_if_superseded(_login_sequence())

    def test_later_admin_login_re_mints_in_place(self) -> None:
        session = AdminSession()
        headers = session.ensure(_login_sequence("t1"))
        session.note_admin_login()
        assert session.superseded
        assert session.refresh_if_superseded(_login_sequence("t2"))
        assert headers == {"Authorization": "Bearer t2"}
        assert session.token == "t2"
        assert not session.superseded
        assert not session.refresh_if_superseded(_login_sequence())

    def test_the_mint_s_own_login_is_not_counted(self) -> None:
        session = AdminSession()
        session.ensure(_login_sequence("t1"))

        def login_that_is_observed() -> str:
            session.note_admin_login()
            return "t2"

        session.mint(login_that_is_observed)
        assert not session.superseded

    def test_a_failed_re_mint_stays_superseded(self) -> None:
        session = AdminSession()
        headers = session.ensure(_login_sequence("t1"))
        session.note_admin_login()

        def failing_login() -> str:
            raise AssertionError("Admin login failed")

        with pytest.raises(AssertionError):
            session.refresh_if_superseded(failing_login)
        assert session.superseded
        assert headers == {"Authorization": "Bearer t1"}
        session.note_admin_login()
        assert session.superseded


def test_module_holds_one_shared_session() -> None:
    assert isinstance(ADMIN_SESSION, AdminSession)
