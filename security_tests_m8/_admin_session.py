"""Keep the suite's shared admin token current across its own admin logins.

The plugin mints one admin access token for the whole run (``admin_headers``)
and many suites reuse it. Several suites also log the admin in themselves
(``TestAuthAttacks::test_a01``, ``fresh_login()``, the JWKS ``kid`` comparison,
``fresh_admin_headers``). On an issuer with single-session semantics, such as
``fa-auth-m8`` 2.4.0's S1D, each new login supersedes the earlier session, so
the shared token is refused (``401 Session revoked``) by every later route
that re-checks the session: API-key creation, profile reads, admin user
writes. The failures land on whichever test runs next, not on the stack.

The request wrapper (``_requests``) reports each successful admin login to
:data:`ADMIN_SESSION`. Once the shared token has been minted, such a login
marks it superseded. The plugin re-mints it between tests, **in place**: the
headers dict is the one every session- and class-scoped fixture already holds,
so they all present the current token from the next test on.
"""

from __future__ import annotations

from collections.abc import Callable, Mapping

LOGIN_PATH = "/login/access-token"


def is_admin_login(
    method: str,
    url: object,
    data: object,
    status_code: int,
    *,
    auth_base_url: str,
    admin_email: str,
) -> bool:
    """Return whether a request was a successful password login as the admin."""
    if status_code != 200 or method.upper() != "POST" or not auth_base_url:
        return False
    if str(url).rstrip("/") != f"{auth_base_url.rstrip('/')}{LOGIN_PATH}":
        return False
    if not isinstance(data, Mapping):
        return False
    username = data.get("username")
    return (
        isinstance(username, str)
        and bool(admin_email.strip())
        and username.strip().lower() == admin_email.strip().lower()
    )


class AdminSession:
    """The shared admin token, and whether a later admin login superseded it."""

    def __init__(self) -> None:
        self.headers: dict[str, str] = {}
        self._token: str | None = None
        self._superseded = False
        self._minting = False

    @property
    def token(self) -> str | None:
        """The current shared token, or ``None`` before the first mint."""
        return self._token

    @property
    def superseded(self) -> bool:
        """Whether an admin login since the last mint has superseded the token."""
        return self._superseded

    def mint(self, login: Callable[[], str]) -> dict[str, str]:
        """Log in with *login* and point the shared headers at the new token."""
        self._minting = True
        try:
            token = login()
        finally:
            self._minting = False
        self._token = token
        self._superseded = False
        self.headers.clear()
        self.headers["Authorization"] = f"Bearer {token}"
        return self.headers

    def ensure(self, login: Callable[[], str]) -> dict[str, str]:
        """Return the shared headers, minting the token on first use."""
        if self._token is None:
            return self.mint(login)
        return self.headers

    def note_admin_login(self) -> None:
        """Record an admin login the suite made outside :meth:`mint`."""
        if self._token is not None and not self._minting:
            self._superseded = True

    def refresh_if_superseded(self, login: Callable[[], str]) -> bool:
        """Re-mint the shared token if a later admin login superseded it."""
        if not self._superseded:
            return False
        self.mint(login)
        return True


#: The run's single shared admin session.
ADMIN_SESSION = AdminSession()
