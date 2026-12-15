"""Request defaults for configured live-test target URLs."""

from __future__ import annotations

from typing import TYPE_CHECKING, Any

import requests

from security_tests_m8 import _admin_session, _availability

if TYPE_CHECKING:
    from security_tests_m8._config import LiveTestConfig


_ORIGINAL_REQUEST = requests.sessions.Session.request
_INSTALLED = False
_TLS_VERIFY: bool | str = True
_TLS_PREFIXES: tuple[str, ...] = ()
_AUTH_BASE_URL = ""
_ADMIN_EMAIL = ""


def _url_matches_live_https_target(url: object) -> bool:
    url_text = str(url)
    if not url_text.lower().startswith("https://"):
        return False
    return _url_matches_live_target(url_text)


def _url_matches_live_target(url: object) -> bool:
    url_text = str(url)
    return any(
        url_text == prefix or url_text.startswith(f"{prefix}/")
        for prefix in _TLS_PREFIXES
    )


def _request_with_live_tls_defaults(
    self: requests.sessions.Session, method: str, url: str, **kwargs: Any
) -> requests.Response:
    if "verify" not in kwargs and _TLS_VERIFY is not True:
        if _url_matches_live_https_target(url):
            kwargs["verify"] = _TLS_VERIFY

    if not _availability.guard_active() or not _url_matches_live_target(url):
        return _note_admin_login(
            method, url, kwargs, _ORIGINAL_REQUEST(self, method, url, **kwargs)
        )

    # Guard armed (live test call phase, configured target): a proxy-down
    # response or a dropped connection is unavailability, never a security
    # result, so convert it to a skip instead of letting an assertion misread it.
    try:
        response = _ORIGINAL_REQUEST(self, method, url, **kwargs)
    except requests.RequestException as exc:
        _availability.skip_unavailable(_availability.connection_error_reason(exc))
        raise  # pragma: no cover - skip_unavailable raises before this line

    reason = _availability.unavailable_reason(response)
    if reason is not None:
        _availability.skip_unavailable(reason)
    return _note_admin_login(method, url, kwargs, response)


def _note_admin_login(
    method: str, url: str, kwargs: dict[str, Any], response: requests.Response
) -> requests.Response:
    # A successful admin login supersedes the shared admin token on an issuer
    # with single-session semantics; the plugin re-mints it between tests.
    if _admin_session.is_admin_login(
        method,
        url,
        kwargs.get("data"),
        response.status_code,
        auth_base_url=_AUTH_BASE_URL,
        admin_email=_ADMIN_EMAIL,
    ):
        _admin_session.ADMIN_SESSION.note_admin_login()
    return response


def install_live_tls_defaults(config: LiveTestConfig) -> None:
    """Apply configured TLS verification defaults to live-test target requests."""
    global _ADMIN_EMAIL, _AUTH_BASE_URL, _INSTALLED, _TLS_PREFIXES, _TLS_VERIFY

    _AUTH_BASE_URL = config.auth_base_url or ""
    _ADMIN_EMAIL = config.admin_email or ""

    prefixes = {
        config.auth_base_url,
        config.auth_health_url,
        config.service_base_url,
        config.public_base_url,
        config.ai_base_url,
        *config.service_base_urls.values(),
    }
    _TLS_PREFIXES = tuple(
        sorted(
            (prefix.rstrip("/") for prefix in prefixes if prefix),
            key=len,
            reverse=True,
        )
    )
    _TLS_VERIFY = config.public_tls_verify

    if not _INSTALLED:
        setattr(requests.sessions.Session, "request", _request_with_live_tls_defaults)
        _INSTALLED = True
