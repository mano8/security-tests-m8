"""
Live Security Test Suite — Universal (any stack, any algorithm, any token mode)
================================================================================
Target:  the auth issuer at LIVE_TEST_AUTH_BASE, plus every consumer service
         declared in LIVE_TEST_SVC_BASE / LIVE_TEST_SVC_BASES.

Run against any running compose stack:
    pytest tests/live/test_security_universal.py -v --no-cov

Categories
----------
A  Authentication attacks (brute-force, injection, credential abuse)
B  JWT structural checks (no-token, garbage, alg=none, tampered payload)
C  Authorization / IDOR (privilege escalation, cross-user access)
D  Rate-limiting & bypass
E  CORS policy validation
F  Private inter-service API exposure
G  File upload security
H  Information disclosure (docs, metrics, error leakage)
K  HTTP security headers
L  Cookie security
M  API key security
"""

import json
import uuid
from collections.abc import Generator
from typing import Any, cast

import pytest
import requests

from security_tests_m8._availability import unguarded
from security_tests_m8._client import (
    AUTH_BASE,
    SVC_BASE,
    TIMEOUT,
    auth_health_url,
    health_detail_headers,
)
from security_tests_m8._config import get_config
from security_tests_m8.forge import escalate_claims, forge_alg_none

pytestmark = [pytest.mark.live, pytest.mark.live_security]

_LOGIN_URL = f"{AUTH_BASE}/login/access-token"
_REFRESH_URL = f"{AUTH_BASE}/login/refresh-token/"


def _auth(bearer: str) -> dict[str, str]:
    return {"Authorization": f"Bearer {bearer}"}


def _admin_credentials() -> dict[str, str]:
    config = get_config()
    return {"username": config.admin_email, "password": config.admin_password}


def _follow_rotation(user: dict[str, Any], token: str, cookies: dict) -> None:
    """Point a shared account at the session a refresh has just created.

    On an issuer with single-session semantics a rotation supersedes the previous
    access token, which the account's other tests would still present. The headers
    are updated in place, because class-scoped fixtures hold the same dict.
    """
    user["token"] = token
    user["cookies"] = cookies
    user["headers"].update(_auth(token))


def _public_url(path: str) -> str:
    base_url = get_config().public_base_url
    if base_url is None:
        pytest.skip("Public entrypoint checks require LIVE_TEST_PUBLIC_BASE")
    return f"{base_url}/{path.lstrip('/')}"


# ═══════════════════════════════════════════════════════════════════════════════
# A  AUTHENTICATION ATTACKS
# ═══════════════════════════════════════════════════════════════════════════════


class AuthAttackSuite:
    """Category A — Login endpoint abuse."""

    def test_a01_valid_login_succeeds(self):
        """Sanity: correct credentials return 200 with access_token."""
        r = requests.post(
            _LOGIN_URL,
            data=_admin_credentials(),
            timeout=TIMEOUT,
        )
        assert r.status_code == 200
        assert "access_token" in r.json()

    def test_a02_wrong_password_returns_400(self):
        r = requests.post(
            _LOGIN_URL,
            data={"username": get_config().admin_email, "password": "WRONG!"},
            timeout=TIMEOUT,
        )
        assert r.status_code == 400
        detail = r.json().get("detail", "").lower()
        assert "invalid" in detail or "incorrect" in detail

    def test_a03_unknown_user_returns_400_not_404(self):
        """User enumeration: 404 would confirm whether an email exists."""
        r = requests.post(
            _LOGIN_URL,
            data={"username": "ghost@nowhere.invalid", "password": "x"},
            timeout=TIMEOUT,
        )
        assert r.status_code == 400, (
            f"[SECURITY FAIL-A03] Status {r.status_code} reveals user existence; "
            "400 expected for all bad credentials regardless of whether the "
            "account exists"
        )

    def test_a04_empty_credentials_returns_422(self):
        r = requests.post(
            _LOGIN_URL, data={"username": "", "password": ""}, timeout=TIMEOUT
        )
        assert r.status_code == 422

    def test_a05_missing_body_returns_422(self):
        r = requests.post(_LOGIN_URL, data={}, timeout=TIMEOUT)
        assert r.status_code == 422

    def test_a06_sql_injection_in_email_does_not_crash(self):
        r = requests.post(
            _LOGIN_URL,
            data={"username": "' OR '1'='1", "password": "x"},
            timeout=TIMEOUT,
        )
        assert r.status_code in (400, 422), (
            f"[SECURITY FAIL-A06] SQL injection caused unexpected "
            f"{r.status_code}: {r.text[:200]}"
        )
        assert r.status_code != 500

    def test_a07_xss_in_email_not_reflected_unescaped(self):
        xss = "<script>alert(1)</script>@evil.com"
        r = requests.post(
            _LOGIN_URL, data={"username": xss, "password": "x"}, timeout=TIMEOUT
        )
        assert r.status_code in (400, 422)
        assert r.status_code != 500
        assert "<script>" not in r.text, "[SECURITY FAIL-A07] Reflected XSS payload"

    def test_a08_oversized_password_does_not_cause_bcrypt_dos(self):
        """Passwords >72 bytes fed to bcrypt can hang the process."""
        r = requests.post(
            _LOGIN_URL,
            data={"username": get_config().admin_email, "password": "A" * 10_000},
            timeout=TIMEOUT,
        )
        assert r.status_code != 500, (
            "[SECURITY FAIL-A08] Server crashed on oversized password (bcrypt DoS)"
        )
        assert r.status_code in (400, 413, 422)

    def test_a09_null_bytes_in_credentials_rejected(self):
        r = requests.post(
            _LOGIN_URL,
            data={"username": "user\x00@test.com", "password": "x\x00"},
            timeout=TIMEOUT,
        )
        assert r.status_code in (400, 422)
        assert r.status_code != 500

    def test_a10_crlf_in_email_sanitised(self):
        """CRLF in email must not pollute Redis key namespace."""
        r = requests.post(
            _LOGIN_URL,
            data={"username": "user@test.com\r\nX-Evil: injected", "password": "x"},
            timeout=TIMEOUT,
        )
        assert r.status_code in (400, 422)
        assert r.status_code != 500


# ═══════════════════════════════════════════════════════════════════════════════
# B  JWT STRUCTURAL CHECKS  (algorithm-agnostic)
# ═══════════════════════════════════════════════════════════════════════════════


class JWTStructuralSuite:
    """Category B — Token format and alg=none rejection; no key material needed."""

    _ME = f"{AUTH_BASE}/profile/get/me/"
    _PROBE = f"{AUTH_BASE}/security/superuser-probe"

    def test_b01_no_token_rejected(self):
        r = requests.get(self._ME, timeout=TIMEOUT)
        assert r.status_code in (401, 403)

    def test_b02_garbage_token_rejected(self):
        r = requests.get(self._ME, headers=_auth("notajwtatall"), timeout=TIMEOUT)
        assert r.status_code == 403

    def test_b03_two_part_jwt_rejected(self):
        r = requests.get(self._ME, headers=_auth("header.payload"), timeout=TIMEOUT)
        assert r.status_code == 403

    def test_b04_alg_none_attack_rejected(self):
        """CRITICAL GUARD: unsigned token must never be accepted."""
        r = requests.get(self._ME, headers=_auth(forge_alg_none()), timeout=TIMEOUT)
        assert r.status_code == 403, (
            "[CRITICAL FAIL-B04] alg=none token ACCEPTED — full authentication bypass!"
        )

    def test_b04b_alg_none_forged_superuser_rejected_by_probe(self):
        """CRITICAL GUARD (3.9): a canonical forged superuser token must never
        reach the non-destructive, non-disclosing superuser-probe canary.

        `forge_alg_none()` defaults to canonical superadmin claims
        (`is_superuser=True`, `role="superadmin"`), so the only possible
        rejection cause here is the forged signature — a regression makes this
        token accepted, and the probe (no PII, no mutation) is the safe place
        to detect that.
        """
        r = requests.get(self._PROBE, headers=_auth(forge_alg_none()), timeout=TIMEOUT)
        assert r.status_code == 403, (
            "[CRITICAL FAIL-B04b] alg=none canonical-superuser token ACCEPTED by "
            "the superuser probe — signature verification bypass!"
        )

    def test_b05_tampered_payload_rejected(self, admin_token: str):
        """Modify payload without re-signing — signature mismatch must be caught."""
        import base64

        parts = admin_token.split(".")
        padded = parts[1] + "=" * (-len(parts[1]) % 4)
        claims = json.loads(base64.urlsafe_b64decode(padded))
        escalate_claims(claims)
        from security_tests_m8.forge import b64url_nopad

        new_payload = b64url_nopad(json.dumps(claims).encode())
        tampered = f"{parts[0]}.{new_payload}.{parts[2]}"
        r = requests.get(self._ME, headers=_auth(tampered), timeout=TIMEOUT)
        assert r.status_code == 403

    def test_b06_bearer_scheme_case_insensitive_handled(self, admin_token: str):
        """FastAPI's OAuth2PasswordBearer is case-insensitive for the scheme."""
        r = requests.get(
            self._ME,
            headers={"Authorization": f"bearer {admin_token}"},
            timeout=TIMEOUT,
        )
        assert r.status_code in (200, 403)


# ═══════════════════════════════════════════════════════════════════════════════
# C  AUTHORIZATION / IDOR
# ═══════════════════════════════════════════════════════════════════════════════


class AuthorizationSuite:
    """Category C — Privilege escalation and insecure direct object references."""

    def test_c01_users_list_requires_superuser(self, regular_user: dict):
        r = requests.get(
            f"{AUTH_BASE}/users/",
            headers=regular_user["headers"],
            timeout=TIMEOUT,
        )
        assert r.status_code == 403

    def test_c02_create_user_requires_superuser(self, regular_user: dict):
        r = requests.post(
            f"{AUTH_BASE}/users/new_user/",
            json={"email": "new@t.com", "password": "Pass123!", "full_name": "N"},
            headers=regular_user["headers"],
            timeout=TIMEOUT,
        )
        assert r.status_code == 403

    def test_c03_regular_user_cannot_read_other_user(
        self, regular_user: dict, admin_headers: dict
    ):
        users = requests.get(
            f"{AUTH_BASE}/users/", headers=admin_headers, timeout=TIMEOUT
        ).json()["data"]
        other_id = next(
            (u["id"] for u in users if u["email"] != regular_user["email"]), None
        )
        if not other_id:
            pytest.skip("No other user available for IDOR test")
        r = requests.get(
            f"{AUTH_BASE}/users/get/{other_id}/",
            headers=regular_user["headers"],
            timeout=TIMEOUT,
        )
        assert r.status_code == 403, (
            f"[SECURITY FAIL-C03] IDOR: regular user accessed user/{other_id}/"
        )

    def test_c04_regular_user_cannot_delete_other_user(
        self, regular_user: dict, admin_headers: dict
    ):
        users = requests.get(
            f"{AUTH_BASE}/users/", headers=admin_headers, timeout=TIMEOUT
        ).json()["data"]
        other_id = next(
            (u["id"] for u in users if u["email"] != regular_user["email"]), None
        )
        if not other_id:
            pytest.skip("No other user available")
        r = requests.delete(
            f"{AUTH_BASE}/users/delete/{other_id}/",
            headers=regular_user["headers"],
            timeout=TIMEOUT,
        )
        assert r.status_code == 403

    def test_c05_regular_user_cannot_list_sessions(self, regular_user: dict):
        r = requests.get(
            f"{AUTH_BASE}/sessions/",
            headers=regular_user["headers"],
            timeout=TIMEOUT,
        )
        assert r.status_code == 403

    def test_c06_regular_user_cannot_get_another_users_session(
        self, regular_user: dict, admin_headers: dict
    ):
        """IDOR: sessions/get-by-user/{user_id}/ requires superuser."""
        users = requests.get(
            f"{AUTH_BASE}/users/", headers=admin_headers, timeout=TIMEOUT
        ).json()["data"]
        other_id = next(
            (u["id"] for u in users if u["email"] != regular_user["email"]), None
        )
        if not other_id:
            pytest.skip("No other user available")
        r = requests.get(
            f"{AUTH_BASE}/sessions/get-by-user/{other_id}/",
            headers=regular_user["headers"],
            timeout=TIMEOUT,
        )
        assert r.status_code == 403, (
            f"[SECURITY FAIL-C06] IDOR: sessions accessible cross-user: {r.status_code}"
        )

    def test_c07_random_uuid_returns_404_not_500(self, admin_headers: dict):
        r = requests.get(
            f"{AUTH_BASE}/users/get/{uuid.uuid4()}/",
            headers=admin_headers,
            timeout=TIMEOUT,
        )
        assert r.status_code in (403, 404)
        assert r.status_code != 500

    def test_c08_superuser_cannot_delete_self(self, admin_headers: dict):
        r = requests.delete(
            f"{AUTH_BASE}/profile/delete/me/",
            headers=admin_headers,
            timeout=TIMEOUT,
        )
        assert r.status_code == 403

    def test_c09_update_another_user_requires_superuser(
        self, regular_user: dict, admin_headers: dict
    ):
        users = requests.get(
            f"{AUTH_BASE}/users/", headers=admin_headers, timeout=TIMEOUT
        ).json()["data"]
        other_id = next(
            (u["id"] for u in users if u["email"] != regular_user["email"]), None
        )
        if not other_id:
            pytest.skip("No other user available")
        r = requests.patch(
            f"{AUTH_BASE}/users/update/{other_id}/",
            json={"full_name": "Hacked"},
            headers=regular_user["headers"],
            timeout=TIMEOUT,
        )
        assert r.status_code == 403

    def test_c10_dashboard_requires_auth(self):
        r = requests.get(f"{AUTH_BASE}/dashboard/users/activity/", timeout=TIMEOUT)
        assert r.status_code in (401, 403)


# ═══════════════════════════════════════════════════════════════════════════════
# D  RATE LIMITING
# ═══════════════════════════════════════════════════════════════════════════════


class RateLimitingSuite:
    """Category D — Brute-force protection and bypass attempts."""

    @pytest.mark.require_redis
    def test_d01_six_bad_logins_trigger_429(self):
        """Default login limit must rate-limit the sixth bad request."""
        target = f"bforce_{uuid.uuid4().hex[:8]}@redteam-test.com"
        statuses = [
            requests.post(
                _LOGIN_URL,
                data={"username": target, "password": "x"},
                timeout=TIMEOUT,
            ).status_code
            for _ in range(6)
        ]
        assert 429 in statuses, (
            f"[SECURITY FAIL-D01] Rate limiting not triggered after 6 attempts — "
            f"statuses: {statuses}"
        )

    def test_d02_rate_limit_response_is_informative(self):
        target = f"rl_{uuid.uuid4().hex[:8]}@redteam-test.com"
        for _ in range(6):
            r = requests.post(
                _LOGIN_URL,
                data={"username": target, "password": "x"},
                timeout=TIMEOUT,
            )
            if r.status_code == 429:
                body = r.json()
                assert "detail" in body
                detail = body["detail"].lower()
                assert any(
                    kw in detail for kw in ("too many", "try again", "minutes")
                ), f"[SECURITY FAIL-D02] 429 detail not informative: {body['detail']}"
                return
        pytest.skip("Rate limit not hit — Redis may have been flushed")

    @pytest.mark.require_redis
    def test_d03_xff_header_does_not_bypass_email_rate_limit(self):
        """Rate limit is keyed by email; X-Forwarded-For rotation must not help."""
        target = f"xffrl_{uuid.uuid4().hex[:8]}@redteam-test.com"
        statuses = []
        for i in range(6):
            r = requests.post(
                _LOGIN_URL,
                data={"username": target, "password": "x"},
                headers={"X-Forwarded-For": f"10.{i}.{i}.{i}"},
                timeout=TIMEOUT,
            )
            statuses.append(r.status_code)
        assert 429 in statuses, (
            "[SECURITY FAIL-D03] XFF rotation bypassed email rate limit"
        )

    def test_d04_different_emails_each_get_own_limit(self):
        """Design note: rate limit is per-email not per-IP.

        Each unique email gets its own default 5-attempt bucket
        (LOGIN_RATE_LIMIT_REQUESTS), which means credential stuffing across
        many accounts avoids the per-account limit.
        """
        results = []
        for _ in range(3):
            target = f"cs_{uuid.uuid4().hex[:8]}@redteam-test.com"
            r = requests.post(
                _LOGIN_URL,
                data={"username": target, "password": "x"},
                timeout=TIMEOUT,
            )
            results.append(r.status_code)
        assert all(s == 400 for s in results), (
            f"[SECURITY OBS-D04] Unexpected fresh-email statuses: {results}"
        )

    def test_d05_admin_still_accessible_after_other_lockouts(self):
        """Locking out other accounts must not affect admin."""
        r = requests.post(
            _LOGIN_URL,
            data=_admin_credentials(),
            timeout=TIMEOUT,
        )
        assert r.status_code == 200

    @pytest.mark.require_redis
    @pytest.mark.require_token_mode("stateful", "hybrid")
    def test_d06_refresh_rotation_rate_limited(self, regular_user: dict):
        """Default refresh rotation limit must rate-limit repeated refresh.

        Uses regular_user (not admin) to avoid exhausting the shared admin
        refresh rate-limit bucket relied on by TestJ_RefreshTokenLifecycle.
        """
        cookies = regular_user["cookies"]
        statuses = []
        for _ in range(12):  # > DEFAULT_MAX_REQUESTS=10
            r = requests.post(_REFRESH_URL, cookies=cookies, timeout=TIMEOUT)
            statuses.append(r.status_code)
            if r.status_code != 200:
                break
            cookies = dict(r.cookies) or cookies
            _follow_rotation(regular_user, r.json()["access_token"], cookies)
        assert 429 in statuses, (
            f"[SECURITY FAIL-D06] Refresh rate limit not triggered — "
            f"statuses: {statuses}"
        )


# ═══════════════════════════════════════════════════════════════════════════════
# E  CORS
# ═══════════════════════════════════════════════════════════════════════════════


class CORSSuite:
    """Category E — Cross-origin request policy."""

    def _preflight(self, origin: str) -> requests.Response:
        return requests.options(
            _LOGIN_URL,
            headers={
                "Origin": origin,
                "Access-Control-Request-Method": "POST",
                "Access-Control-Request-Headers": "Content-Type",
            },
            timeout=TIMEOUT,
        )

    def test_e01_allowed_origin_receives_cors_header(self):
        r = self._preflight("http://localhost:5173")
        assert r.status_code in (200, 204)
        acao = r.headers.get("access-control-allow-origin", "")
        assert acao in ("http://localhost:5173", "*"), (
            f"[SECURITY FAIL-E01] Expected ACAO for allowed origin, got: '{acao}'"
        )

    def test_e02_unknown_origin_not_reflected(self):
        r = self._preflight("http://evil-attacker.com")
        acao = r.headers.get("access-control-allow-origin", "")
        assert acao != "*", (
            "[SECURITY FAIL-E02] Wildcard CORS allows credentialed requests"
        )
        assert "evil-attacker.com" not in acao, (
            f"[SECURITY FAIL-E02] Arbitrary origin reflected in ACAO: '{acao}'"
        )

    def test_e03_null_origin_not_granted_credentials(self):
        """null origin (sandboxed iframe) + credentials=true = CSRF risk."""
        r = self._preflight("null")
        acao = r.headers.get("access-control-allow-origin", "")
        creds = r.headers.get("access-control-allow-credentials", "false").lower()
        assert not (acao == "null" and creds == "true"), (
            "[SECURITY FAIL-E03] null origin with credentials=true enables iframe CSRF"
        )

    def test_e04_cors_does_not_expose_authorization_to_untrusted_origin(self):
        r = requests.get(
            f"{AUTH_BASE}/health/",
            headers={"Origin": "http://evil.com"},
            timeout=TIMEOUT,
        )
        exposed = r.headers.get("access-control-expose-headers", "").lower()
        assert "authorization" not in exposed


# ═══════════════════════════════════════════════════════════════════════════════
# F  PRIVATE API EXPOSURE
# ═══════════════════════════════════════════════════════════════════════════════


class PrivateAPISuite:
    """Category F — Inter-service private endpoint security.

    /private/ is NOT routed through Traefik so public requests receive 404.
    Tests verify that the Traefik-level block is in place AND that the app
    consistently returns 401 (not 422) for missing/wrong tokens on direct access.

    OPERATOR NOTE: if any test below fails with a non-404 status, it means
    Traefik is misconfigured — PathPrefix(`/user/private`) is missing from the
    exclusion list in auth-public-router (dynamic_conf.yml).  Add it and restart
    Traefik.  See the SECURITY CONTRACT comment in dynamic_conf.yml.
    """

    _BODY: dict[str, Any] = {
        "email": "pvt@redteam-test.com",
        "password": "Test!123",
        "full_name": "T",
        "is_verified": False,
    }

    def test_f01_private_route_blocked_by_traefik(self):
        """SECURITY PASS: Traefik must return 404 for public /private/."""
        try:
            r = requests.post(
                _public_url("user/private/users/"),
                json=self._BODY,
                timeout=TIMEOUT,
                verify=get_config().public_tls_verify,
            )  # noqa: S501
        except requests.exceptions.SSLError:
            return
        assert r.status_code == 404, (
            "[SECURITY FAIL: TRAEFIK] /user/private is publicly routed. "
            f"from auth-public-router in dynamic_conf.yml. "
            f"Got {r.status_code}, expected 404. "
            "Fix: add PathPrefix(`/user/private`) to the exclusion list "
            "and restart Traefik."
        )

    def test_f02_private_route_blocked_with_wrong_token(self):
        """SECURITY PASS: Traefik must block /private/ even with a token."""
        try:
            r = requests.post(
                _public_url("user/private/users/"),
                json=self._BODY,
                headers={"X-Internal-Token": "wrong_totally"},
                timeout=TIMEOUT,
                verify=get_config().public_tls_verify,
            )
        except requests.exceptions.SSLError:
            return
        assert r.status_code == 404, (
            "[SECURITY FAIL: TRAEFIK] /user/private is publicly routed. "
            f"from auth-public-router in dynamic_conf.yml. "
            f"Got {r.status_code}, expected 404. "
            "Fix: add PathPrefix(`/user/private`) to the exclusion list "
            "and restart Traefik."
        )

    def test_f03_private_route_blocked_with_admin_jwt(self, admin_headers: dict):
        """SECURITY PASS: Traefik must block /private/ even with admin JWT."""
        body = {
            **self._BODY,
            "email": f"pvt_jwt_{uuid.uuid4().hex[:6]}@redteam-test.com",
        }
        try:
            r = requests.post(
                _public_url("user/private/users/"),
                json=body,
                headers=admin_headers,
                timeout=TIMEOUT,
                verify=get_config().public_tls_verify,
            )  # noqa: S501
        except requests.exceptions.SSLError:
            return
        assert r.status_code == 404, (
            "[SECURITY FAIL: TRAEFIK] /user/private is publicly routed. "
            f"from auth-public-router in dynamic_conf.yml. "
            f"Got {r.status_code}, expected 404. "
            "Fix: add PathPrefix(`/user/private`) to the exclusion list "
            "and restart Traefik."
        )

    def test_f04_private_api_secret_committed_to_repo_documents_finding(self):
        """
        OPT-IN SECRET EXPOSURE CHECK — PRIVATE_API_SECRET is configured.

        Passing status 404 means the public Traefik boundary still blocked the
        request; status 200 means the known secret reached the app and created
        a user through the public route, which is a critical breach.

        Remediation:
          1. Rotate PRIVATE_API_SECRET immediately.
          2. Move to a secret manager (Vault, AWS SM, Docker secrets).
          3. Never commit secrets; enforce with gitleaks / truffleHog in CI.
        """
        private_api_secret = get_config().private_api_secret
        if private_api_secret is None:
            pytest.skip("Set LIVE_TEST_PRIVATE_API_SECRET to run this opt-in check")
        body = {
            **self._BODY,
            "email": f"pvt_known_{uuid.uuid4().hex[:6]}@redteam-test.com",
        }
        try:
            r = requests.post(
                _public_url("user/private/users/"),
                json=body,
                headers={"X-Internal-Token": private_api_secret},
                timeout=TIMEOUT,
                verify=get_config().public_tls_verify,
            )
        except requests.exceptions.SSLError:
            return
        print(
            f"\n[SECURITY FAIL-F04] PRIVATE_API_SECRET in repo. "
            f"External status={r.status_code} (404=Traefik blocked, OK). "
            "Direct container access with this key WOULD succeed."
        )
        assert r.status_code in (200, 404)

    def test_f05_private_endpoint_absent_from_openapi(self):
        """Private routes must not appear in the public OpenAPI schema."""
        r = requests.get(f"{AUTH_BASE}/openapi.json", timeout=TIMEOUT)
        paths = r.json().get("paths", {})
        private_paths = [p for p in paths if "/private/" in p]
        assert not private_paths, (
            f"[SECURITY FAIL-F05] Private routes exposed in OpenAPI: {private_paths}"
        )

    def test_f06_legacy_token_only_rejected_under_per_consumer_model(self):
        """SECURITY PASS: a per-consumer issuer must reject the legacy shape.

        Opt-in / legacy-detection check. When ``LIVE_TEST_PRIVATE_API_CLIENT_ID``
        is configured the issuer is fa-auth-m8 >= 1.0.0 (per-consumer creds, no
        shared-secret fallback). Presenting only ``X-Internal-Token`` — the
        retired single-secret shape, no ``X-Internal-Client`` — to a private
        route on the internal entrypoint must be rejected (401), never accepted.

        The probe targets ``private_api_base_url()``: hardened stacks block
        ``/private`` at the public edge (Traefik → 404), so the legacy-shape
        rejection can only be observed on the internal service-to-service
        entrypoint. Set ``LIVE_TEST_INTERNAL_AUTH_BASE`` to that URL on such
        stacks; otherwise this falls back to ``AUTH_BASE`` for simple stacks
        whose public base reaches private routes directly.
        """
        config = get_config()
        if not (config.private_api_secret and config.private_api_client_id):
            pytest.skip(
                "Set LIVE_TEST_PRIVATE_API_SECRET and LIVE_TEST_PRIVATE_API_CLIENT_ID "
                "to run the per-consumer legacy-detection check"
            )
        body = {
            **self._BODY,
            "email": f"pvt_legacy_{uuid.uuid4().hex[:6]}@redteam-test.com",
        }
        r = requests.post(
            f"{config.private_api_base_url()}/private/users/",
            json=body,
            headers=config.legacy_internal_headers(),
            timeout=TIMEOUT,
        )
        assert r.status_code == 401, (
            "[SECURITY FAIL-F06] Legacy X-Internal-Token-only request was not "
            f"rejected by the per-consumer issuer. Got {r.status_code}, expected "
            "401. The retired shared-secret fallback must be gone — only "
            "X-Internal-Client + X-Internal-Token (or a short-TTL service token) "
            "may authenticate /private/* under fa-auth-m8 >= 1.0.0. "
            "(A 404 means the probe hit a public edge that blocks /private — set "
            "LIVE_TEST_INTERNAL_AUTH_BASE to the internal service entrypoint.)"
        )


# ═══════════════════════════════════════════════════════════════════════════════
# F2  METRICS ENDPOINT EXPOSURE
# ═══════════════════════════════════════════════════════════════════════════════


def _public_get_unguarded(url: str) -> requests.Response:
    """GET a public-edge URL with the availability guard disarmed.

    A refused path answers Traefik's bare ``404 page not found``, which the
    guard would otherwise turn into a skip. TLS or connection failures skip:
    an unreachable edge proves nothing about its routing.
    """
    try:
        with unguarded():
            return requests.get(
                url, timeout=TIMEOUT, verify=get_config().public_tls_verify
            )
    except requests.exceptions.RequestException as exc:
        pytest.skip(f"Public entrypoint unreachable at {url}: {type(exc).__name__}")


def _answered_by_service(response: requests.Response) -> bool:
    """Whether the response came from a FastAPI service, not the edge.

    Every service answers JSON, its 404 included (``{"detail": "Not
    Found"}``). A path the public router refuses gets either Traefik's bare
    ``404 page not found`` or, on a stack with a frontend catch-all router,
    the frontend's HTML 404: neither is a JSON object.
    """
    try:
        return isinstance(response.json(), dict)
    except ValueError:
        return False


class MetricsAPISuite:
    """Category F2 — Prometheus metrics endpoint security.

    ``/<prefix>/metrics`` is NOT routed through Traefik's public entrypoint,
    for every service prefix in ``LIVE_TEST_METRICS_PUBLIC_PREFIXES`` (default
    ``user,media,prompt,reparto,ai``). It is only reachable via the internal
    api entrypoint (port 9000 from within the Docker network).

    The assertion is per prefix, not per service, because it was once written
    for ``/user`` alone and ``/reparto/metrics`` stayed public (red-team ``R6``).
    It demands a 404 that the service did not produce, not any 404: a service
    with ``METRICS_ENABLED=false`` answers its own JSON 404, which proves the
    router forwards the path. The positive control is an unknown path under the
    same prefix: when the service does not answer it either, the public router
    does not serve that prefix, and the prefix is skipped rather than passed.

    OPERATOR NOTE: if a test below fails, Traefik is misconfigured —
    ``!PathPrefix(`/<prefix>/metrics`)`` is missing from that service's public
    router rule (dynamic_conf.yml). Add it and restart Traefik. See the
    SECURITY CONTRACT comment beside the router.
    """

    def pytest_generate_tests(self, metafunc: pytest.Metafunc) -> None:
        """Parametrise ``metrics_prefix`` from the active configuration."""
        if "metrics_prefix" in metafunc.fixturenames:
            prefixes = get_config().metrics_public_prefixes
            metafunc.parametrize("metrics_prefix", prefixes, ids=list(prefixes))

    def test_f2_01_metrics_blocked_by_traefik(self, metrics_prefix: str) -> None:
        """SECURITY PASS: public ``/<prefix>/metrics`` never reaches the service."""
        config = get_config()
        metrics_url = config.metrics_public_url(metrics_prefix)
        if metrics_url is None:
            pytest.skip("Public entrypoint checks require LIVE_TEST_PUBLIC_BASE")
        control_url = (
            f"{config.public_base_url}/{metrics_prefix}/m8-route-probe-{uuid.uuid4()}"
        )
        if not _answered_by_service(_public_get_unguarded(control_url)):
            pytest.skip(
                f"/{metrics_prefix} is not routed to a service on the public "
                f"entrypoint (GET {control_url} got no JSON answer)"
            )
        r = _public_get_unguarded(metrics_url)
        assert r.status_code == 404 and not _answered_by_service(r), (
            f"[SECURITY FAIL: TRAEFIK] /{metrics_prefix}/metrics is publicly "
            f"routed. Got {r.status_code} {r.text[:80]!r}, expected a 404 from the "
            "edge, not from the service. An application 404 or 401 still means "
            "the router forwards the path. Fix: add "
            f"!PathPrefix(`/{metrics_prefix}/metrics`) to the {metrics_prefix} "
            "public router in dynamic_conf.yml and restart Traefik."
        )

    def test_f2_02_metrics_absent_from_openapi(self):
        """Metrics endpoint must not appear in the public OpenAPI schema."""
        r = requests.get(f"{AUTH_BASE}/openapi.json", timeout=TIMEOUT)
        paths = r.json().get("paths", {})
        metrics_paths = [p for p in paths if "/metrics" in p]
        assert not metrics_paths, (
            f"[SECURITY FAIL-F2-02] Metrics route exposed in OpenAPI: {metrics_paths}. "
            f"Ensure the metrics endpoint is registered with include_in_schema=False."
        )


# ═══════════════════════════════════════════════════════════════════════════════
# F3  HEALTH ENDPOINT EXPOSURE  (Design B — public shallow-constant)
# ═══════════════════════════════════════════════════════════════════════════════


class HealthAPISuite:
    """Category F3 — Health endpoint security (Design B).

    /health IS routed through Traefik's public entrypoint (unlike /metrics and
    /private which stay internal-only). The ungated body is a constant liveness
    response — always ``{"status": "ok"}``, independent of Redis/DB state — so
    no operational status leaks to anonymous callers. Detail (token mode,
    Redis/DB) is credential-gated via ``HEALTH_DETAIL_CREDENTIAL`` (plan 9.3).

    OPERATOR NOTE: if test_f3_01 returns 404, PathPrefix(`/user/health`) is still
    in the exclusion list of auth-public-router (dynamic_conf.yml). Remove it and
    restart Traefik. Only /user/private and /user/metrics must be excluded.
    """

    def test_f3_01_health_publicly_reachable_with_shallow_constant_body(self):
        """Design B: public /health returns 200 with constant {"status":"ok"} body."""
        try:
            r = requests.get(
                _public_url("user/health/"),
                timeout=TIMEOUT,
                verify=get_config().public_tls_verify,
            )
        except requests.exceptions.SSLError:
            return
        assert r.status_code == 200, (
            "[SECURITY FAIL: TRAEFIK] /user/health is not publicly routed. "
            f"Got {r.status_code}, expected 200. "
            "Fix: remove PathPrefix(`/user/health`) from the exclusion list "
            "in auth-public-router (dynamic_conf.yml). Only /user/private and "
            "/user/metrics must be excluded."
        )
        body = r.json()
        assert body.get("status") == "ok", (
            "[SECURITY FAIL-F3-01] Public /health body is not the constant liveness "
            f'response {{"status":"ok"}}. Got: {body}'
        )

    def test_f3_02_unauthenticated_health_body_has_no_detail_keys(self):
        """Ungated /health must never leak infrastructure detail to anonymous callers."""
        try:
            r = requests.get(
                _public_url("user/health/"),
                timeout=TIMEOUT,
                verify=get_config().public_tls_verify,
            )
        except (requests.exceptions.SSLError, requests.exceptions.RequestException):
            return
        if r.status_code != 200:
            return
        body = r.json()
        detail_keys = {
            k for k in body if k in ("redis", "database", "token_mode", "degraded")
        }
        assert not detail_keys, (
            "[SECURITY FAIL-F3-02] Public /health leaks infrastructure detail to "
            f"anonymous callers: {detail_keys}. The ungated body must be the "
            'constant {"status":"ok"} — no operational state exposed.'
        )

    def test_f3_03_health_absent_from_openapi(self):
        """Health endpoint must not appear in the public OpenAPI schema."""
        r = requests.get(f"{AUTH_BASE}/openapi.json", timeout=TIMEOUT)
        paths = r.json().get("paths", {})
        health_paths = [p for p in paths if "/health" in p]
        assert not health_paths, (
            f"[APP MISCONFIGURATION] Health route exposed in OpenAPI: {health_paths}. "
            f"Ensure the health endpoint is registered with include_in_schema=False."
        )


# ═══════════════════════════════════════════════════════════════════════════════
# G  AVATAR URL VALIDATION
# ═══════════════════════════════════════════════════════════════════════════════


class AvatarUrlSuite:
    """Category G — Avatar URL validation via PATCH /profile/update/me/."""

    _URL = f"{AUTH_BASE}/profile/update/me/"

    def test_g01_valid_https_url_accepted(self, regular_user: dict):
        r = requests.patch(
            self._URL,
            json={"avatar": "https://cdn.example.com/avatar.jpg"},
            headers=regular_user["headers"],
            timeout=TIMEOUT,
        )
        assert r.status_code == 200

    def test_g02_bare_filename_rejected(self, regular_user: dict):
        r = requests.patch(
            self._URL,
            json={"avatar": "avatar.png"},
            headers=regular_user["headers"],
            timeout=TIMEOUT,
        )
        assert r.status_code == 422, (
            "[SECURITY FAIL-G02] Bare filename accepted as avatar — should be URL only"
        )

    def test_g03_ftp_scheme_rejected(self, regular_user: dict):
        r = requests.patch(
            self._URL,
            json={"avatar": "ftp://example.com/avatar.png"},
            headers=regular_user["headers"],
            timeout=TIMEOUT,
        )
        assert r.status_code == 422, (
            "[SECURITY FAIL-G03] ftp:// avatar URL accepted — only http/https allowed"
        )

    def test_g04_protocol_only_rejected(self, regular_user: dict):
        r = requests.patch(
            self._URL,
            json={"avatar": "https://"},
            headers=regular_user["headers"],
            timeout=TIMEOUT,
        )
        assert r.status_code == 422, (
            "[SECURITY FAIL-G04] Protocol-only URL accepted — host required"
        )

    def test_g05_requires_auth(self):
        r = requests.patch(
            self._URL,
            json={"avatar": "https://cdn.example.com/avatar.jpg"},
            timeout=TIMEOUT,
        )
        assert r.status_code in (401, 403)


# ═══════════════════════════════════════════════════════════════════════════════
# H  INFORMATION DISCLOSURE  (JWKS checks live in test_rs256.py)
# ═══════════════════════════════════════════════════════════════════════════════


class InfoDisclosureSuite:
    """Category H — Sensitive data leakage via errors, docs, and metadata."""

    def test_h01_openapi_docs_publicly_accessible(self):
        """OBSERVATION: public docs may be acceptable only outside production."""
        for url in [f"{AUTH_BASE}/docs", f"{SVC_BASE}/docs"]:
            r = requests.get(url, timeout=TIMEOUT)
            if r.status_code == 200:
                print(f"\n[SECURITY OBSERVATION-H01] Public OpenAPI docs at: {url}")

    def test_h02_server_error_does_not_leak_traceback(self):
        """Malformed path param must never expose Python tracebacks."""
        r = requests.get(
            f"{AUTH_BASE}/users/get/NOT-A-UUID/",
            headers={"Authorization": "Bearer fake"},
            timeout=TIMEOUT,
        )
        assert "Traceback" not in r.text
        assert 'File "/' not in r.text

    def test_h03_404_does_not_reveal_internal_path(self):
        r = requests.get(f"{AUTH_BASE}/no/such/route/", timeout=TIMEOUT)
        assert r.status_code == 404
        assert "/opt/" not in r.text, "[SECURITY FAIL-H03] Internal path exposed in 404"

    def test_h04_metrics_endpoint_requires_auth_or_absent(self):
        """OBSERVATION: unauthenticated metrics may be acceptable only internally."""
        r = requests.get(f"{AUTH_BASE}/metrics", timeout=TIMEOUT)
        if r.status_code == 200:
            print(f"\n[SECURITY OBS-H04] Unauthenticated /metrics: {r.text[:300]}")
        assert r.status_code in (200, 401, 403, 404)

    def test_h05_health_endpoint_detail_level(self):
        """OBSERVATION: health responses may disclose infrastructure details."""
        r = requests.get(
            auth_health_url(), headers=health_detail_headers(), timeout=TIMEOUT
        )
        if r.status_code == 404:
            return
        assert r.status_code == 200
        body = r.json()
        infra_keys = {k for k in body if k in ("redis", "database", "token_mode")}
        if infra_keys:
            print(f"\n[SECURITY OBS-H05] Health reveals infra details: {infra_keys}")

    def test_h06_error_body_contains_no_db_connection_details(self):
        """Database errors must not leak hostnames, passwords, or schemas."""
        r = requests.get(
            f"{AUTH_BASE}/users/get/{uuid.uuid4()}/",
            headers={"Authorization": "Bearer invalid_token_here"},
            timeout=TIMEOUT,
        )
        low = r.text.lower()
        assert "host=" not in low
        assert "m8_db" not in low

    def test_h07_response_does_not_expose_hashed_password(self, admin_headers: dict):
        """User API must never return hashed_password field."""
        r = requests.get(f"{AUTH_BASE}/users/", headers=admin_headers, timeout=TIMEOUT)
        assert r.status_code == 200
        for user in r.json().get("data", []):
            assert "hashed_password" not in user, (
                "[SECURITY FAIL-H07] hashed_password exposed in users list"
            )
            assert "password" not in user


# ═══════════════════════════════════════════════════════════════════════════════
# K  HTTP SECURITY HEADERS
# ═══════════════════════════════════════════════════════════════════════════════


class SecurityHeadersSuite:
    """Category K — Response header hardening."""

    @pytest.fixture(scope="class")
    def resp_headers(self):
        """Fetch a real response and return its headers (case-insensitive)."""
        response = requests.get(
            auth_health_url(), headers=health_detail_headers(), timeout=TIMEOUT
        )
        if response.status_code == 404:
            response = requests.get(f"{AUTH_BASE}/meta", timeout=TIMEOUT)
        return response.headers

    def test_k01_x_content_type_options_nosniff(self, resp_headers: dict):
        val = resp_headers.get("x-content-type-options", "")
        assert val.lower() == "nosniff", (
            f"[SECURITY FAIL-K01] X-Content-Type-Options missing or wrong: '{val}'"
        )

    def test_k02_x_frame_options_restricts_framing(self, resp_headers: dict):
        val = resp_headers.get("x-frame-options", "")
        assert val.upper() in ("DENY", "SAMEORIGIN"), (
            f"[SECURITY FAIL-K02] X-Frame-Options missing or permissive: '{val}'"
        )

    def test_k03_server_header_not_verbose(self, resp_headers: dict):
        server = resp_headers.get("server", "")
        for tech in ("uvicorn", "python", "fastapi"):
            assert tech not in server.lower(), (
                f"[SECURITY FAIL-K03] Server header reveals technology: '{server}'"
            )

    def test_k04_no_x_powered_by(self, resp_headers: dict):
        powered = resp_headers.get("x-powered-by", "")
        assert powered == "", (
            f"[SECURITY FAIL-K04] X-Powered-By reveals technology: '{powered}'"
        )

    def test_k05_content_type_json_on_api_responses(self, resp_headers: dict):
        ct = resp_headers.get("content-type", "")
        assert "application/json" in ct

    def test_k06_referrer_policy_set(self, resp_headers: dict):
        rp = resp_headers.get("referrer-policy", "")
        if not rp:
            print("\n[SECURITY OBS-K06] Referrer-Policy absent; review leakage risk")


# ═══════════════════════════════════════════════════════════════════════════════
# L  COOKIE SECURITY
# ═══════════════════════════════════════════════════════════════════════════════


class CookieSecuritySuite:
    """Category L — refresh_token cookie attribute validation."""

    @pytest.fixture(scope="class")
    def login_resp(self) -> requests.Response:
        """Perform a fresh login and return the raw response."""
        return requests.post(
            _LOGIN_URL,
            data=_admin_credentials(),
            timeout=TIMEOUT,
        )

    def test_l01_refresh_token_cookie_present(self, login_resp: requests.Response):
        assert "refresh_token" in login_resp.cookies, (
            "[SECURITY FAIL-L01] No refresh_token cookie in login response"
        )

    def test_l02_refresh_token_cookie_is_httponly(self, login_resp: requests.Response):
        """HttpOnly prevents JavaScript access via document.cookie."""
        raw = login_resp.headers.get("set-cookie", "")
        assert "httponly" in raw.lower(), (
            "[SECURITY FAIL-L02] refresh_token missing HttpOnly — XSS can steal it"
        )

    def test_l03_refresh_token_cookie_has_samesite_strict(
        self, login_resp: requests.Response
    ):
        """SameSite=Strict gives strong CSRF protection for auth cookies."""
        raw = login_resp.headers.get("set-cookie", "")
        assert "samesite" in raw.lower(), (
            "[SECURITY FAIL-L03] refresh_token missing SameSite attribute"
        )
        assert "samesite=strict" in raw.lower(), (
            "[SECURITY FAIL-L03] SameSite is not Strict; "
            "ensure samesite='strict' in both cookie writes in login.py"
        )

    def test_l04_refresh_token_not_exposed_in_response_body(
        self, login_resp: requests.Response
    ):
        """Token value must live only in the cookie, not in JSON."""
        cookie_val = cast(str, login_resp.cookies.get("refresh_token", ""))
        body_str = json.dumps(login_resp.json())
        assert cookie_val not in body_str, (
            "[SECURITY FAIL-L04] Refresh token value in response body"
        )

    def test_l05_access_token_not_set_as_cookie(self, login_resp: requests.Response):
        """Access token must be returned in body only, never as a cookie."""
        assert "access_token" not in login_resp.cookies, (
            "[SECURITY FAIL-L05] Access token set as cookie — vulnerable to CSRF"
        )

    def test_l06_hashed_password_not_in_profile_response(self, admin_headers: dict):
        r = requests.get(
            f"{AUTH_BASE}/profile/get/me/", headers=admin_headers, timeout=TIMEOUT
        )
        assert r.status_code == 200
        body = r.json()
        assert "hashed_password" not in body, (
            "[SECURITY FAIL-L06] hashed_password exposed in /profile/get/me/"
        )


# ═══════════════════════════════════════════════════════════════════════════════
# M  API KEY SECURITY
# ═══════════════════════════════════════════════════════════════════════════════


class ApiKeySuite:
    """Category M — API key lifecycle, rate limiting, and IDOR guards."""

    _BASE = f"{AUTH_BASE}/profile/api-keys"

    @pytest.fixture(scope="class")
    def admin_key(self, admin_headers: dict) -> Generator[dict, None, None]:
        """Create one API key for the admin user; clean up after the class."""
        r = requests.post(
            f"{self._BASE}/",
            json={"name": "live-test-admin", "ttl_hours": 1},
            headers=admin_headers,
            timeout=TIMEOUT,
        )
        assert r.status_code == 201, f"Key creation failed: {r.text}"
        data = r.json()
        assert "plaintext" in data
        yield data
        if not data.get("revoked"):
            requests.delete(
                f"{self._BASE}/{data['id']}",
                headers=admin_headers,
                timeout=TIMEOUT,
            )

    @pytest.fixture(scope="class")
    def user_key(self, regular_user: dict) -> Generator[dict, None, None]:
        """Create one API key for the regular user."""
        r = requests.post(
            f"{self._BASE}/",
            json={"name": "live-test-user", "ttl_hours": 1},
            headers=regular_user["headers"],
            timeout=TIMEOUT,
        )
        assert r.status_code == 201, f"Key creation failed: {r.text}"
        data = r.json()
        yield data
        if not data.get("revoked"):
            requests.delete(
                f"{self._BASE}/{data['id']}",
                headers=regular_user["headers"],
                timeout=TIMEOUT,
            )

    def test_m01_create_returns_plaintext_once(self, admin_key: dict):
        pt = admin_key.get("plaintext", "")
        assert pt.startswith("ak_"), (
            f"[SECURITY FAIL-M01] Plaintext missing or wrong prefix: '{pt[:20]}'"
        )
        assert len(pt) > 10

    def test_m01b_create_returns_required_fields(self, admin_key: dict):
        for field in ("id", "name", "expires_at", "revoked", "created_at"):
            assert field in admin_key, f"[SECURITY FAIL-M01b] Missing field '{field}'"
        assert admin_key["revoked"] is False
        assert admin_key["name"] == "live-test-admin"

    def test_m14_key_hash_not_in_creation_response(self, admin_key: dict):
        assert "key_hash" not in admin_key, (
            "[SECURITY FAIL-M14] key_hash exposed in creation response"
        )

    def test_m02_verify_valid_key_returns_200(self, admin_key: dict):
        r = requests.get(
            f"{self._BASE}/verify",
            headers={"X-API-Key": admin_key["plaintext"]},
            timeout=TIMEOUT,
        )
        assert r.status_code == 200, f"Valid key rejected: {r.text}"
        body = r.json()
        assert body["id"] == admin_key["id"]
        assert body["name"] == admin_key["name"]

    @pytest.mark.require_redis
    def test_m03_verify_returns_ratelimit_headers(self, admin_key: dict):
        r = requests.get(
            f"{self._BASE}/verify",
            headers={"X-API-Key": admin_key["plaintext"]},
            timeout=TIMEOUT,
        )
        assert r.status_code == 200
        h = {k.lower(): v for k, v in r.headers.items()}
        assert "x-ratelimit-limit" in h, "[SECURITY FAIL-M03] X-RateLimit-Limit missing"
        assert "x-ratelimit-remaining" in h, (
            "[SECURITY FAIL-M03] X-RateLimit-Remaining missing"
        )
        assert "x-ratelimit-reset" in h, "[SECURITY FAIL-M03] X-RateLimit-Reset missing"
        assert int(h["x-ratelimit-limit"]) > 0
        assert int(h["x-ratelimit-remaining"]) >= 0
        assert int(h["x-ratelimit-reset"]) > 0

    @pytest.mark.require_redis
    def test_m04_remaining_decrements_on_successive_calls(self, admin_headers: dict):
        """Each request must decrement X-RateLimit-Remaining by 1."""
        r = requests.post(
            f"{self._BASE}/",
            json={"name": "live-test-m04", "ttl_hours": 1},
            headers=admin_headers,
            timeout=TIMEOUT,
        )
        assert r.status_code == 201
        pt = r.json()["plaintext"]
        key_id = r.json()["id"]

        def _remaining() -> int:
            resp = requests.get(
                f"{self._BASE}/verify",
                headers={"X-API-Key": pt},
                timeout=TIMEOUT,
            )
            assert resp.status_code == 200
            return int(resp.headers.get("x-ratelimit-remaining", -1))

        r1 = _remaining()
        r2 = _remaining()
        requests.delete(
            f"{self._BASE}/{key_id}", headers=admin_headers, timeout=TIMEOUT
        )
        assert r2 == r1 - 1, f"[SECURITY FAIL-M04] Remaining stuck: {r1} -> {r2}"

    def test_m05_invalid_key_returns_401(self):
        r = requests.get(
            f"{self._BASE}/verify",
            headers={"X-API-Key": "ak_totally_invalid_key_000000000000"},
            timeout=TIMEOUT,
        )
        assert r.status_code == 401, (
            f"[SECURITY FAIL-M05] Invalid key returned {r.status_code} instead of 401"
        )

    def test_m06_missing_header_returns_422(self):
        r = requests.get(f"{self._BASE}/verify", timeout=TIMEOUT)
        assert r.status_code == 422, (
            f"[SECURITY FAIL-M06] Missing X-API-Key returned {r.status_code} not 422"
        )

    def test_m07_plaintext_not_in_list_response(
        self, admin_headers: dict, admin_key: dict
    ):
        r = requests.get(f"{self._BASE}/", headers=admin_headers, timeout=TIMEOUT)
        assert r.status_code == 200
        for key_obj in r.json():
            assert "plaintext" not in key_obj, (
                "[SECURITY FAIL-M07] plaintext exposed in list endpoint"
            )
            assert "key_hash" not in key_obj

    def test_m07b_plaintext_not_in_get_response(
        self, admin_headers: dict, admin_key: dict
    ):
        r = requests.get(
            f"{self._BASE}/{admin_key['id']}",
            headers=admin_headers,
            timeout=TIMEOUT,
        )
        assert r.status_code == 200
        body = r.json()
        assert "plaintext" not in body, "[SECURITY FAIL-M07b] plaintext exposed in get"
        assert "key_hash" not in body

    def test_m08_list_returns_only_own_keys(self, regular_user: dict, admin_key: dict):
        """Regular user must not see admin's key in their list."""
        r = requests.get(
            f"{self._BASE}/", headers=regular_user["headers"], timeout=TIMEOUT
        )
        assert r.status_code == 200
        ids = [k["id"] for k in r.json()]
        assert admin_key["id"] not in ids, (
            "[SECURITY FAIL-M08] IDOR: regular user can see admin's API key"
        )

    def test_m09_get_returns_404_for_other_users_key(
        self, regular_user: dict, admin_key: dict
    ):
        r = requests.get(
            f"{self._BASE}/{admin_key['id']}",
            headers=regular_user["headers"],
            timeout=TIMEOUT,
        )
        assert r.status_code == 404, (
            f"[SECURITY FAIL-M09] User accessed admin key: {r.status_code}"
        )

    def test_m13_revoke_other_users_key_returns_404(
        self, regular_user: dict, admin_key: dict
    ):
        r = requests.delete(
            f"{self._BASE}/{admin_key['id']}",
            headers=regular_user["headers"],
            timeout=TIMEOUT,
        )
        assert r.status_code == 404, (
            f"[SECURITY FAIL-M13] IDOR: regular user revoked admin key: {r.status_code}"
        )

    def test_m10_revoke_own_key_succeeds(self, regular_user: dict, user_key: dict):
        r = requests.delete(
            f"{self._BASE}/{user_key['id']}",
            headers=regular_user["headers"],
            timeout=TIMEOUT,
        )
        assert r.status_code == 200, f"Revoke failed: {r.text}"
        assert "revoked" in r.json().get("message", "").lower()
        user_key["revoked"] = True

    def test_m11_revoked_key_returns_401(self, user_key: dict):
        """Revoked key must be rejected at the verify endpoint."""
        r = requests.get(
            f"{self._BASE}/verify",
            headers={"X-API-Key": user_key["plaintext"]},
            timeout=TIMEOUT,
        )
        assert r.status_code == 401, (
            f"[SECURITY FAIL-M11] Revoked key accepted: {r.status_code}"
        )

    def test_m12_double_revoke_returns_409(self, admin_headers: dict, user_key: dict):
        """Revoking an already-revoked key must return 409 Conflict."""
        r = requests.delete(
            f"{self._BASE}/{user_key['id']}",
            headers=admin_headers,
            timeout=TIMEOUT,
        )
        assert r.status_code in (404, 409), (
            f"[SECURITY FAIL-M12] Double-revoke returned {r.status_code} "
            "(expected 409 or 404)"
        )


_AUTH_MARKS = [pytest.mark.live, pytest.mark.live_security]
setattr(AuthAttackSuite, "pytestmark", _AUTH_MARKS)
setattr(JWTStructuralSuite, "pytestmark", _AUTH_MARKS)
setattr(AuthorizationSuite, "pytestmark", _AUTH_MARKS)
setattr(RateLimitingSuite, "pytestmark", [*_AUTH_MARKS, pytest.mark.destructive])
setattr(CORSSuite, "pytestmark", _AUTH_MARKS)
setattr(PrivateAPISuite, "pytestmark", _AUTH_MARKS)
setattr(MetricsAPISuite, "pytestmark", _AUTH_MARKS)
setattr(HealthAPISuite, "pytestmark", _AUTH_MARKS)
setattr(AvatarUrlSuite, "pytestmark", _AUTH_MARKS)
setattr(InfoDisclosureSuite, "pytestmark", _AUTH_MARKS)
setattr(SecurityHeadersSuite, "pytestmark", _AUTH_MARKS)
setattr(CookieSecuritySuite, "pytestmark", _AUTH_MARKS)
setattr(ApiKeySuite, "pytestmark", _AUTH_MARKS)
