"""Pytest plugin for reusable live security tests."""

from __future__ import annotations

import base64
import hashlib
import json
import uuid
import warnings
from collections.abc import Callable, Iterator
from pathlib import Path
from typing import Protocol, TypeAlias, cast

import pytest
import requests
from cryptography.hazmat.primitives.asymmetric.ec import (
    EllipticCurve,
    EllipticCurvePrivateKey,
)
from cryptography.hazmat.primitives.asymmetric.rsa import RSAPrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

from security_tests_m8 import _availability
from security_tests_m8._admin_session import ADMIN_SESSION
from security_tests_m8._ai_fixtures import (  # noqa: F401 - fixtures the plugin registers
    ai_gateway,
    ai_operator,
    ai_replicas,
    ai_stub,
    ai_world,
)
from security_tests_m8._config import configure_from_env, get_config
from security_tests_m8._detection import StackInfo, detect_stack
from security_tests_m8._preflight import PreflightError, run_live_preflight
from security_tests_m8.forge import forge_asymmetric

_PrivateKey: TypeAlias = RSAPrivateKey | EllipticCurvePrivateKey
_Forge = Callable[..., str]


class _PublicKey(Protocol):
    def public_bytes(self, encoding: Encoding, format: PublicFormat) -> bytes: ...


def _build_ec_curves() -> dict[str, EllipticCurve]:
    from cryptography.hazmat.primitives.asymmetric import ec

    return {
        "P-256": ec.SECP256R1(),
        "P-384": ec.SECP384R1(),
        "P-521": ec.SECP521R1(),
    }


_EC_CURVES = _build_ec_curves()


def _b64int(value: str) -> int:
    return int.from_bytes(
        base64.urlsafe_b64decode(value + "=" * (-len(value) % 4)), "big"
    )


def _jwk_to_public_key(jwk: dict[str, object]) -> _PublicKey:
    from cryptography.hazmat.primitives.asymmetric import ec, rsa

    if jwk["kty"] == "RSA":
        return rsa.RSAPublicNumbers(
            _b64int(str(jwk["e"])), _b64int(str(jwk["n"]))
        ).public_key()
    if jwk["kty"] == "EC":
        curve_name = str(jwk.get("crv", ""))
        if curve_name not in _EC_CURVES:
            raise ValueError(f"Unsupported EC curve: {curve_name!r}")
        return ec.EllipticCurvePublicNumbers(
            _b64int(str(jwk["x"])),
            _b64int(str(jwk["y"])),
            _EC_CURVES[curve_name],
        ).public_key()
    raise ValueError(f"Unsupported JWK kty: {jwk['kty']!r}")


def _pub_der(key: _PublicKey) -> bytes:
    from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

    return key.public_bytes(Encoding.DER, PublicFormat.SubjectPublicKeyInfo)


_KID_HEX_LENGTH = 16


def jwk_der_kid(jwk: dict[str, object]) -> str:
    """Return the canonical ``kid`` for a JWK's own public-key material.

    Same derivation as ``fa-auth-m8``'s ``derive_kid`` and ``init-keys.sh`` —
    and the independent reimplementation in this package's own deployment
    preflight (``security_tests_m8.deployment._derive_kid``): SHA-256 of the
    key's SubjectPublicKeyInfo DER encoding, first 16 hex characters. Built
    from the JWK's own ``n``/``e`` or ``x``/``y`` components rather than a PEM
    file, so it can run against a live JWKS response with no filesystem
    access to the issuer's key material — the published ``kid`` is only a
    label (``ACCESS_KEY_ID``/``ACCESS_KEY_ID_OLD``, see
    ``auth_user_service.routes.jwks``); this recomputes the value that label
    is supposed to equal.
    """
    der = _pub_der(_jwk_to_public_key(jwk))
    return hashlib.sha256(der).hexdigest()[:_KID_HEX_LENGTH]


def _find_committed_private_key(
    live_jwks: list[dict[str, object]], repo_root: Path
) -> tuple[Path, dict[str, object]] | None:
    from cryptography.hazmat.primitives.serialization import load_pem_public_key

    committed: list[tuple[Path, bytes]] = []
    for priv_path in repo_root.rglob("private.pem"):
        pub_path = priv_path.parent / "public.pem"
        if not pub_path.exists():
            continue
        try:
            committed.append(
                (
                    priv_path,
                    _pub_der(
                        cast(_PublicKey, load_pem_public_key(pub_path.read_bytes()))
                    ),
                )
            )
        except (OSError, ValueError):
            continue

    for jwk in live_jwks:
        if jwk.get("use", "sig") != "sig":
            continue
        try:
            live_der = _pub_der(_jwk_to_public_key(jwk))
        except (KeyError, TypeError, ValueError):
            continue
        for priv_path, committed_der in committed:
            if committed_der == live_der:
                return priv_path, jwk
    return None


def pytest_addoption(parser: pytest.Parser) -> None:
    """Register command line options for env-driven live test configuration."""
    group = parser.getgroup("security-tests-m8")
    group.addoption(
        "--live-env-file",
        action="store",
        default=None,
        help="Load live security test configuration from this env file.",
    )
    group.addoption(
        "--live-env-override",
        action="store_true",
        default=False,
        help="Let --live-env-file override existing process environment variables.",
    )


def pytest_configure(config: pytest.Config) -> None:
    """Register markers exposed by the package."""
    env_file = config.getoption("--live-env-file")
    if env_file:
        configure_from_env(
            env_file=env_file,
            override_env_file=config.getoption("--live-env-override"),
        )

    markers = {
        "live": "live integration test",
        "live_security": "algorithm-independent live security test",
        "live_asymmetric": "RS256/ES256 live security test",
        "live_hs256": "HS256 live security test",
        "live_stateful": "stateful token-mode live security test",
        "live_stateless": "stateless token-mode live security test",
        "live_hybrid": "hybrid token-mode live security test",
        "live_deployment": "deployment preflight/static live security test",
        "live_ai_gateway": "AI gateway live security test",
        "require_algorithm(*names)": "skip unless detected JWT alg matches",
        "require_token_mode(*names)": "skip unless detected token mode matches",
        "require_redis": "skip unless health reports Redis available",
        "destructive": "test mutates live auth/session/rate-limit state",
    }
    for name, description in markers.items():
        config.addinivalue_line("markers", f"{name}: {description}")


def pytest_sessionstart(session: pytest.Session) -> None:
    """Abort live sessions before collection when the target stack is not runnable."""
    config = get_config()
    if not config.fail_fast_preflight:
        return
    try:
        run_live_preflight(config)
    except PreflightError as exc:
        pytest.exit(f"Live security preflight failed: {exc}", returncode=2)


def _skip_if_algorithm_unmet(item: pytest.Item, detected: StackInfo) -> bool:
    alg_marker = item.get_closest_marker("require_algorithm")
    if alg_marker and detected.algorithm not in alg_marker.args:
        item.add_marker(
            pytest.mark.skip(
                reason=(
                    f"Stack runs {detected.algorithm!r}; "
                    f"test requires one of {alg_marker.args}"
                )
            )
        )
        return True
    return False


def _skip_if_token_mode_unmet(
    item: pytest.Item,
    detected: StackInfo,
    token_mode_unknown_skip: pytest.MarkDecorator,
) -> bool:
    mode_marker = item.get_closest_marker("require_token_mode")
    if not mode_marker:
        return False
    if not detected.token_mode_known:
        item.add_marker(token_mode_unknown_skip)
        return True
    if detected.token_mode not in mode_marker.args:
        item.add_marker(
            pytest.mark.skip(
                reason=(
                    f"Stack token_mode is {detected.token_mode!r}; "
                    f"test requires one of {mode_marker.args}"
                )
            )
        )
        return True
    return False


def _skip_if_redis_unmet(
    item: pytest.Item,
    detected: StackInfo,
    redis_skip: pytest.MarkDecorator,
    redis_unknown_skip: pytest.MarkDecorator,
) -> None:
    needs_redis = (
        item.get_closest_marker("require_redis")
        or "live_stateful" in item.keywords
        or "live_hybrid" in item.keywords
    )
    if not needs_redis:
        return
    if not detected.detail_available:
        item.add_marker(redis_unknown_skip)
    elif not detected.redis_ok:
        item.add_marker(redis_skip)


def pytest_collection_modifyitems(
    config: pytest.Config, items: list[pytest.Item]
) -> None:
    """Skip live tests whose requirements do not match the running stack."""
    detected = detect_stack()
    if not detected.reachable:
        skip = pytest.mark.skip(
            reason="Live stack not reachable; start a stack or configure URLs"
        )
        for item in items:
            if "live" in item.keywords:
                item.add_marker(skip)
        return

    redis_skip = pytest.mark.skip(
        reason="Redis unavailable; rate limiting and stateful JTI checks need Redis"
    )
    redis_unknown_skip = pytest.mark.skip(
        reason=(
            "Redis status unknown — health detail unavailable; "
            "set LIVE_TEST_HEALTH_DETAIL_CREDENTIAL to detect Redis state"
        )
    )
    token_mode_unknown_skip = pytest.mark.skip(
        reason=(
            "Token mode unknown — health detail unavailable; set "
            "LIVE_TEST_HEALTH_DETAIL_CREDENTIAL or LIVE_TEST_TOKEN_MODE"
        )
    )
    for item in items:
        if _skip_if_algorithm_unmet(item, detected):
            continue
        if _skip_if_token_mode_unmet(item, detected, token_mode_unknown_skip):
            continue
        _skip_if_redis_unmet(item, detected, redis_skip, redis_unknown_skip)


@pytest.hookimpl(hookwrapper=True)
def pytest_runtest_call(item: pytest.Item) -> Iterator[None]:
    """Arm the availability guard for the call phase of every live test.

    While armed, a request to a configured target that returns a proxy-down
    signal (502/504, Traefik's bare ``404 page not found``) or drops the
    connection is turned into a skip rather than being misread by a security
    assertion. The guard covers the whole live suite from one place, so an
    unavailable service can never surface as a security finding in the report.
    """
    if "live" not in item.keywords:
        yield
        return
    _availability.set_guard_active(True)
    try:
        yield
    finally:
        _availability.set_guard_active(False)


@pytest.fixture(scope="session")
def stack_config() -> StackInfo:
    """Detected algorithm and token_mode of the running live stack."""
    return detect_stack()


@pytest.fixture(scope="session")
def live_jwks_keys() -> list[dict[str, object]]:
    """Return all JWKs from the configured auth service."""
    config = get_config()
    try:
        response = requests.get(
            f"{config.auth_base_url}/.well-known/jwks.json", timeout=5
        )
        if response.status_code == 200:
            keys = response.json().get("keys", [])
            if isinstance(keys, list):
                return [key for key in keys if isinstance(key, dict)]
    except (ValueError, requests.RequestException):
        pass
    return []


_JWKS_CONCURRENT_SAMPLE_COUNT = 20


def fetch_jwks_concurrently(
    count: int = _JWKS_CONCURRENT_SAMPLE_COUNT,
) -> list[list[dict[str, object]] | None]:
    """Fetch the JWKS endpoint ``count`` times concurrently, one sink each.

    Audit ``§2.3`` traced the plan's originating claim — one endpoint serving
    two RSA keys — to a shared-response artifact: concurrent requests that
    wrote into the *same* mutable sink, so a report describing request N could
    actually be reading response N+1. Each request here gets its own
    ``requests.Session`` (its own connection/file descriptor) and its own slot
    in the returned list, populated by index rather than by
    ``list.append`` from worker threads, so a race can only ever produce a
    wrong value at its own index — never bleed into a neighbor's. A failed or
    non-200 sample is recorded as ``None`` rather than dropped, so the sample
    count returned always equals ``count``.
    """
    from concurrent.futures import ThreadPoolExecutor

    config = get_config()
    url = f"{config.auth_base_url}/.well-known/jwks.json"
    results: list[list[dict[str, object]] | None] = [None] * count

    def _fetch_one(index: int) -> None:
        try:
            with requests.Session() as session:
                response = session.get(url, timeout=config.timeout)
            if response.status_code == 200:
                keys = response.json().get("keys", [])
                if isinstance(keys, list):
                    results[index] = [k for k in keys if isinstance(k, dict)]
        except (ValueError, requests.RequestException):
            pass

    with ThreadPoolExecutor(max_workers=count) as pool:
        list(pool.map(_fetch_one, range(count)))
    return results


def _admin_access_token() -> str:
    config = get_config()
    response = requests.post(
        f"{config.auth_base_url}/login/access-token",
        data={"username": config.admin_email, "password": config.admin_password},
        timeout=config.timeout,
    )
    assert response.status_code == 200, f"Admin login failed: {response.text}"
    return str(response.json()["access_token"])


@pytest.fixture(scope="session")
def admin_headers() -> dict[str, str]:
    """Return Authorization headers for the admin account.

    One token is minted at first use and shared by the whole run. The dict is
    kept current in place: when a test logs the admin in again, which
    supersedes the shared session on a single-session issuer,
    ``_keep_admin_token_current`` re-mints it before the next test.
    """
    return ADMIN_SESSION.ensure(_admin_access_token)


@pytest.fixture
def admin_token(admin_headers: dict[str, str]) -> str:
    """Return the current shared admin access token."""
    return admin_headers["Authorization"].removeprefix("Bearer ")


@pytest.fixture(autouse=True)
def _keep_admin_token_current() -> Iterator[None]:
    """Re-mint the shared admin token after a test whose admin login superseded it."""
    yield
    try:
        ADMIN_SESSION.refresh_if_superseded(_admin_access_token)
    except (AssertionError, requests.RequestException) as exc:
        # Still marked superseded: retried after the next test. A later check
        # that needs the token then fails on its own, with the issuer's answer.
        warnings.warn(f"Could not re-mint the shared admin token: {exc}", stacklevel=1)


@pytest.fixture
def fresh_admin_headers() -> dict[str, str]:
    """Return Authorization headers from a login performed *now*.

    ``admin_headers`` is session-scoped: one token minted at first use and
    reused for the whole run. That is fine for the many checks that only need
    *an* issuer-signed token, but it is wrong for a check whose subject is that
    a valid token is **accepted**. Stacks with single-session semantics revoke
    the previous session on each new login, and the suite logs in repeatedly
    (``fresh_login()``, JWKS kid comparison, the committed-key forge). The
    session token can therefore be legitimately revoked by the time a later
    acceptance check runs — the downstream consumer answers
    ``403 Token has been revoked`` and an otherwise healthy stack reports a
    failure. Acceptance checks use this fixture so the token they present is
    always current.
    """
    config = get_config()
    response = requests.post(
        f"{config.auth_base_url}/login/access-token",
        data={"username": config.admin_email, "password": config.admin_password},
        timeout=config.timeout,
    )
    assert response.status_code == 200, f"Admin login failed: {response.text}"
    return {"Authorization": f"Bearer {response.json()['access_token']}"}


@pytest.fixture(scope="session")
def admin_login() -> dict[str, object]:
    """Return a full admin login response: access token, cookies, and headers."""
    config = get_config()
    response = requests.post(
        f"{config.auth_base_url}/login/access-token",
        data={"username": config.admin_email, "password": config.admin_password},
        timeout=config.timeout,
    )
    assert response.status_code == 200
    token = str(response.json()["access_token"])
    return {
        "access_token": token,
        "cookies": dict(response.cookies),
        "headers": {"Authorization": f"Bearer {token}"},
    }


@pytest.fixture(scope="session")
def regular_user(
    admin_headers: dict[str, str],
) -> Iterator[dict[str, object]]:
    """Create a throwaway non-superuser account, yield credentials, then delete it.

    The account uses a random ``redteam_<hex>@redteam-test.com`` email so each run
    is isolated and never collides with real users. It is removed at session
    teardown via the admin account so a run leaves no standing test identity
    behind. Deletion is best-effort: if the stack is unreachable at teardown the
    cleanup is skipped rather than failing the run.
    """
    config = get_config()
    email = f"redteam_{uuid.uuid4().hex[:8]}@redteam-test.com"
    generated_value = "RedTeam!Pass99"
    response = requests.post(
        f"{config.auth_base_url}/users/new_user/",
        json={
            "email": email,
            "password": generated_value,
            "full_name": "Red Team User",
        },
        headers=admin_headers,
        timeout=config.timeout,
    )
    assert response.status_code == 200, f"Could not create test user: {response.text}"
    user_id = response.json()["id"]
    login = requests.post(
        f"{config.auth_base_url}/login/access-token",
        data={"username": email, "password": generated_value},
        timeout=config.timeout,
    )
    assert login.status_code == 200
    token = str(login.json()["access_token"])
    try:
        yield {
            "id": user_id,
            "email": email,
            "password": generated_value,
            "token": token,
            "cookies": dict(login.cookies),
            "headers": {"Authorization": f"Bearer {token}"},
        }
    finally:
        try:
            requests.delete(
                f"{config.auth_base_url}/users/delete/{user_id}/",
                headers=admin_headers,
                timeout=config.timeout,
            )
        except requests.RequestException:
            pass


@pytest.fixture(scope="session")
def committed_key_forge(
    stack_config: StackInfo, live_jwks_keys: list[dict[str, object]]
) -> _Forge:
    """Return a token forge using a private key found under repo_root."""
    config = get_config()
    detected_alg = stack_config.algorithm
    if not detected_alg.startswith(("RS", "ES")):
        pytest.skip(f"committed_key_forge: symmetric stack ({detected_alg!r})")
    if not live_jwks_keys:
        pytest.skip("committed_key_forge: JWKS unavailable or empty")
    if config.repo_root is None:
        pytest.skip("committed_key_forge: configure(repo_root=...) is required")

    result = _find_committed_private_key(live_jwks_keys, config.repo_root)
    if result is None:
        pytest.skip("committed_key_forge: no committed key matches live JWKS")
    priv_path, matched_jwk = result
    live_kid = str(matched_jwk.get("kid", "unknown"))
    live_alg = str(matched_jwk.get("alg", detected_alg))
    if live_alg != detected_alg:
        warnings.warn(
            f"Health reports algorithm={detected_alg!r}, but JWKS key has "
            f"alg={live_alg!r}; using JWKS value",
            stacklevel=2,
        )
    key_pem = priv_path.read_text(encoding="utf-8")
    live_iss, live_aud = _live_token_issuer_audience()

    def _forge(**kwargs: object) -> str:
        kwargs.setdefault("kid", live_kid)
        kwargs.setdefault("iss", live_iss)
        kwargs.setdefault("aud", live_aud)
        return forge_asymmetric(
            key_pem,
            live_alg,
            is_superuser=_optional_bool(kwargs.get("is_superuser")),
            role=_optional_str(kwargs.get("role")),
            allow_inconsistent_claims=bool(
                kwargs.get("allow_inconsistent_claims", False)
            ),
            token_type=str(kwargs.get("token_type", "access")),
            kid=str(kwargs.get("kid", live_kid)),
            iss=_optional_str(kwargs.get("iss")),
            aud=_optional_str(kwargs.get("aud")),
        )

    return _forge


def _optional_str(value: object) -> str | None:
    if isinstance(value, str):
        return value
    return None


def _optional_bool(value: object) -> bool | None:
    """Keep `None` distinguishable so the canonical claim pair can be derived."""
    if value is None:
        return None
    return bool(value)


def _live_token_issuer_audience() -> tuple[str | None, str | None]:
    config = get_config()
    try:
        sample = requests.post(
            f"{config.auth_base_url}/login/access-token",
            data={"username": config.admin_email, "password": config.admin_password},
            timeout=config.timeout,
        )
        if sample.status_code != 200:
            return None, None
        raw = sample.json()["access_token"].split(".")[1]
        payload = json.loads(base64.urlsafe_b64decode(raw + "=" * (-len(raw) % 4)))
        return payload.get("iss"), payload.get("aud")
    except (KeyError, TypeError, ValueError, requests.RequestException):
        return None, None


@pytest.fixture(scope="session")
def public_key_pem(
    stack_config: StackInfo, live_jwks_keys: list[dict[str, object]]
) -> str:
    """Return a public key PEM reconstructed from JWKS."""
    from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

    alg = stack_config.algorithm
    if not alg.startswith(("RS", "ES")):
        pytest.skip(f"public_key_pem: symmetric stack ({alg!r})")
    if not live_jwks_keys:
        pytest.skip("public_key_pem: JWKS unavailable or empty")
    signing_jwk = next(
        (
            key
            for key in live_jwks_keys
            if key.get("kty") in {"RSA", "EC"}
            and key.get("use", "sig") == "sig"
            and key.get("alg", alg) == alg
        ),
        None,
    )
    if signing_jwk is None:
        pytest.skip(f"public_key_pem: no signing key with alg={alg!r}")
    try:
        pub = _jwk_to_public_key(signing_jwk)
        return pub.public_bytes(
            Encoding.PEM, PublicFormat.SubjectPublicKeyInfo
        ).decode()
    except (KeyError, TypeError, ValueError) as exc:
        pytest.skip(f"public_key_pem: key reconstruction failed: {exc}")


@pytest.fixture(scope="session")
def asymmetric_key_pem(
    stack_config: StackInfo, live_jwks_keys: list[dict[str, object]]
) -> tuple[str, str, str | None]:
    """Return private key PEM, algorithm, and kid for rejection-path tests."""
    alg = stack_config.algorithm
    if not alg.startswith(("RS", "ES")):
        pytest.skip(f"asymmetric_key_pem: symmetric stack ({alg!r})")
    config = get_config()
    if config.repo_root and live_jwks_keys:
        result = _find_committed_private_key(live_jwks_keys, config.repo_root)
        if result is not None:
            priv_path, matched_jwk = result
            return (
                priv_path.read_text(encoding="utf-8"),
                str(matched_jwk.get("alg", alg)),
                str(matched_jwk["kid"]) if matched_jwk.get("kid") else None,
            )
    return _ephemeral_private_key(alg)


def _ephemeral_private_key(alg: str) -> tuple[str, str, None]:
    from cryptography.hazmat.primitives import serialization

    if alg.startswith("RS"):
        from cryptography.hazmat.primitives.asymmetric import rsa

        key: _PrivateKey = rsa.generate_private_key(
            public_exponent=65537, key_size=2048
        )
    else:
        from cryptography.hazmat.primitives.asymmetric import ec

        key = ec.generate_private_key(ec.SECP256R1())
    pem = key.private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.TraditionalOpenSSL,
        serialization.NoEncryption(),
    ).decode()
    return pem, alg, None


@pytest.fixture(scope="session")
def service_base_urls() -> dict[str, str]:
    """Return configured service URL mapping."""
    return dict(get_config().service_base_urls)


@pytest.fixture(scope="session")
def service_base_url() -> str:
    """Return the default configured service URL."""
    return get_config().resolve_service_base_url()


@pytest.fixture(scope="session")
def service_url() -> Callable[[str | None], str]:
    """Return a resolver for named service URLs."""
    return get_config().resolve_service_base_url
