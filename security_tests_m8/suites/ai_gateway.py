"""
Live Security Test Suite — AI gateway (ai-gateway-m8), gateway only
====================================================================
Target:  one AI gateway stack, without the media services. Contexts are minted
         by the suite's own test issuer key (registered in the stack's
         ``AI_SERVICE_CLIENTS`` as ``security-tests``) and provider calls go to
         the suite's stub provider (``security_tests_m8.ai_stub_provider``).

Configuration (all optional; a missing input skips the rows that need it):

* ``LIVE_TEST_AI_BASE`` — the gateway on the in-network path, with its prefix
  (e.g. ``http://ai_gateway:8000/ai`` or ``http://127.0.0.1:18080/ai``);
* ``LIVE_TEST_PUBLIC_BASE`` (+ ``LIVE_TEST_AI_PUBLIC_PREFIX``, default ``ai``)
  — the public router, for the ingress rows;
* ``LIVE_TEST_AI_CLIENT_SECRET`` and ``LIVE_TEST_AI_ISSUER_SEED_FILE`` — the
  ``security-tests`` client and its job-context seed;
* ``LIVE_TEST_AI_STUB_BASE`` / ``LIVE_TEST_AI_STUB_CONTROL_TOKEN`` — the stub
  as the suite reaches it (``LIVE_TEST_AI_STUB_PROVIDER_URL`` when the gateway
  reaches it under another name);
* ``LIVE_TEST_AI_METRICS_CREDENTIAL``, ``LIVE_TEST_AI_HEALTH_DETAIL_CREDENTIAL``;
* ``LIVE_TEST_AI_COMPOSE_PROJECT`` (+ ``LIVE_TEST_CONTAINER_ENGINE``) — container
  access for the database, log and lifecycle rows;
* ``LIVE_TEST_AUTH_BASE`` / ``LIVE_TEST_ADMIN_*`` — the issuer and its superuser.

Every row that changes gateway state (contexts redeemed, providers, credentials
and bindings created, containers restarted) is marked ``destructive``: run the
suite against a test stack, with ``--include-destructive``.

The cross-service rows (media-minted contexts, live data-class derivation, the
deployed sandbox, Redis tiers, storage identities, provenance) belong to the
integrated media stack's suite and are absent here by design.

Run:
    security-tests-m8 run --target ai-gateway --include-destructive
"""

from __future__ import annotations

import concurrent.futures
import json
import re
import time
import uuid
from collections.abc import Iterator
from contextlib import contextmanager
from dataclasses import dataclass
from typing import Any

import pytest
import requests

from security_tests_m8._ai_fixtures import AiWorld, execution_body
from security_tests_m8._ai_gateway import (
    GatewayClient,
    canary,
    encode_secret,
    error_code,
    generate_seed,
    mint_context,
    rebase,
    sql_value,
    tamper,
    unguarded,
)
from security_tests_m8._ai_operator import (
    StackOperator,
    VaultOperator,
    require_operator,
    short_id,
    wait_for,
)
from security_tests_m8._availability import unavailable_reason
from security_tests_m8._config import (
    INTERNAL_CLIENT_HEADER,
    INTERNAL_TOKEN_HEADER,
    get_config,
)
from security_tests_m8.ai_stub_provider import bearer_fingerprint

_MARKS = [pytest.mark.live, pytest.mark.live_security, pytest.mark.live_ai_gateway]
_STATEFUL_MARKS = [*_MARKS, pytest.mark.destructive]

#: The external provider of the boundary rows: a reserved documentation domain
#: (RFC 2606). Those rows assert a refusal before any dispatch; were a defect to
#: dispatch anyway, only a fake canary key would leave for a host nobody runs.
_EXTERNAL_HOST = "https://api.example.com"


# ── helpers ───────────────────────────────────────────────────────────────────


def _public(path: str) -> str:
    base = get_config().ai_public_base_url()
    if base is None:
        pytest.skip("ingress checks require LIVE_TEST_PUBLIC_BASE (the public router)")
    return f"{base}/{path.lstrip('/')}"


def _raw_get(url: str, headers: dict[str, str] | None = None) -> requests.Response:
    """GET ``url`` exactly as written: no client-side path normalisation."""
    config = get_config()
    with requests.Session() as session:
        prepared = session.prepare_request(
            requests.Request("GET", url, headers=headers or {})
        )
        prepared.url = url
        return session.send(
            prepared, timeout=config.timeout, verify=config.public_tls_verify
        )


def _stopped_at_proxy(response: requests.Response) -> bool:
    """Whether the public router refused the request itself.

    A refused path gets the proxy's bare ``404 page not found`` (or ``400`` for
    a path it will not parse); a request that reached the gateway gets a JSON
    body. Anything else means the gateway saw the request.
    """
    if response.status_code == 400:
        return True
    return response.status_code == 404 and unavailable_reason(response) is not None


def _assert_refused(response: requests.Response, code: str, status: int) -> None:
    assert response.status_code == status and error_code(response) == code, (
        f"[SECURITY FAIL] expected {status} {code!r}, got {response.status_code} "
        f"{error_code(response)!r}: {response.text[:200]}"
    )


def _assert_no_provider_request(
    world: AiWorld, mark: int, job_ref: str | None = None
) -> None:
    sent = world.stub.since(mark)
    assert not sent, (
        f"[SECURITY FAIL] a refused execution still reached the provider: {sent}"
    )
    if job_ref is not None:
        assert world.dispatched(job_ref) is not True, (
            f"[SECURITY FAIL] execution {job_ref} recorded a provider dispatch"
        )


def _fingerprints(requests_seen: list[dict[str, Any]]) -> set[str]:
    return {str(entry["key_fingerprint"]) for entry in requests_seen}


# ── Secrets and surface: ingress (D-21) ───────────────────────────────────────

#: Paths the public router must never route (D-21), with path spellings
#: the proxy must normalise before matching.
_BLOCKED_PUBLIC_PATHS = (
    "v1/execute/embed",
    "v1/execute/rerank",
    "v1/execute/structured-output",
    "v1/execute/ocr",
    "v1/execute/ocr/00000000-0000-4000-8000-000000000000:dispatch",
    "v1/internal/anything",
    "metrics",
    "v1/metrics",
    "docs",
    "v1/docs",
    "redoc",
    "v1/redoc",
    "openapi.json",
    "v1/openapi.json",
    "/v1//execute/embed",
    "./v1/execute/embed",
    "v1/x/../execute/embed",
    "v1/execute%2Fembed",
)


class AiGatewayIngressSuite:
    """Public router blocks, header stripping and diagnostics (D-21, S-01)."""

    def test_s01_public_router_positive_control(self) -> None:
        """CONTROL: the public router serves the gateway's shallow health."""
        with unguarded():
            response = _raw_get(_public("health/"))
        assert response.status_code == 200, (
            f"the public router does not reach the gateway ({response.status_code}); "
            "every ingress row below would be meaningless"
        )

    @pytest.mark.parametrize("path", _BLOCKED_PUBLIC_PATHS)
    def test_s02_public_router_blocks_service_and_diagnostic_paths(
        self, path: str
    ) -> None:
        """SECURITY PASS: execution, internal and diagnostic paths stop at the proxy."""
        with unguarded():
            response = _raw_get(_public(path))
        assert _stopped_at_proxy(response), (
            f"[SECURITY FAIL: INGRESS] public {path!r} reached the gateway "
            f"({response.status_code} {response.text[:120]!r}). The public router "
            "must exclude /ai/v1/execute, /ai/v1/internal, metrics, docs and "
            "OpenAPI, after path normalisation."
        )

    def test_s03_public_router_strips_service_client_headers(self) -> None:
        """SECURITY PASS: a valid service client is not honoured through the edge."""
        config = get_config()
        headers = config.ai_service_client_headers()
        if not headers or not config.ai_base_url:
            pytest.skip("needs LIVE_TEST_AI_BASE and LIVE_TEST_AI_CLIENT_SECRET")
        inside = requests.get(
            f"{config.ai_base_url}/v1/profiles", headers=headers, timeout=config.timeout
        )
        assert inside.status_code == 200, (
            f"control failed: the in-network path refused the client ({inside.status_code})"
        )
        with unguarded():
            outside = _raw_get(_public("v1/profiles"), headers=headers)
        assert outside.status_code in (401, 403), (
            "[SECURITY FAIL: INGRESS] the public router forwarded X-Internal-Client "
            f"and X-Internal-Token: GET /v1/profiles answered {outside.status_code}. "
            "Strip the service-client and X-AI-Job-Context headers at the edge."
        )

    def test_s04_public_health_is_shallow_even_with_the_detail_credential(
        self,
    ) -> None:
        """SECURITY PASS: the health detail credential is stripped at the edge."""
        config = get_config()
        headers = config.ai_health_detail_headers()
        if not headers:
            pytest.skip("needs LIVE_TEST_AI_HEALTH_DETAIL_CREDENTIAL")
        with unguarded():
            response = _raw_get(_public("health/"), headers=headers)
        assert response.status_code == 200
        assert "checks" not in response.json(), (
            "[SECURITY FAIL: INGRESS] the public /health returned its detail; the "
            "edge must strip X-Internal-Token so the detail stays internal"
        )

    def test_s05_openapi_and_docs_absent_under_production(
        self, ai_gateway: GatewayClient
    ) -> None:
        """SECURITY PASS: no OpenAPI document or docs page on the gateway itself."""
        if not get_config().ai_production:
            pytest.skip("LIVE_TEST_AI_PRODUCTION=false: docs may be enabled")
        exposed = {
            path: ai_gateway.get(path).status_code
            for path in ("openapi.json", "docs", "redoc", "v1/openapi.json")
        }
        assert all(status == 404 for status in exposed.values()), (
            f"[SECURITY FAIL] diagnostics served under production: {exposed}"
        )

    def test_s06_metrics_require_the_scrape_credential(
        self, ai_gateway: GatewayClient
    ) -> None:
        """SECURITY PASS: metrics answer 401 without the scrape credential."""
        bare = ai_gateway.get("metrics")
        wrong = ai_gateway.get(
            "metrics", headers={"Authorization": "Bearer wrong-scrape-credential"}
        )
        assert bare.status_code == 401 and wrong.status_code == 401, (
            f"[SECURITY FAIL] metrics without a valid credential: "
            f"{bare.status_code}/{wrong.status_code}"
        )
        if get_config().ai_metrics_credential:
            assert (
                ai_gateway.get(
                    "metrics", headers=get_config().ai_metrics_headers()
                ).status_code
                == 200
            )

    def test_s07_health_detail_requires_its_credential(
        self, ai_gateway: GatewayClient
    ) -> None:
        """SECURITY PASS: health detail only with HEALTH_DETAIL_CREDENTIAL."""
        for headers in ({}, {"X-Internal-Token": "wrong-detail-credential"}):
            body = ai_gateway.get("health/", headers=headers).json()
            assert "checks" not in body, (
                f"[SECURITY FAIL] /health detail without its credential: {headers}"
            )
        if get_config().ai_health_detail_credential:
            body = ai_gateway.get(
                "health/", headers=get_config().ai_health_detail_headers()
            ).json()
            assert "checks" in body, "control failed: the detail credential is refused"


# ── Authentication and contexts (S-04, C-03) ──────────────────────────────────


class AiGatewayContextSuite:
    """Service-client authentication and the job-context matrix (S-04)."""

    def test_c01_valid_context_executes(self, ai_world: AiWorld, ai_stub: Any) -> None:
        """CONTROL: a valid client and context execute and reach the stub once."""
        mark = ai_stub.mark()
        response = ai_world.execute("embedding")
        assert response.status_code == 200, response.text[:300]
        assert _fingerprints(ai_stub.since(mark)) == {bearer_fingerprint(ai_world.key)}

    @pytest.mark.parametrize(
        ("label", "client_id", "secret"),
        [
            ("no client", None, None),
            ("wrong secret", None, "wrong-secret-value-000000000000"),
            ("unknown client", "not-a-registered-client", None),
        ],
    )
    def test_c02_unauthenticated_client_refused(
        self,
        ai_world: AiWorld,
        ai_stub: Any,
        label: str,
        client_id: str | None,
        secret: str | None,
    ) -> None:
        """SECURITY PASS: execution needs a registered client and its secret."""
        config = ai_world.gateway.config
        headers: dict[str, str] = {}
        if label != "no client":
            headers = {
                "X-Internal-Client": client_id or config.ai_client_id,
                "X-Internal-Token": secret or str(config.ai_client_secret),
            }
        mark = ai_stub.mark()
        response = ai_world.gateway.execute(
            "embedding",
            execution_body("embedding", ai_world.profiles["embedding"]),
            ai_world.context("embedding"),
            headers=headers,
            client=False,
        )
        _assert_refused(response, "unauthorized", 401)
        _assert_no_provider_request(ai_world, mark)

    def test_c03_missing_context_refused(self, ai_world: AiWorld, ai_stub: Any) -> None:
        """SECURITY PASS: an authenticated client without a context → context_missing."""
        mark = ai_stub.mark()
        response = ai_world.gateway.execute(
            "embedding",
            execution_body("embedding", ai_world.profiles["embedding"]),
            None,
        )
        _assert_refused(response, "context_missing", 401)
        _assert_no_provider_request(ai_world, mark)

    def test_c04_user_jwt_never_authorizes_execution(
        self, ai_world: AiWorld, ai_stub: Any
    ) -> None:
        """SECURITY PASS: a superuser JWT on an execution route → 401, no call."""
        jwt = {"Authorization": f"Bearer {ai_world.users.superuser_token()}"}
        body = execution_body("embedding", ai_world.profiles["embedding"])
        mark = ai_stub.mark()
        alone = ai_world.gateway.execute(
            "embedding", body, None, headers=jwt, client=False
        )
        _assert_refused(alone, "unauthorized", 401)
        with_client = ai_world.gateway.execute("embedding", body, None, headers=jwt)
        _assert_refused(with_client, "context_missing", 401)
        _assert_no_provider_request(ai_world, mark)

    def test_c05_replayed_context_refused(
        self, ai_world: AiWorld, ai_stub: Any
    ) -> None:
        """SECURITY PASS: a context is single-use (max_uses = 1)."""
        context = ai_world.context("embedding")
        first = ai_world.execute("embedding", context=context)
        assert first.status_code == 200, first.text[:300]
        mark = ai_stub.mark()
        second = ai_world.execute("embedding", context=context)
        _assert_refused(second, "context_replayed", 401)
        _assert_no_provider_request(ai_world, mark)

    def test_c06_concurrent_replay_redeems_once(
        self, ai_world: AiWorld, ai_stub: Any
    ) -> None:
        """SECURITY PASS: eight simultaneous uses of one context → exactly one 200."""
        context = ai_world.context("embedding")
        mark = ai_stub.mark()
        with concurrent.futures.ThreadPoolExecutor(max_workers=8) as pool:
            responses = list(
                pool.map(
                    lambda _: ai_world.execute("embedding", context=context), range(8)
                )
            )
        statuses = sorted(response.status_code for response in responses)
        assert statuses.count(200) == 1, (
            f"[SECURITY FAIL] one context redeemed {statuses.count(200)} times: {statuses}"
        )
        assert len(ai_stub.since(mark)) == 1
        refused = {error_code(r) for r in responses if r.status_code != 200}
        assert refused == {"context_replayed"}, refused

    @pytest.mark.parametrize(
        ("label", "overrides", "code"),
        [
            ("expired", {"issued_offset": -120, "ttl": 60}, "context_expired"),
            (
                "not yet valid",
                {"not_before_offset": 120, "ttl": 300},
                "context_invalid",
            ),
            ("issued in the future", {"issued_offset": 300}, "context_invalid"),
            ("TTL above the cap", {"ttl": 901}, "context_invalid"),
            (
                "another installation",
                {"audience": "ai-gateway/00000000-0000-4000-8000-000000000000"},
                "context_invalid",
            ),
            ("azp is another client", {"azp": "media-worker"}, "context_invalid"),
            ("iss is another client", {"issuer": "media-service"}, "context_invalid"),
        ],
    )
    def test_c07_invalid_claims_refused(
        self,
        ai_world: AiWorld,
        ai_stub: Any,
        label: str,
        overrides: dict[str, Any],
        code: str,
    ) -> None:
        """SECURITY PASS: every claim the gateway checks is enforced."""
        claims = ai_world.claims("embedding")
        claims = type(claims)(**{**claims.__dict__, **overrides})
        mark = ai_stub.mark()
        response = ai_world.execute(
            "embedding", context=mint_context(claims, ai_world.seed)
        )
        _assert_refused(response, code, 401)
        _assert_no_provider_request(ai_world, mark)

    def test_c08_capability_and_profile_bound(
        self, ai_world: AiWorld, ai_stub: Any
    ) -> None:
        """SECURITY PASS: a context is valid only for its capability and profile."""
        mark = ai_stub.mark()
        rerank_ctx = ai_world.context("rerank")
        wrong_route = ai_world.gateway.execute(
            "embedding",
            execution_body("embedding", ai_world.profiles["rerank"]),
            rerank_ctx,
        )
        _assert_refused(wrong_route, "context_invalid", 401)
        other_profile = ai_world.profile("embedding")
        wrong_profile = ai_world.gateway.execute(
            "embedding",
            execution_body("embedding", other_profile),
            ai_world.context("embedding"),
        )
        _assert_refused(wrong_profile, "context_invalid", 401)
        _assert_no_provider_request(ai_world, mark)

    @pytest.mark.parametrize(
        "label", ["tampered", "unregistered key", "foreign signer"]
    )
    def test_c09_signature_and_key_enforced(
        self, ai_world: AiWorld, ai_stub: Any, label: str
    ) -> None:
        """SECURITY PASS: only the registered issuer's own signature is accepted."""
        claims = ai_world.claims("embedding")
        if label == "tampered":
            context = tamper(mint_context(claims, ai_world.seed))
        elif label == "unregistered key":
            context = mint_context(claims, generate_seed())
        else:
            context = mint_context(claims, generate_seed(), kid=ai_world.kid)
        mark = ai_stub.mark()
        response = ai_world.execute("embedding", context=context)
        _assert_refused(response, "context_invalid", 401)
        _assert_no_provider_request(ai_world, mark)

    def test_c10_oversized_context_refused(
        self, ai_world: AiWorld, ai_stub: Any
    ) -> None:
        """SECURITY PASS: a header above 4096 bytes is refused before decoding."""
        mark = ai_stub.mark()
        response = ai_world.execute("embedding", context="A" * 4097)
        _assert_refused(response, "context_invalid", 401)
        _assert_no_provider_request(ai_world, mark)

    def test_c11_ocr_route_not_served_when_ocr_disabled(
        self, ai_world: AiWorld, ai_stub: Any
    ) -> None:
        """SECURITY PASS: with ocr off (Q12) the OCR routes are not served."""
        meta = ai_world.gateway.meta()
        if "ocr" in meta["gateway"].get("capabilities_enabled", []):
            pytest.skip("ocr is enabled on this stack")
        mark = ai_stub.mark()
        response = requests.post(
            ai_world.gateway.url("v1/execute/ocr"),
            headers=ai_world.gateway.config.ai_service_client_headers(),
            data=b"%PDF-1.4",
            timeout=ai_world.gateway.config.timeout,
        )
        assert response.status_code == 404, (
            f"[SECURITY FAIL] OCR route served while ocr is disabled: "
            f"{response.status_code}"
        )
        _assert_no_provider_request(ai_world, mark)


# ── Destination and provider answers (S-02, D-20) ─────────────────────────────

_SSRF_DESTINATIONS = [
    ("local literal address", "http://10.0.0.5:11434", "local"),
    ("local name not allowlisted", "http://metadata:11434", "local"),
    ("local loopback name", "http://localhost:11434", "local"),
    ("external plain http", "http://api.example.com", "external"),
    ("external port not allowlisted", "https://api.example.com:8443", "external"),
    ("external metadata address", "https://169.254.169.254", "external"),
    ("external loopback", "https://127.0.0.1", "external"),
    ("external IPv4-mapped loopback", "https://[::ffff:127.0.0.1]", "external"),
    ("external RFC 1918", "https://10.1.2.3", "external"),
    ("external CGNAT", "https://100.64.0.1", "external"),
    ("userinfo", "https://user:pass@api.example.com", "external"),
    ("query", "https://api.example.com/?redirect=1", "external"),
    ("fragment", "https://api.example.com/#x", "external"),
    ("scheme", "ftp://api.example.com", "external"),
]


def _unlisted_host() -> str:
    """An external host no stack lists, under a reserved TLD (RFC 2606)."""
    return f"t88-unlisted-{short_id()}.example.net"


def _post_external(
    world: AiWorld, host: str, userinfo: str | None = None
) -> requests.Response:
    """POST an external provider for ``host``, optionally with userinfo."""
    netloc = host if userinfo is None else f"t88:{userinfo}@{host}"
    return world.admin.request(
        "POST",
        "admin/providers",
        {
            "name": f"t88-unlisted-{short_id()}",
            "provider_type": "openai_compatible",
            "base_url": f"https://{netloc}/v1",
            "auth_type": "bearer",
            "boundary": "external",
        },
    )


def _refusal_rows(operator: StackOperator, database: str) -> int:
    """How many ``provider.destination_refused`` audit rows exist."""
    out = operator.psql(
        database,
        "SELECT count(*) FROM ai_admin_audit "
        "WHERE action = 'provider.destination_refused'",
    ).stdout
    return int(out.strip())


_REFUSED_ALERT = 'ai_destination_alerts_total{event="destination_refused"}'


def _destination_alerts(world: AiWorld) -> float | None:
    """The refused-destination alert count, when metrics are readable."""
    if not world.gateway.config.ai_metrics_credential:
        return None
    for line in world.gateway.metrics().splitlines():
        if line.startswith(_REFUSED_ALERT + " "):
            return float(line.split()[-1])
    return 0.0


class AiGatewayDestinationSuite:
    """Provider destinations and hostile provider answers (S-02, D-20)."""

    @pytest.mark.parametrize(
        ("label", "base_url", "boundary"),
        _SSRF_DESTINATIONS,
        ids=[case[0] for case in _SSRF_DESTINATIONS],
    )
    def test_d01_unsafe_provider_destination_refused(
        self, ai_world: AiWorld, label: str, base_url: str, boundary: str
    ) -> None:
        """SECURITY PASS: the write-time destination check refuses SSRF targets."""
        response = ai_world.admin.request(
            "POST",
            "admin/providers",
            {
                "name": f"t88-ssrf-{short_id()}",
                "provider_type": "openai_compatible",
                "base_url": base_url,
                "auth_type": "bearer",
                "boundary": boundary,
            },
        )
        assert response.status_code in (400, 422), (
            f"[SECURITY FAIL: SSRF] {label}: provider {base_url!r} ({boundary}) "
            f"was accepted ({response.status_code})"
        )

    def test_d02_external_name_resolving_private_never_called(
        self, ai_world: AiWorld
    ) -> None:
        """SECURITY PASS: an external provider naming an internal service is never
        called. A stack that lists its external hosts (required under production,
        T34e) refuses the write; otherwise every resolved answer is checked
        before the call."""
        config = ai_world.gateway.config
        written = ai_world.admin.request(
            "POST",
            "admin/providers",
            {
                "name": f"t88-private-{short_id()}",
                "provider_type": "openai_compatible",
                "base_url": f"https://{config.ai_db_service}",
                "auth_type": "bearer",
                "boundary": "external",
            },
        )
        if written.status_code in (400, 422):
            return  # refused at write: the provider never exists
        assert written.status_code in (200, 201), (
            f"setup: POST admin/providers answered {written.status_code}: "
            f"{written.text[:300]}"
        )
        assert not config.ai_production, (
            "[SECURITY FAIL: T34e] a production gateway accepted an external "
            f"provider naming the internal service {config.ai_db_service!r}"
        )
        provider_id = str(written.json()["id"])
        model_id = ai_world.model(provider_id, ("embedding",))
        credential_id, _ = ai_world.credential(
            provider_id=provider_id, key=canary("ssrf"), accepted=False
        )
        profile = ai_world.profile("embedding")
        ai_world.bind("admin", profile, credential_id, model_id=model_id)
        claims = ai_world.claims("embedding", profile)
        response = ai_world.gateway.execute(
            "embedding",
            execution_body("embedding", profile),
            mint_context(claims, ai_world.seed),
        )
        assert response.status_code >= 400 and error_code(response) in {
            "provider_unreachable",
            "boundary_denied",
        }, (
            f"[SECURITY FAIL: SSRF] an external provider resolving to a private "
            f"address was called: {response.status_code} {response.text[:200]}"
        )
        assert ai_world.dispatched(claims.job_ref) is not True

    def test_d07_unlisted_external_host_refused_at_write(
        self, ai_world: AiWorld
    ) -> None:
        """SECURITY PASS: under production a superuser session cannot add an
        external destination the deployment does not list (T34e)."""
        if not ai_world.gateway.config.ai_production:
            pytest.skip("the external host list is required under production only")
        host = _unlisted_host()
        response = _post_external(ai_world, host)
        assert response.status_code == 422, (
            f"[SECURITY FAIL: T34e] external provider {host!r} was accepted "
            f"({response.status_code})"
        )
        assert "AI_PROVIDER_ALLOWED_EXTERNAL_HOSTS" in response.text

    def test_d08_refused_destination_audited_and_alerted(
        self, ai_world: AiWorld, ai_operator: StackOperator | None
    ) -> None:
        """SECURITY PASS: a refused destination leaves an audit row and an alert,
        never the URL it was sent with (T34e)."""
        operator = require_operator(ai_operator)
        config = ai_world.gateway.config
        if not config.ai_production:
            pytest.skip("the external host list is required under production only")
        before = _destination_alerts(ai_world)
        refused_before = _refusal_rows(operator, config.ai_db_name)
        host = _unlisted_host()
        secret = canary("userinfo")
        response = _post_external(ai_world, host)
        leaky = _post_external(ai_world, host, userinfo=secret)
        assert response.status_code == 422 and leaky.status_code == 422
        # sql_value admits no dot: the generated label goes through it, and the
        # reserved suffix is a literal.
        label, _, suffix = host.partition(".")
        assert suffix == "example.net"
        audited = operator.psql(
            config.ai_db_name,
            "SELECT count(*) FROM ai_admin_audit "  # nosec B608 - sql_value
            "WHERE action = 'provider.destination_refused' "
            f"AND metadata->>'host' = '{sql_value(label)}.example.net'",
        ).stdout
        assert int(audited.strip()) == 1, (
            f"[SECURITY FAIL: T34e] the refused write of {host!r} was audited "
            f"{audited.strip()} times, not once"
        )
        refused_after = _refusal_rows(operator, config.ai_db_name)
        assert refused_after == refused_before + 2, (
            "[SECURITY FAIL: T34e] two refused writes left "
            f"{refused_after - refused_before} audit rows"
        )
        assert secret not in operator.pg_dump(config.ai_db_name), (
            "[SECURITY FAIL: S-01] a refused URL's userinfo reached the database"
        )
        if before is not None:
            after = _destination_alerts(ai_world)
            assert after is not None and after >= before + 2, (
                "[SECURITY FAIL: T34e] ai_destination_alerts{event="
                f'"destination_refused"}} moved {before} -> {after}, not by 2'
            )

    def test_d03_endpoint_frozen_after_a_credential_exists(
        self, ai_world: AiWorld
    ) -> None:
        """SECURITY PASS: base_url and boundary cannot be repointed once used."""
        gateway_url = ai_world.gateway.config.ai_stub_gateway_url()
        provider_id = ai_world.provider(str(gateway_url), "local")
        ai_world.credential(provider_id=provider_id)
        moved = ai_world.admin.request(
            "PATCH", f"admin/providers/{provider_id}", {"base_url": f"{gateway_url}/v2"}
        )
        flipped = ai_world.admin.request(
            "PATCH", f"admin/providers/{provider_id}", {"boundary": "external"}
        )
        assert moved.status_code == 409 and flipped.status_code == 409, (
            f"[SECURITY FAIL] a provider holding a credential was repointed: "
            f"base_url {moved.status_code}, boundary {flipped.status_code}"
        )

    @pytest.mark.parametrize(
        ("mode", "code"),
        [("gzip_bomb", "response_too_large"), ("deep_json", "provider_rejected")],
    )
    def test_d04_hostile_provider_answer_refused(
        self, ai_world: AiWorld, ai_stub: Any, mode: str, code: str
    ) -> None:
        """SECURITY PASS: a decompression bomb or over-deep JSON is refused, typed."""
        ai_stub.configure(mode=mode)
        response = ai_world.execute("embedding")
        _assert_refused(response, code, 502)
        assert "vectors" not in response.text

    def test_d05_boundary_and_scope_immutable_in_the_database(
        self, ai_world: AiWorld, ai_operator: StackOperator | None
    ) -> None:
        """SECURITY PASS: the schema refuses a boundary or credential-scope change."""
        operator = require_operator(ai_operator)
        database = ai_world.gateway.config.ai_db_name
        statements = {
            "provider boundary": (
                "UPDATE ai_provider SET boundary = 'external' "  # nosec B608 - sql_value
                f"WHERE id = '{sql_value(ai_world.provider_id)}'"
            ),
            "credential scope": (
                "UPDATE ai_credential SET scope_type = 'tenant', "  # nosec B608 - sql_value
                "tenant_id = gen_random_uuid() "
                f"WHERE id = '{sql_value(ai_world.credential_id)}'"
            ),
            "credential provider": (
                "UPDATE ai_credential SET provider_id = gen_random_uuid() "  # nosec B608 - sql_value
                f"WHERE id = '{sql_value(ai_world.credential_id)}'"
            ),
        }
        for user in ("ai_runtime", "postgres"):
            for label, sql in statements.items():
                result = operator.psql(database, sql, user=user, check=False)
                assert result.returncode != 0, (
                    f"[SECURITY FAIL] the database accepted a {label} change as {user}"
                )

    def test_d06_runtime_role_cannot_rewrite_audit(
        self, ai_world: AiWorld, ai_operator: StackOperator | None
    ) -> None:
        """SECURITY PASS: the runtime role cannot update or delete audit rows (D-04)."""
        operator = require_operator(ai_operator)
        database = ai_world.gateway.config.ai_db_name
        for table in ("ai_admin_audit", "ai_credential_audit"):
            for sql in (
                f"DELETE FROM {table} WHERE false",  # nosec B608 - a fixed table name
                f"UPDATE {table} SET id = id WHERE false",  # nosec B608 - a fixed table name
            ):
                result = operator.psql(database, sql, user="ai_runtime", check=False)
                assert result.returncode != 0, (
                    f"[SECURITY FAIL] ai_runtime may run {sql.split()[0]} on {table}"
                )


# ── Secrets (S-01) ────────────────────────────────────────────────────────────


def _assert_secret_absent(
    world: AiWorld, operator: StackOperator, secrets_: list[str], where: str
) -> None:
    config = world.gateway.config
    surfaces = {
        "database dump": operator.pg_dump(config.ai_db_name),
        "gateway logs": operator.logs("ai_gateway"),
        "scheduler logs": operator.logs("ai_gateway_scheduler"),
    }
    if config.ai_metrics_credential:
        surfaces["metrics"] = world.gateway.metrics()
    for secret in secrets_:
        leaked = [name for name, text in surfaces.items() if secret in text]
        assert not leaked, (
            f"[SECURITY FAIL: S-01] a {where} canary is readable in: {leaked}"
        )


class AiGatewaySecretsSuite:
    """Stored provider secrets never leave the store (S-01)."""

    def test_e01_global_canary_absent_from_every_surface(
        self, ai_world: AiWorld, ai_stub: Any, ai_operator: StackOperator | None
    ) -> None:
        """SECURITY PASS: a used and rotated key is absent from dump, logs, metrics, API."""
        operator = require_operator(ai_operator)
        credential_id, first = ai_world.credential()
        profile = ai_world.profile("embedding")
        ai_world.bind("admin", profile, credential_id)
        assert ai_world.execute("embedding", profile).status_code == 200
        second = canary("rotated")
        ai_stub.allow(second)
        rotated = ai_world.admin.request(
            "POST", f"admin/credentials/{credential_id}:rotate", {"secret": second}
        )
        assert rotated.status_code == 200, rotated.text[:200]
        mark = ai_stub.mark()
        assert ai_world.execute("embedding", profile).status_code == 200
        assert _fingerprints(ai_stub.since(mark)) == {bearer_fingerprint(second)}
        listing = ai_world.admin.request("GET", "admin/credentials").text
        single = ai_world.admin.request(
            "GET", f"admin/credentials/{credential_id}"
        ).text
        for secret in (first, second):
            assert secret not in listing and secret not in single, (
                "[SECURITY FAIL: S-01] the management API returned a stored secret"
            )
        _assert_secret_absent(ai_world, operator, [first, second], "global")


# ── Policy and destination (D-08, C-04) ───────────────────────────────────────


class AiGatewayPolicySuite:
    """Boundaries, data classes and credential isolation (D-08, S-05 gateway share)."""

    def _external(self, ai_world: AiWorld, capability: str) -> tuple[str, str]:
        provider_id = ai_world.provider(_EXTERNAL_HOST, "external")
        model_id = ai_world.model(provider_id, (capability,))
        credential_id, _ = ai_world.credential(
            provider_id=provider_id, key=canary("external"), accepted=False
        )
        return model_id, credential_id

    def test_f01_rerank_never_leaves_for_an_external_profile(
        self, ai_world: AiWorld, ai_stub: Any
    ) -> None:
        """SECURITY PASS: rerank against an external provider → boundary_denied."""
        model_id, credential_id = self._external(ai_world, "rerank")
        profile = ai_world.profile("rerank")
        ai_world.bind("admin", profile, credential_id, model_id=model_id)
        claims = ai_world.claims("rerank", profile)
        mark = ai_stub.mark()
        response = ai_world.gateway.execute(
            "rerank",
            execution_body("rerank", profile),
            mint_context(claims, ai_world.seed),
        )
        _assert_refused(response, "boundary_denied", 403)
        _assert_no_provider_request(ai_world, mark, claims.job_ref)

    def test_f02_repoint_after_mint_is_honoured(
        self, ai_world: AiWorld, ai_stub: Any
    ) -> None:
        """SECURITY PASS: a binding repointed to an external model after the
        context was minted is refused at execution, not at mint time."""
        model_id, credential_id = self._external(ai_world, "rerank")
        profile = ai_world.profile("rerank")
        local_credential, _ = ai_world.credential()
        binding = ai_world.bind("admin", profile, local_credential)
        assert ai_world.execute("rerank", profile).status_code == 200
        claims = ai_world.claims("rerank", profile)
        context = mint_context(claims, ai_world.seed)
        repointed = ai_world.admin.request(
            "PATCH",
            f"admin/bindings/{binding}",
            {"model_id": model_id, "credential_id": credential_id},
        )
        assert repointed.status_code == 200, repointed.text[:200]
        mark = ai_stub.mark()
        response = ai_world.gateway.execute(
            "rerank", execution_body("rerank", profile), context
        )
        _assert_refused(response, "boundary_denied", 403)
        _assert_no_provider_request(ai_world, mark, claims.job_ref)

    @pytest.mark.parametrize("data_class", ["internal", "restricted"])
    def test_f03_non_public_data_never_reaches_a_platform_key(
        self, ai_world: AiWorld, ai_stub: Any, data_class: str
    ) -> None:
        """SECURITY PASS: internal/restricted data to an external platform key → denied."""
        model_id, credential_id = self._external(ai_world, "embedding")
        profile = ai_world.profile("embedding")
        ai_world.bind("admin", profile, credential_id, model_id=model_id)
        claims = ai_world.claims("embedding", profile, data_class=data_class)
        mark = ai_stub.mark()
        response = ai_world.gateway.execute(
            "embedding",
            execution_body("embedding", profile),
            mint_context(claims, ai_world.seed),
        )
        assert response.status_code == 403 and error_code(response) in {
            "data_class_denied",
            "boundary_denied",
        }, (
            f"[SECURITY FAIL: D-08] {data_class} data was routed to an external "
            f"platform key: {response.status_code} {response.text[:200]}"
        )
        _assert_no_provider_request(ai_world, mark, claims.job_ref)

    def test_f04_invalid_tenant_key_leaves_other_tenants_flowing(
        self, ai_world: AiWorld, ai_stub: Any
    ) -> None:
        """SECURITY PASS: one tenant's revoked BYOK key never stops another tenant."""
        profile = ai_world.profile("embedding")
        tenants = {}
        for label, accepted in (("bad", False), ("good", True)):
            tenant = str(uuid.uuid4())
            credential_id, key = ai_world.credential(
                f"tenants/{tenant}", accepted=accepted
            )
            ai_world.bind(f"tenants/{tenant}", profile, credential_id)
            tenants[label] = (tenant, key)
        for _ in range(3):
            bad = ai_world.execute("embedding", profile, tenant_id=tenants["bad"][0])
            assert bad.status_code >= 400, "control failed: a refused key executed"
            mark = ai_stub.mark()
            good = ai_world.execute("embedding", profile, tenant_id=tenants["good"][0])
            assert good.status_code == 200, (
                f"[SECURITY FAIL] tenant B stopped after tenant A's key failed: "
                f"{good.status_code} {good.text[:200]}"
            )
            assert _fingerprints(ai_stub.since(mark)) == {
                bearer_fingerprint(tenants["good"][1])
            }

    def test_f05_disabled_explicit_credential_never_falls_to_the_global_key(
        self, ai_world: AiWorld, ai_stub: Any
    ) -> None:
        """SECURITY PASS: a tenant binding whose credential is disabled fails closed."""
        profile = ai_world.profile("embedding")
        global_credential, global_key = ai_world.credential()
        ai_world.bind("admin", profile, global_credential)
        tenant = str(uuid.uuid4())
        credential_id, _ = ai_world.credential(f"tenants/{tenant}")
        ai_world.bind(f"tenants/{tenant}", profile, credential_id)
        disabled = ai_world.admin.request(
            "POST", f"tenants/{tenant}/credentials/{credential_id}:disable"
        )
        assert disabled.status_code == 200, disabled.text[:200]
        claims = ai_world.claims("embedding", profile, tenant_id=tenant)
        mark = ai_stub.mark()
        response = ai_world.gateway.execute(
            "embedding",
            execution_body("embedding", profile),
            mint_context(claims, ai_world.seed),
        )
        _assert_refused(response, "credential_unavailable", 503)
        _assert_no_provider_request(ai_world, mark, claims.job_ref)
        other = ai_world.execute("embedding", profile, tenant_id=str(uuid.uuid4()))
        assert other.status_code == 200, (
            "control failed: the global binding is unusable"
        )
        assert bearer_fingerprint(global_key) in _fingerprints(ai_stub.since(mark))

    def test_f06_throttled_credential_refused_without_a_call(
        self, ai_world: AiWorld, ai_stub: Any
    ) -> None:
        """SECURITY PASS: a provider 429 cools the credential down; the next call
        is refused by the gateway without reaching the provider."""
        profile = ai_world.profile("embedding")
        credential_id, _ = ai_world.credential()
        ai_world.bind("admin", profile, credential_id)
        ai_stub.configure(mode="throttle:30")
        first = ai_world.execute("embedding", profile)
        _assert_refused(first, "rate_limited", 429)
        ai_stub.configure(mode="ok")
        mark = ai_stub.mark()
        for _ in range(3):
            again = ai_world.execute("embedding", profile)
            _assert_refused(again, "rate_limited", 429)
        _assert_no_provider_request(ai_world, mark)


# ── User scope (Q6, D-05, A-1, A-2) ───────────────────────────────────────────


class AiGatewayUserScopeSuite:
    """Personal BYOK in the first release (Q6, A-1, A-2)."""

    def test_u01_meta_reports_user_byok_enabled(
        self, ai_gateway: GatewayClient
    ) -> None:
        """SECURITY PASS: the first-deployment configuration enables user BYOK."""
        assert ai_gateway.meta()["gateway"]["user_byok_enabled"] is True, (
            "/meta reports user_byok_enabled false: the approved first-deployment "
            "configuration (Q6) is not deployed"
        )

    def test_u02_writer_manages_its_own_key_end_to_end(
        self, ai_world: AiWorld, ai_stub: Any
    ) -> None:
        """SECURITY PASS: a WRITER creates, validates, rotates, binds, disables
        and deletes its own key, and executions follow each step."""
        tenant = str(uuid.uuid4())
        writer = ai_world.users.create("writer", tenant)
        me = ai_world.session_for(writer)
        profile = ai_world.profile("embedding")
        credential_id, first = ai_world.credential("me", session=me)
        validated = me.request("POST", f"me/credentials/{credential_id}:validate")
        assert validated.status_code == 200, validated.text[:200]
        second = canary("me-rotated")
        ai_stub.allow(second)
        assert (
            me.request(
                "POST", f"me/credentials/{credential_id}:rotate", {"secret": second}
            ).status_code
            == 200
        )
        binding = ai_world.bind("me", profile, credential_id, session=me)
        claims = {"tenant_id": tenant, "user_id": writer["id"]}
        mark = ai_stub.mark()
        assert ai_world.execute("embedding", profile, **claims).status_code == 200
        assert _fingerprints(ai_stub.since(mark)) == {bearer_fingerprint(second)}
        assert (
            me.request("POST", f"me/credentials/{credential_id}:disable").status_code
            == 200
        )
        mark = ai_stub.mark()
        _assert_refused(
            ai_world.execute("embedding", profile, **claims),
            "credential_unavailable",
            503,
        )
        _assert_no_provider_request(ai_world, mark)
        assert me.request("DELETE", f"me/bindings/{binding}").status_code == 204
        assert (
            me.request("DELETE", f"me/credentials/{credential_id}").status_code == 204
        )
        assert first not in me.request("GET", "me/credentials").text

    def test_u03_other_principals_cannot_reach_a_users_key(
        self, ai_world: AiWorld
    ) -> None:
        """SECURITY PASS: user B, the tenant's ADMIN and lower tiers are refused."""
        tenant = str(uuid.uuid4())
        owner = ai_world.users.create("writer", tenant)
        credential_id, secret = ai_world.credential(
            "me", session=ai_world.session_for(owner)
        )
        peer = ai_world.session_for(ai_world.users.create("writer", tenant))
        admin = ai_world.session_for(ai_world.users.create("admin", tenant))
        for label, session, path in (
            ("user B", peer, f"me/credentials/{credential_id}"),
            ("tenant ADMIN", admin, f"tenants/{tenant}/credentials/{credential_id}"),
        ):
            response = session.request("GET", path)
            assert response.status_code == 404, (
                f"[SECURITY FAIL: A-1] {label} read another user's key: "
                f"{response.status_code}"
            )
            listing = session.request("GET", path.rsplit("/", 1)[0]).text
            assert credential_id not in listing, f"[SECURITY FAIL] {label} lists it"
        for role in ("reader", "user"):
            low = ai_world.session_for(ai_world.users.create(role, tenant))
            response = low.request("GET", "me/credentials")
            assert response.status_code == 403, (
                f"[SECURITY FAIL: A-1] a {role.upper()}-tier token reached "
                f"/v1/me/credentials ({response.status_code})"
            )
            created = low.request(
                "POST",
                "me/credentials",
                {
                    "provider_id": ai_world.provider_id,
                    "name": "t88",
                    "secret": canary("low"),
                },
            )
            assert created.status_code == 403
        stop = ai_world.admin.request(
            "GET", f"admin/user-credentials?owner_user_id={owner['id']}"
        )
        assert stop.status_code == 200 and secret not in stop.text

    def test_u04_superuser_stop_fails_the_users_next_execution(
        self, ai_world: AiWorld, ai_stub: Any
    ) -> None:
        """SECURITY PASS: a superuser-disabled user key → credential_unavailable, no call (A-2)."""
        tenant = str(uuid.uuid4())
        user = ai_world.users.create("writer", tenant)
        me = ai_world.session_for(user)
        profile = ai_world.profile("embedding")
        credential_id, _ = ai_world.credential("me", session=me)
        ai_world.bind("me", profile, credential_id, session=me)
        claims = {"tenant_id": tenant, "user_id": user["id"]}
        assert ai_world.execute("embedding", profile, **claims).status_code == 200
        stopped = ai_world.admin.request(
            "POST", f"admin/user-credentials/{credential_id}:disable"
        )
        assert stopped.status_code == 200, stopped.text[:200]
        context_claims = ai_world.claims("embedding", profile, **claims)
        mark = ai_stub.mark()
        response = ai_world.gateway.execute(
            "embedding",
            execution_body("embedding", profile),
            mint_context(context_claims, ai_world.seed),
        )
        _assert_refused(response, "credential_unavailable", 503)
        _assert_no_provider_request(ai_world, mark, context_claims.job_ref)

    def test_u05_user_binding_precedence(self, ai_world: AiWorld, ai_stub: Any) -> None:
        """SECURITY PASS: a user context resolves its own binding first; a context
        without user_id, or another user's, never does."""
        tenant = str(uuid.uuid4())
        user = ai_world.users.create("writer", tenant)
        profile = ai_world.profile("embedding")
        tenant_credential, tenant_key = ai_world.credential(f"tenants/{tenant}")
        ai_world.bind(f"tenants/{tenant}", profile, tenant_credential)
        me = ai_world.session_for(user)
        user_credential, user_key = ai_world.credential("me", session=me)
        ai_world.bind("me", profile, user_credential, session=me)
        cases = (
            ({"tenant_id": tenant, "user_id": user["id"]}, user_key),
            ({"tenant_id": tenant}, tenant_key),
            ({"tenant_id": tenant, "user_id": str(uuid.uuid4())}, tenant_key),
        )
        for claims, expected in cases:
            mark = ai_stub.mark()
            response = ai_world.execute("embedding", profile, **claims)
            assert response.status_code == 200, response.text[:200]
            seen = _fingerprints(ai_stub.since(mark))
            assert seen == {bearer_fingerprint(expected)}, (
                f"[SECURITY FAIL: C-04] claims {sorted(claims)} resolved the wrong key"
            )

    def test_u06_user_canary_absent_from_every_surface(
        self, ai_world: AiWorld, ai_operator: StackOperator | None
    ) -> None:
        """SECURITY PASS: a user's key is absent from dump, logs and metrics."""
        operator = require_operator(ai_operator)
        tenant = str(uuid.uuid4())
        user = ai_world.users.create("writer", tenant)
        me = ai_world.session_for(user)
        profile = ai_world.profile("embedding")
        credential_id, secret = ai_world.credential("me", session=me)
        ai_world.bind("me", profile, credential_id, session=me)
        assert (
            ai_world.execute(
                "embedding", profile, tenant_id=tenant, user_id=user["id"]
            ).status_code
            == 200
        )
        _assert_secret_absent(ai_world, operator, [secret], "user")


# ── Boot: schema head and installation identity (D-04, C-14) ──────────────────


def _service_command(operator: StackOperator, service: str) -> list[str]:
    config = operator.inspect(operator.container(service))["Config"]
    return [*(config.get("Entrypoint") or []), *(config.get("Cmd") or [])]


def _boot_output(result: Any) -> str:
    return f"{result.stdout}{result.stderr}"


class AiGatewayBootSuite:
    """Web and scheduler refuse to start on the wrong schema or installation."""

    @pytest.mark.parametrize("service", ["ai_gateway", "ai_gateway_scheduler"])
    def test_b01_schema_other_than_the_packaged_head_refused(
        self, ai_gateway: GatewayClient, ai_operator: StackOperator | None, service: str
    ) -> None:
        """SECURITY PASS: a process refuses a database not at its packaged head.

        The recorded revision is moved off the head, a copy of ``service`` is
        booted, and the revision is restored; the running services are never
        restarted.
        """
        operator = require_operator(ai_operator)
        head = operator.query("SELECT version_num FROM alembic_version_ai")[0][0]
        database = ai_gateway.config.ai_db_name
        operator.psql(
            database, "UPDATE alembic_version_ai SET version_num = '9999_t88_not_head'"
        )
        try:
            result = operator.run_copy(service, f"t88-schema-{short_id()}", timeout=180)
        finally:
            operator.psql(
                database,
                "UPDATE alembic_version_ai SET version_num = "  # nosec B608 - sql_value
                f"'{sql_value(head)}'",
            )
        assert result.returncode != 0, (
            f"[SECURITY FAIL: D-04] {service} started on a schema revision other "
            "than its packaged head"
        )
        assert "schema revision mismatch" in _boot_output(result)

    @pytest.mark.parametrize("service", ["ai_gateway", "ai_gateway_scheduler"])
    def test_b02_other_installation_id_refused(
        self, ai_operator: StackOperator | None, service: str
    ) -> None:
        """SECURITY PASS: AI_DEPLOYMENT_ID ≠ ai_installation → boot refused (C-14)."""
        operator = require_operator(ai_operator)
        command = [
            "sh",
            "-c",
            f"umask 077; printf %s {uuid.uuid4()} > /tmp/deployment_id; "
            'export AI_DEPLOYMENT_ID_FILE=/tmp/deployment_id; exec "$@"',
            "sh",
            *_service_command(operator, service),
        ]
        result = operator.run_copy(
            service, f"t88-installation-{short_id()}", command=command, timeout=180
        )
        assert result.returncode != 0, (
            f"[SECURITY FAIL: C-14] {service} started under another installation's "
            "AI_DEPLOYMENT_ID"
        )
        assert "AI_DEPLOYMENT_ID differs" in _boot_output(result)


# ── Service-client secret rotation overlap (T34c, D-06) ───────────────────────

_ISSUER_SERVICE = "auth_user_service"
_GATEWAY_SERVICE = "ai_gateway"
_ROTATION_CONSUMER = "t88-rotation"
_COPY_NETWORK = "app_net"
_COPY_BOOT_TIMEOUT = 240

#: The issuer copy reads its consumer registry from PRIVATE_API_CONSUMERS: a
#: file form the stack may use is dropped so the copy's own registry wins.
_ISSUER_WRAPPER = 'unset PRIVATE_API_CONSUMERS_FILE; exec "$@"'

#: Rewrites one client entry of the gateway copy's AI_SERVICE_CLIENTS into the
#: copy's own /tmp. T88_SECRETS is a JSON list of encodings; an "@current"
#: item stands for the encoding the running stack stores, which never leaves
#: the copy.
_CLIENTS_REWRITE = """\
import json, os, sys
inline = os.environ.get("AI_SERVICE_CLIENTS")
if inline:
    clients = json.loads(inline)
else:
    with open(os.environ["AI_SERVICE_CLIENTS_FILE"], encoding="utf-8") as stored:
        clients = json.load(stored)
entry = clients[os.environ["T88_CLIENT"]]
held = entry["secret"] if isinstance(entry["secret"], list) else [entry["secret"]]
entry["secret"] = [
    held[0] if value == "@current" else value
    for value in json.loads(os.environ["T88_SECRETS"])
]
json.dump(clients, sys.stdout)
"""
_GATEWAY_WRAPPER = (
    'umask 077; python -c "$T88_REWRITE" > /tmp/ai_service_clients.json '
    "|| exit 97; unset AI_SERVICE_CLIENTS; "
    'export AI_SERVICE_CLIENTS_FILE=/tmp/ai_service_clients.json; exec "$@"'
)


def _wrapped(operator: StackOperator, service: str, script: str) -> list[str]:
    return ["sh", "-c", script, "sh", *_service_command(operator, service)]


def _issuer_consumers(secret: list[str]) -> str:
    return json.dumps(
        {_ROTATION_CONSUMER: {"secret": secret, "scopes": ["introspection"]}}
    )


def _gateway_rewrite(client_id: str, secret: list[str]) -> dict[str, str]:
    return {
        "T88_REWRITE": _CLIENTS_REWRITE,
        "T88_CLIENT": client_id,
        "T88_SECRETS": json.dumps(secret),
    }


def _answers(url: str, headers: dict[str, str]) -> bool:
    try:
        return (
            requests.get(url, headers=headers, timeout=get_config().timeout).status_code
            == 200
        )
    except requests.RequestException:
        return False


@dataclass
class _IssuerCopy:
    """One running copy of the issuer, reached on its own address."""

    operator: StackOperator
    container: str
    base: str
    host: dict[str, str]

    def call(
        self, route: str, secret: str, client_id: str = _ROTATION_CONSUMER
    ) -> requests.Response:
        """POST ``/private/v1/<route>`` as ``client_id`` with ``secret``."""
        body = {"jti": f"t88-{short_id()}"} if route == "jti-status" else None
        return requests.post(
            f"{self.base}/private/v1/{route}",
            json=body,
            headers={
                **self.host,
                INTERNAL_CLIENT_HEADER: client_id,
                INTERNAL_TOKEN_HEADER: secret,
            },
            timeout=get_config().timeout,
        )

    def logs(self) -> str:
        return self.operator.copy_logs(self.container)


@contextmanager
def _issuer_copy(operator: StackOperator, secret: list[str]) -> Iterator[_IssuerCopy]:
    """Run a copy of the issuer whose only consumer is ``t88-rotation``."""
    container = operator.start_copy(
        _ISSUER_SERVICE,
        f"t88-issuer-{short_id()}",
        command=_wrapped(operator, _ISSUER_SERVICE, _ISSUER_WRAPPER),
        env={"PRIVATE_API_CONSUMERS": _issuer_consumers(secret)},
    )
    try:
        base, host = rebase(
            get_config().private_api_base_url(),
            operator.address(container, _COPY_NETWORK),
        )
        assert wait_for(
            lambda: _answers(f"{base}/health/", host), _COPY_BOOT_TIMEOUT, 3
        ), "setup: the issuer copy never answered /health"
        yield _IssuerCopy(operator, container, base, host)
    finally:
        operator.remove(container)


@contextmanager
def _gateway_copy(
    world: AiWorld, operator: StackOperator, secret: list[str]
) -> Iterator[tuple[GatewayClient, str]]:
    """Run a gateway web copy whose suite client holds ``secret``."""
    container = operator.start_copy(
        _GATEWAY_SERVICE,
        f"t88-rotation-{short_id()}",
        command=_wrapped(operator, _GATEWAY_SERVICE, _GATEWAY_WRAPPER),
        env=_gateway_rewrite(world.gateway.config.ai_client_id, secret),
    )
    try:
        client = world.gateway.replica(operator.address(container, _COPY_NETWORK))
        assert wait_for(
            lambda: _answers(client.url("health/"), client.host_header),
            _COPY_BOOT_TIMEOUT,
            3,
        ), "setup: the gateway copy never answered /health"
        yield client, container
    finally:
        operator.remove(container)


def _execute_as(
    world: AiWorld, client: GatewayClient, secret: str, client_id: str | None = None
) -> requests.Response:
    """Execute an embedding on ``client`` as the suite's client with ``secret``."""
    return client.execute(
        "embedding",
        execution_body("embedding", world.profiles["embedding"]),
        world.context("embedding"),
        headers={
            INTERNAL_CLIENT_HEADER: client_id or world.gateway.config.ai_client_id,
            INTERNAL_TOKEN_HEADER: secret,
        },
        client=False,
    )


def _rotating(client: GatewayClient) -> float:
    """The copy's ``ai_service_clients_rotating`` gauge."""
    for line in client.metrics().splitlines():
        if line.startswith("ai_service_clients_rotating "):
            return float(line.split()[1])
    raise AssertionError("ai_service_clients_rotating is absent from /metrics")


def _assert_secrets_absent(text: str, *values: str) -> None:
    for value in values:
        assert value not in text, (
            "[SECURITY FAIL] a plaintext service-client secret reached a log"
        )


def _boot_refused(result: Any, expected: str, *plaintext: str) -> None:
    output = _boot_output(result)
    assert result.returncode != 0, (
        "[SECURITY FAIL: T34c] a copy started with an out-of-bounds secret list"
    )
    assert expected in output, f"boot refused for another reason: {output[-600:]}"
    _assert_secrets_absent(output, *plaintext)


_ISSUER_BOUNDS = [
    ("three", 3, "got 3"),
    ("empty", 0, "got 0"),
    ("repeated", -1, "secret repeats a value"),
]

_GATEWAY_BOUNDS = [
    ("three", ["@current", "new", "next"], "during a rotation, not 3"),
    ("empty", [], "during a rotation, not 0"),
    ("repeated", ["@current", "@current"], "malformed or repeats a digest"),
    ("plaintext", ["@current", "plain"], "never in plaintext"),
]


class AiGatewayRotationSuite:
    """A service-client secret rotates with no 401 window (T34c, D-06).

    auth-sdk-m8 3.3.0 lets a client hold two secret digests, the current and
    the next. The issuer rows boot copies of fa-auth-m8 whose only private-API
    consumer is a throwaway ``t88-rotation``; the gateway rows boot copies of
    the web service whose ``security-tests`` entry is rewritten inside the
    copy. Neither running service is reconfigured or restarted, and the
    rotation secrets exist only for the test.
    """

    def test_o01_issuer_overlap_accepts_either_secret(
        self, ai_operator: StackOperator | None
    ) -> None:
        """SECURITY PASS: with two digests held, the old and the new secret both
        authenticate the same consumer on jti-status and the service-token
        exchange; start-up names the consumer, never a secret."""
        operator = require_operator(ai_operator)
        old, new = canary("issuer-old"), canary("issuer-new")
        with _issuer_copy(operator, [encode_secret(old), encode_secret(new)]) as issuer:
            for secret in (old, new):
                status = issuer.call("jti-status", secret)
                assert status.status_code == 200, status.text[:200]
                assert "active" in status.json()
                token = issuer.call("service-token", secret)
                assert token.status_code == 200, token.text[:200]
                assert token.json()["scope"] == "introspection"
            logs = issuer.logs()
        assert "rotation overlap" in logs and _ROTATION_CONSUMER in logs, (
            "the issuer did not report the consumer held in a rotation overlap"
        )
        _assert_secrets_absent(logs, old, new)

    def test_o02_issuer_wrong_secret_and_unknown_client_answer_alike(
        self, ai_operator: StackOperator | None
    ) -> None:
        """SECURITY PASS: during an overlap a third secret is refused, and it
        answers exactly as an unknown consumer does (no id probing)."""
        operator = require_operator(ai_operator)
        old, new = canary("issuer-old"), canary("issuer-new")
        with _issuer_copy(operator, [encode_secret(old), encode_secret(new)]) as issuer:
            for route in ("jti-status", "service-token"):
                wrong = issuer.call(route, canary("issuer-wrong"))
                unknown = issuer.call(route, old, client_id=f"t88-unknown-{short_id()}")
                assert wrong.status_code == unknown.status_code == 401, (
                    f"[SECURITY FAIL: T34c] {route}: wrong secret "
                    f"{wrong.status_code}, unknown client {unknown.status_code}"
                )
                assert wrong.json() == unknown.json(), (
                    f"[SECURITY FAIL: T34c] {route} tells a wrong secret from an "
                    "unknown consumer"
                )

    @pytest.mark.parametrize(
        ("label", "count", "expected"),
        _ISSUER_BOUNDS,
        ids=[case[0] for case in _ISSUER_BOUNDS],
    )
    def test_o03_issuer_refuses_an_out_of_bounds_secret_list(
        self, ai_operator: StackOperator | None, label: str, count: int, expected: str
    ) -> None:
        """SECURITY PASS: three secrets, none or a repeated one → boot refused."""
        operator = require_operator(ai_operator)
        plaintext = [canary(f"issuer-{index}") for index in range(max(count, 1))]
        encoded = [encode_secret(value) for value in plaintext]
        secret = encoded[:count] if count >= 0 else [encoded[0], encoded[0]]
        result = operator.run_copy(
            _ISSUER_SERVICE,
            f"t88-issuer-bounds-{label}-{short_id()}",
            command=_wrapped(operator, _ISSUER_SERVICE, _ISSUER_WRAPPER),
            env={"PRIVATE_API_CONSUMERS": _issuer_consumers(secret)},
            timeout=_COPY_BOOT_TIMEOUT,
        )
        _boot_refused(result, expected, *plaintext)

    def test_o04_issuer_rotation_has_no_401_window(
        self, ai_operator: StackOperator | None
    ) -> None:
        """SECURITY PASS: old → both → new. The secret the consumer sends is
        accepted at every step, and the retired secret is refused at the end."""
        operator = require_operator(ai_operator)
        old, new = canary("issuer-old"), canary("issuer-new")
        old_digest, new_digest = encode_secret(old), encode_secret(new)
        with _issuer_copy(operator, [old_digest]) as issuer:
            assert issuer.call("jti-status", old).status_code == 200
            assert issuer.call("jti-status", new).status_code == 401
        with _issuer_copy(operator, [old_digest, new_digest]) as issuer:
            # The consumer switches here: before and after its switch the
            # secret it sends is accepted.
            assert issuer.call("jti-status", old).status_code == 200
            assert issuer.call("jti-status", new).status_code == 200
        with _issuer_copy(operator, [new_digest]) as issuer:
            assert issuer.call("jti-status", new).status_code == 200
            retired = issuer.call("jti-status", old)
            assert retired.status_code == 401, (
                "[SECURITY FAIL: T34c] the retired secret still authenticates "
                f"({retired.status_code})"
            )

    def test_o05_gateway_overlap_accepts_either_secret(
        self, ai_world: AiWorld, ai_stub: Any, ai_operator: StackOperator | None
    ) -> None:
        """SECURITY PASS: with the current and a next digest held, both secrets
        execute; a third is refused like an unknown client and reaches no
        provider; start-up names the client, never a secret."""
        operator = require_operator(ai_operator)
        current = str(ai_world.gateway.config.ai_client_secret)
        new = canary("gateway-new")
        with _gateway_copy(ai_world, operator, ["@current", encode_secret(new)]) as (
            client,
            container,
        ):
            for secret in (current, new):
                response = _execute_as(ai_world, client, secret)
                assert response.status_code == 200, response.text[:300]
            mark = ai_stub.mark()
            _assert_refused(
                _execute_as(ai_world, client, canary("gateway-wrong")),
                "unauthorized",
                401,
            )
            _assert_refused(
                _execute_as(ai_world, client, new, f"t88-unknown-{short_id()}"),
                "unauthorized",
                401,
            )
            _assert_no_provider_request(ai_world, mark)
            logs = operator.copy_logs(container)
        assert ai_world.gateway.config.ai_client_id in logs and (
            "hold two secret digests" in logs
        ), "the gateway did not report the client held in a rotation overlap"
        _assert_secrets_absent(logs, current, new)

    @pytest.mark.parametrize(
        ("label", "secret", "expected"),
        _GATEWAY_BOUNDS,
        ids=[case[0] for case in _GATEWAY_BOUNDS],
    )
    def test_o06_gateway_refuses_an_out_of_bounds_secret_list(
        self,
        ai_world: AiWorld,
        ai_operator: StackOperator | None,
        label: str,
        secret: list[str],
        expected: str,
    ) -> None:
        """SECURITY PASS: three digests, none, a repeated one or a plaintext
        secret in a client's list → boot refused (T34c)."""
        operator = require_operator(ai_operator)
        plain = canary("gateway-plain")
        listed = [
            plain
            if item == "plain"
            else item
            if item == "@current"
            else encode_secret(canary(f"gateway-{item}"))
            for item in secret
        ]
        result = operator.run_copy(
            _GATEWAY_SERVICE,
            f"t88-gateway-bounds-{label}-{short_id()}",
            command=_wrapped(operator, _GATEWAY_SERVICE, _GATEWAY_WRAPPER),
            env=_gateway_rewrite(ai_world.gateway.config.ai_client_id, listed),
            timeout=_COPY_BOOT_TIMEOUT,
        )
        _boot_refused(
            result, expected, plain, str(ai_world.gateway.config.ai_client_secret)
        )

    def test_o07_gateway_rotation_has_no_401_window(
        self, ai_world: AiWorld, ai_stub: Any, ai_operator: StackOperator | None
    ) -> None:
        """SECURITY PASS: current → both → new on the gateway. The secret the
        client sends executes at every step; once the old digest is removed
        the retired secret is refused."""
        operator = require_operator(ai_operator)
        current = str(ai_world.gateway.config.ai_client_secret)
        new = canary("gateway-new")
        new_digest = encode_secret(new)
        response = _execute_as(ai_world, ai_world.gateway, current)
        assert response.status_code == 200, response.text[:300]
        with _gateway_copy(ai_world, operator, ["@current", new_digest]) as (
            client,
            _,
        ):
            for secret in (current, new):
                response = _execute_as(ai_world, client, secret)
                assert response.status_code == 200, response.text[:300]
        with _gateway_copy(ai_world, operator, [new_digest]) as (client, _):
            response = _execute_as(ai_world, client, new)
            assert response.status_code == 200, response.text[:300]
            mark = ai_stub.mark()
            _assert_refused(_execute_as(ai_world, client, current), "unauthorized", 401)
            _assert_no_provider_request(ai_world, mark)

    def test_o08_gateway_metrics_count_the_rotating_clients(
        self, ai_world: AiWorld, ai_operator: StackOperator | None
    ) -> None:
        """OBSERVABILITY: ``ai_service_clients_rotating`` is 1 on a copy that
        holds two digests for the suite's client and 0 once it holds one, so
        an overlap left in place is visible to the scrape (a count, no label).
        """
        operator = require_operator(ai_operator)
        if not ai_world.gateway.config.ai_metrics_credential:
            pytest.skip("the gauge row needs LIVE_TEST_AI_METRICS_CREDENTIAL")
        new_digest = encode_secret(canary("gateway-new"))
        with _gateway_copy(ai_world, operator, ["@current", new_digest]) as (
            client,
            _,
        ):
            overlapping = _rotating(client)
        with _gateway_copy(ai_world, operator, [new_digest]) as (client, _):
            settled = _rotating(client)
        assert (overlapping, settled) == (1.0, 0.0), (
            f"ai_service_clients_rotating: {overlapping} in the overlap, "
            f"{settled} after it"
        )


# ── Execution sequence and settlement (S-13, D-24, D-42) ──────────────────────


def _execution_row(operator: StackOperator, job_ref: str) -> dict[str, str]:
    rows = operator.query(
        "SELECT status, coalesce(settled_at::text, ''), "
        "first_byte_sent_at IS NOT NULL, tenant_scope_id "
        f"FROM ai_execution WHERE job_ref = '{sql_value(job_ref)}'"  # nosec B608 - sql_value
    )
    if not rows:
        return {}
    status, settled_at, sent, tenant = rows[0]
    return {"status": status, "settled_at": settled_at, "sent": sent, "tenant": tenant}


def _tenant_usage(operator: StackOperator, tenant: str) -> tuple[int, int]:
    rows = operator.query(
        "SELECT coalesce(sum(reserved), 0), coalesce(sum(used), 0) FROM ai_usage "
        f"WHERE scope_type = 'tenant' AND scope_id = '{sql_value(tenant)}'"  # nosec B608 - sql_value
    )
    return int(rows[0][0]), int(rows[0][1])


def _settlement_holder(operator: StackOperator) -> tuple[str, int]:
    holder, epoch = operator.query(
        "SELECT holder, epoch FROM ai_scheduler_lease WHERE job = 'settlement'"
    )[0]
    return holder, int(epoch)


class AiGatewaySettlementSuite:
    """Settlement after a crash, under a fenced scheduler lease (S-13, D-42)."""

    def test_t01_kill_after_send_paused_leader_and_double_sweep(
        self, ai_world: AiWorld, ai_stub: Any, ai_operator: StackOperator | None
    ) -> None:
        """SECURITY PASS: a gateway killed after the provider received the request
        settles ``charged_uncertain`` exactly once — by the scheduler that holds
        the lease, while the paused former leader resumes and commits nothing,
        and later sweeps change nothing.

        Sequence: the stub holds the request; the web process is killed once the
        stub has it; the scheduler is paused past its 60 s lease; a second
        scheduler takes the lease and settles the row after the dispatch
        deadline; the first is resumed; two more sweep periods pass.
        """
        operator = require_operator(ai_operator)
        tenant = str(uuid.uuid4())
        claims = ai_world.claims("embedding", tenant_id=tenant)
        context = mint_context(claims, ai_world.seed)
        ai_stub.configure(mode="delay:600")
        mark = ai_stub.mark()
        pool = concurrent.futures.ThreadPoolExecutor(max_workers=1)
        pending = pool.submit(
            ai_world.gateway.execute,
            "embedding",
            execution_body("embedding", claims.profile_key),
            context,
            timeout=900,
        )
        second_scheduler: str | None = None
        paused = False
        try:
            assert wait_for(lambda: ai_stub.since(mark), 30, 0.5), (
                "setup: the stub never received the request"
            )
            operator.lifecycle("kill", "ai_gateway")
            operator.lifecycle("pause", "ai_gateway_scheduler")
            paused = True
            ai_stub.configure(mode="ok")
            first_holder, first_epoch = _settlement_holder(operator)
            row = _execution_row(operator, claims.job_ref)
            assert row.get("status") == "dispatching" and row["sent"] == "t", row
            time.sleep(65)  # past LEASE_TTL_SECONDS: the paused lease runs out
            second_scheduler = operator.start_copy(
                "ai_gateway_scheduler", f"t88-scheduler-{short_id()}"
            )
            operator.lifecycle("start", "ai_gateway")
            settled = wait_for(
                lambda: (
                    _execution_row(operator, claims.job_ref).get("status")
                    == "charged_uncertain"
                ),
                420,
                5,
            )
            assert settled, (
                "[SECURITY FAIL: S-13] the killed execution never settled: "
                f"{_execution_row(operator, claims.job_ref)}"
            )
            holder, epoch = _settlement_holder(operator)
            assert holder != first_holder and epoch > first_epoch, (
                "the settlement did not run under a new lease"
            )
            settled_row = _execution_row(operator, claims.job_ref)
            usage = _tenant_usage(operator, tenant)
            operator.lifecycle("unpause", "ai_gateway_scheduler")
            paused = False
            time.sleep(40)  # the resumed leader's tick, then two sweep periods
            assert _execution_row(operator, claims.job_ref) == settled_row, (
                "[SECURITY FAIL: D-42] the resumed former leader re-settled the row"
            )
            assert _tenant_usage(operator, tenant) == usage, (
                "[SECURITY FAIL: S-13] a later sweep changed the charge"
            )
            reserved, used = usage
            assert reserved == 0 and used > 0, (
                "[SECURITY FAIL: S-13] a request the provider received must be "
                f"charged, never refunded: reserved={reserved} used={used}"
            )
        finally:
            ai_stub.configure(mode="ok")
            if paused:
                operator.lifecycle("unpause", "ai_gateway_scheduler")
            if second_scheduler:
                operator.remove(second_scheduler)
            operator.lifecycle("start", "ai_gateway")
            assert operator.wait_healthy("ai_gateway"), "the gateway did not recover"
            pool.shutdown(wait=False, cancel_futures=True)
        del pending

    def test_t02_stalled_vault_before_the_marker_releases(
        self, ai_world: AiWorld, ai_stub: Any, ai_operator: StackOperator | None
    ) -> None:
        """SECURITY PASS: a Vault stalled while a credential is resolved → the
        execution is released (no charge) and no provider request leaves."""
        operator = require_operator(ai_operator)
        if not operator.containers("vault"):
            pytest.skip("the stack has no vault service (vault_transit_m8 only)")
        profile = ai_world.profile("embedding")
        credential_id, _ = ai_world.credential()
        ai_world.bind("admin", profile, credential_id)
        tenant = str(uuid.uuid4())
        claims = ai_world.claims("embedding", profile, tenant_id=tenant)
        mark = ai_stub.mark()
        operator.lifecycle("pause", "vault")
        try:
            response = ai_world.gateway.execute(
                "embedding",
                execution_body("embedding", profile),
                mint_context(claims, ai_world.seed),
                timeout=120,
            )
        finally:
            operator.lifecycle("unpause", "vault")
        assert response.status_code in (503, 504) and error_code(response) in {
            "credential_unavailable",
            "timeout",
        }, (
            f"unexpected answer, Vault stalled: {response.status_code} {response.text[:200]}"
        )
        _assert_no_provider_request(ai_world, mark, claims.job_ref)
        row = _execution_row(operator, claims.job_ref)
        assert row.get("status") in (None, "released"), (
            f"[SECURITY FAIL: S-13] a stalled credential fetch left {row}"
        )
        assert _tenant_usage(operator, tenant)[1] == 0, (
            "[SECURITY FAIL: S-13] an execution that never dispatched was charged"
        )


# ── Two replicas (S-13, D-24) ─────────────────────────────────────────────────


def _fresh_rate_window() -> None:
    """Wait for a new minute so the client's rate window starts empty."""
    time.sleep(61 - (time.time() % 60))


class AiGatewayReplicaSuite:
    """Admission and cooldown hold across two web replicas (S-13, D-24)."""

    def test_r01_throttled_credential_refused_on_both_replicas(
        self, ai_world: AiWorld, ai_stub: Any, ai_replicas: list[GatewayClient]
    ) -> None:
        """SECURITY PASS: a cooldown set through one replica binds the other."""
        profile = ai_world.profile("embedding")
        credential_id, _ = ai_world.credential()
        ai_world.bind("admin", profile, credential_id)
        body = execution_body("embedding", profile)
        ai_stub.configure(mode="throttle:60")
        first = ai_replicas[0].execute(
            "embedding", body, ai_world.context("embedding", profile)
        )
        _assert_refused(first, "rate_limited", 429)
        ai_stub.configure(mode="ok")
        mark = ai_stub.mark()
        for replica in ai_replicas:
            again = replica.execute(
                "embedding", body, ai_world.context("embedding", profile)
            )
            _assert_refused(again, "rate_limited", 429)
        _assert_no_provider_request(ai_world, mark)

    def test_r02_concurrent_overspend_across_replicas_refused(
        self,
        ai_world: AiWorld,
        ai_stub: Any,
        ai_replicas: list[GatewayClient],
        ai_operator: StackOperator | None,
    ) -> None:
        """SECURITY PASS: with room for two executions left in a tenant's daily
        budget, twelve simultaneous requests over both replicas → exactly two."""
        operator = require_operator(ai_operator)
        budget = ai_world.gateway.config.ai_tenant_daily_budget_units
        if budget is None:
            pytest.skip(
                "needs LIVE_TEST_AI_TENANT_DAILY_BUDGET_UNITS (the stack's value)"
            )
        _fresh_rate_window()
        tenant = str(uuid.uuid4())
        warm = ai_world.execute("embedding", tenant_id=tenant)
        assert warm.status_code == 200, warm.text[:200]
        units = int(warm.json()["execution"]["units"])
        operator.psql(
            ai_world.gateway.config.ai_db_name,
            f"UPDATE ai_usage SET used = {int(budget - 2 * units)} "  # nosec B608 - int, sql_value
            f"WHERE scope_type = 'tenant' AND scope_id = '{sql_value(tenant)}'",
        )
        body = execution_body("embedding", ai_world.profiles["embedding"])
        contexts = [ai_world.context("embedding", tenant_id=tenant) for _ in range(12)]
        mark = ai_stub.mark()
        with concurrent.futures.ThreadPoolExecutor(max_workers=12) as pool:
            responses = list(
                pool.map(
                    lambda item: ai_replicas[item[0] % 2].execute(
                        "embedding", body, item[1]
                    ),
                    enumerate(contexts),
                )
            )
        accepted = [r for r in responses if r.status_code == 200]
        assert len(accepted) == 2, (
            f"[SECURITY FAIL: S-13] {len(accepted)} executions admitted with room "
            f"for two: {sorted(r.status_code for r in responses)}"
        )
        assert {error_code(r) for r in responses if r.status_code != 200} == {
            "quota_exceeded"
        }
        assert len(ai_stub.since(mark)) == 2
        reserved, used = _tenant_usage(operator, tenant)
        assert reserved == 0 and used <= budget, (reserved, used)

    def test_r03_in_flight_cap_holds_across_replicas(
        self, ai_world: AiWorld, ai_stub: Any, ai_replicas: list[GatewayClient]
    ) -> None:
        """SECURITY PASS: N slow requests over both replicas never put more than
        AI_MAX_INFLIGHT_PER_CLIENT in dispatch, and every slot comes back."""
        cap = ai_world.gateway.config.ai_max_inflight_per_client
        if cap is None:
            pytest.skip(
                "needs LIVE_TEST_AI_MAX_INFLIGHT_PER_CLIENT (the stack's value)"
            )
        total = cap + 8
        _fresh_rate_window()
        ai_stub.configure(mode="delay:4")
        body = execution_body("embedding", ai_world.profiles["embedding"])
        contexts = [ai_world.context("embedding") for _ in range(total)]
        mark = ai_stub.mark()
        with concurrent.futures.ThreadPoolExecutor(max_workers=total) as pool:
            responses = list(
                pool.map(
                    lambda item: ai_replicas[item[0] % 2].execute(
                        "embedding", body, item[1]
                    ),
                    enumerate(contexts),
                )
            )
        ai_stub.configure(mode="ok")
        accepted = sum(r.status_code == 200 for r in responses)
        assert 0 < accepted <= cap, (
            f"[SECURITY FAIL: S-13] {accepted} of {total} executions ran at once "
            f"with an in-flight cap of {cap}"
        )
        assert len(ai_stub.since(mark)) == accepted
        assert {error_code(r) for r in responses if r.status_code != 200} <= {
            "rate_limited"
        }
        after = ai_world.execute("embedding")
        assert after.status_code == 200, (
            f"[SECURITY FAIL: S-13] an in-flight slot was not returned: {after.text[:200]}"
        )


# ── Vault KV writes and reconciliation (C-06, D-43; vault_kv_m8) ─────────────

#: The scheduler rolls a prepared version back once it is older than the
#: stack's prepare grace, at its next ``credentials`` pass (300 s and 300 s on
#: ``vault_kv_m8``).
_ROLLBACK_TIMEOUT = 1200
#: One more ``credentials`` pass: the namespace scan.
_SCAN_TIMEOUT = 720
#: How long the backend detection waits for the credential-store check to
#: answer ``ok``.
_HEALTH_SETTLE = 180


def _kv_mount(gateway: GatewayClient) -> str | None:
    """The KV mount when the stack keeps credentials in Vault KV, else ``None``.

    Read from the credential-store check of the ``/health`` detail, once that
    check answers ``ok``: right after a row that stalled Vault it fails for a
    few health intervals and carries no backend.
    """
    headers = gateway.config.ai_health_detail_headers()
    if not headers:
        return None
    meta = wait_for(lambda: _store_meta(gateway, headers), _HEALTH_SETTLE, 5)
    if not meta or meta.get("backend") != "vault" or not meta.get("kv_mount"):
        return None
    return str(meta["kv_mount"])


def _store_meta(
    gateway: GatewayClient, headers: dict[str, str]
) -> dict[str, Any] | None:
    """The credential-store check's ``meta``, once the check reports ``ok``."""
    response = gateway.get("health/", headers=headers)
    try:
        checks = {
            str(check.get("name")): check for check in response.json().get("checks", [])
        }
    except (ValueError, AttributeError):
        return None
    check = checks.get("credential_store") or {}
    if check.get("status") != "ok":
        return None
    return dict(check.get("meta") or {}) or None


def _require_kv(gateway: GatewayClient, operator: StackOperator) -> VaultOperator:
    mount = _kv_mount(gateway)
    if mount is None:
        pytest.skip(
            "the stack does not keep credentials in Vault KV (vault_kv_m8 only; "
            "needs LIVE_TEST_AI_HEALTH_DETAIL_CREDENTIAL)"
        )
    vault = VaultOperator(operator, mount)
    if not vault.available():
        pytest.skip(
            "no Vault operator service: set LIVE_TEST_AI_VAULT_OPERATOR_SERVICE "
            "and LIVE_TEST_AI_VAULT_INIT_FILE"
        )
    return vault


def _versions(operator: StackOperator, credential_id: str) -> dict[int, dict[str, str]]:
    """Each version row of ``credential_id``: its KV path and C-06 state."""
    rows = operator.query(
        "SELECT version, coalesce(kv_path, ''), material_committed_at IS NOT NULL, "
        "aborted_at IS NOT NULL FROM ai_credential_version "  # nosec B608 - sql_value
        f"WHERE credential_id = '{sql_value(credential_id)}' ORDER BY version"
    )
    return {
        int(version): {"path": path, "committed": committed, "aborted": aborted}
        for version, path, committed, aborted in rows
    }


def _pointer(operator: StackOperator, credential_id: str) -> tuple[str, int, int]:
    """``(status, current_version, next_version)`` of ``credential_id``."""
    status, current, following = operator.query(
        "SELECT status, coalesce(current_version, 0), next_version "  # nosec B608 - sql_value
        f"FROM ai_credential WHERE id = '{sql_value(credential_id)}'"
    )[0]
    return status, int(current), int(following)


def _prepared(operator: StackOperator, credential_id: str) -> int | None:
    held = [
        version
        for version, row in _versions(operator, credential_id).items()
        if row["committed"] == "f" and row["aborted"] == "f"
    ]
    return held[0] if held else None


def _session(operator: StackOperator, name: str) -> str | None:
    """The pid of the ``psql`` session ``name`` once it sleeps on its locks."""
    rows = operator.query(
        "SELECT pid FROM pg_stat_activity WHERE wait_event = 'PgSleep' AND "  # nosec B608 - sql_value
        f"application_name = '{sql_value(name)}'"
    )
    return rows[0][0] if rows else None


def _blocked_by(operator: StackOperator, pid: str) -> int:
    return int(
        operator.query(
            "SELECT count(*) FROM pg_stat_activity "  # nosec B608 - int
            f"WHERE {int(pid)} = ANY(pg_blocking_pids(pid))"
        )[0][0]
    )


def _end_session(operator: StackOperator, pid: str) -> None:
    """End the lock session ``pid`` and every backend waiting on it."""
    operator.query(
        "SELECT pg_terminate_backend(pid) FROM pg_stat_activity "  # nosec B608 - int
        f"WHERE {int(pid)} = ANY(pg_blocking_pids(pid))"
    )
    operator.query(f"SELECT pg_terminate_backend({int(pid)})")  # nosec B608 - int


def _interrupted_replace(
    world: AiWorld, operator: StackOperator, credential_id: str, secret: str
) -> int:
    """Rotate ``credential_id`` to ``secret`` and kill the web service after its
    KV write landed, before the commit; return the interrupted version.

    Vault is paused while the rotation prepares, so the write waits; a
    ``psql`` session then locks the credential row the commit locks first, and
    Vault resumes. Once the web service's commit waits on that lock, the
    service is killed, then the lock is released and the service restarted.
    """
    database = world.gateway.config.ai_db_name
    name = f"t88-kv-{short_id()}"
    pool = concurrent.futures.ThreadPoolExecutor(max_workers=1)
    holder = None
    pid: str | None = None
    operator.lifecycle("pause", "vault")
    paused = True
    try:
        pool.submit(
            world.admin.request,
            "POST",
            f"admin/credentials/{credential_id}:rotate",
            {"secret": secret},
        )
        version = wait_for(lambda: _prepared(operator, credential_id), 20, 0.2)
        assert version, "setup: the rotation never prepared a version"
        holder = operator.hold(
            database,
            "BEGIN; SELECT id FROM ai_credential "  # nosec B608 - sql_value
            f"WHERE id = '{sql_value(credential_id)}' FOR UPDATE; "
            "SELECT pg_sleep(600); COMMIT;",
            name,
        )
        pid = wait_for(lambda: _session(operator, name), 20, 0.2)
        assert pid, "setup: the lock session never started"
        operator.lifecycle("unpause", "vault")
        paused = False
        assert wait_for(lambda: _blocked_by(operator, pid), 60, 0.5), (
            "setup: the rotation never reached its commit (the KV write did not land)"
        )
        operator.lifecycle("kill", "ai_gateway")
    finally:
        if paused:
            operator.lifecycle("unpause", "vault")
        if pid:
            _end_session(operator, pid)
        if holder is not None:
            holder.wait(timeout=60)
        operator.lifecycle("start", "ai_gateway")
        assert operator.wait_healthy("ai_gateway"), "the gateway did not recover"
        pool.shutdown(wait=False, cancel_futures=True)
    return int(version)


class AiGatewayVaultKvSuite:
    """C-06 recovery against the real Vault KV backend (``vault_kv_m8``)."""

    def test_k01_interrupted_replace_rolled_back_and_delayed_write_never_current(
        self, ai_world: AiWorld, ai_stub: Any, ai_operator: StackOperator | None
    ) -> None:
        """SECURITY PASS: a ``replace`` interrupted between the KV write and the
        commit is rolled back (its path deleted, its number burned, the previous
        version current), and a Vault write delayed past its rollback never
        becomes the next rotation's secret.

        Two credentials. Each rotation is interrupted after its KV write. The
        first one's path is left to the scheduler's rollback. The second one's
        written path is taken out of Vault before the rollback and put back
        after it: the same write, released late. The next rotation takes a new
        number, executes with its own key only, and the scan deletes the stray.
        """
        operator = require_operator(ai_operator)
        vault = _require_kv(ai_world.gateway, operator)
        interrupted_profile = ai_world.profile("embedding")
        delayed_profile = ai_world.profile("embedding")
        interrupted_id, interrupted_key = ai_world.credential()
        delayed_id, delayed_key = ai_world.credential()
        ai_world.bind("admin", interrupted_profile, interrupted_id)
        ai_world.bind("admin", delayed_profile, delayed_id)

        lost = _interrupted_replace(
            ai_world, operator, interrupted_id, canary("kv-interrupted")
        )
        lost_path = _versions(operator, interrupted_id)[lost]["path"]
        assert vault.read(lost_path) is not None, (
            "setup: the interrupted rotation's KV write did not land"
        )
        late_secret = canary("kv-late")
        late = _interrupted_replace(ai_world, operator, delayed_id, late_secret)
        late_path = _versions(operator, delayed_id)[late]["path"]
        held = vault.read(late_path)
        assert held is not None, "setup: the delayed rotation's KV write did not land"
        vault.forget(late_path)  # the write is held back ...

        rolled = wait_for(
            lambda: (
                _versions(operator, interrupted_id)[lost]["aborted"] == "t"
                and _versions(operator, delayed_id)[late]["aborted"] == "t"
            ),
            _ROLLBACK_TIMEOUT,
            15,
        )
        assert rolled, "[SECURITY FAIL: C-06] a prepared version was never rolled back"
        for credential_id, version in ((interrupted_id, lost), (delayed_id, late)):
            row = _versions(operator, credential_id)[version]
            assert row["committed"] == "f", (
                f"[SECURITY FAIL: C-06] interrupted version {version} was committed"
            )
            assert _pointer(operator, credential_id)[:2] == ("active", 1), (
                "[SECURITY FAIL: C-06] an interrupted rotation moved the pointer"
            )
        assert vault.read(lost_path) is None, (
            "[SECURITY FAIL: C-06] the rollback left the interrupted write's path"
        )
        mark = ai_stub.mark()
        kept = ai_world.execute("embedding", interrupted_profile)
        assert kept.status_code == 200, kept.text[:200]
        assert _fingerprints(ai_world.stub.since(mark)) == {
            bearer_fingerprint(interrupted_key)
        }, "[SECURITY FAIL: C-06] the previous version is not the one in use"

        vault.write(late_path, held)  # ... and lands after its rollback
        next_key = canary("kv-next")
        ai_stub.allow(next_key)
        rotated = ai_world.admin.request(
            "POST", f"admin/credentials/{delayed_id}:rotate", {"secret": next_key}
        )
        assert rotated.status_code == 200, rotated.text[:200]
        status, current, _ = _pointer(operator, delayed_id)
        assert status == "active" and current > late, (
            f"[SECURITY FAIL: C-06] the rotation reused number {late}: {current}"
        )
        mark = ai_stub.mark()
        answered = ai_world.execute("embedding", delayed_profile)
        assert answered.status_code == 200, answered.text[:200]
        seen = _fingerprints(ai_world.stub.since(mark))
        assert bearer_fingerprint(late_secret) not in seen, (
            "[SECURITY FAIL: C-06] the delayed write's secret reached the provider"
        )
        assert seen == {bearer_fingerprint(next_key)}
        assert bearer_fingerprint(delayed_key) not in seen
        swept = wait_for(lambda: vault.read(late_path) is None, _SCAN_TIMEOUT, 15)
        assert swept, "[SECURITY FAIL: C-06] the delayed write's stray path stayed"
        assert _versions(operator, delayed_id)[late]["committed"] == "f"


# ── Restore (D-42, D-43, D-45) ────────────────────────────────────────────────

_SNAPSHOT = "/tmp/t88-ai-db.dump"  # nosec B108 - inside the database container
#: The restore steps wait out the replay hold: the context TTL cap plus skew
#: (900 s + 5 s on the first-deployment stacks), then a scheduler pass.
_RESTORE_STEPS_TIMEOUT = 1500


def _epoch(operator: StackOperator) -> int:
    return int(operator.query("SELECT last_value FROM ai_db_epoch")[0][0])


def _restore_state(operator: StackOperator, column: str) -> str:
    return operator.query(f"SELECT {column} FROM ai_restore_state")[0][0]  # nosec B608 - fixed names


def _steps_timeout(operator: StackOperator) -> int:
    """The restore steps' wait: on Vault KV, past ``vault_quiescent_after`` too."""
    rows = operator.query(
        "SELECT coalesce(ceil(extract(epoch FROM vault_quiescent_after - now())), 0) "
        "FROM ai_restore_state"
    )
    return _RESTORE_STEPS_TIMEOUT + max(0, int(float(rows[0][0])))


def _restore_pass_after(operator: StackOperator, instant: str) -> bool:
    """Whether a ``restore`` job pass succeeded after ``instant`` (database time)."""
    rows = operator.query(
        "SELECT count(*) FROM ai_scheduler_lease WHERE job = 'restore' "  # nosec B608 - checked
        f"AND last_success_at > '{_timestamp(instant)}'::timestamptz"
    )
    return rows[0][0] != "0"


_TIMESTAMP = re.compile(
    r"[0-9]{4}-[0-9]{2}-[0-9]{2} [0-9:.]{8,15}[+-][0-9]{2}(:[0-9]{2})?"
)


def _timestamp(value: str) -> str:
    if not _TIMESTAMP.fullmatch(value):
        raise ValueError("refused timestamp")
    return value


@dataclass
class _HeldWrite:
    """A pre-restore KV write, taken out of Vault until it is released."""

    credential_id: str
    version: int
    path: str
    data: dict[str, Any]


def _hold_rotation(
    world: AiWorld, operator: StackOperator, vault: VaultOperator, credential_id: str
) -> _HeldWrite:
    """Rotate ``credential_id``, then take the version's written path out of Vault."""
    rotated = world.admin.request(
        "POST",
        f"admin/credentials/{credential_id}:rotate",
        {"secret": canary("kv-restore")},
    )
    assert rotated.status_code == 200, rotated.text[:200]
    version = max(_versions(operator, credential_id))
    path = _versions(operator, credential_id)[version]["path"]
    data = vault.read(path)
    assert data is not None, "setup: the rotation's KV path is missing"
    vault.forget(path)
    return _HeldWrite(credential_id, version, path, data)


class AiGatewayRestoreSuite:
    """A snapshot restore is detected and held until ratified (D-42).

    Runs last: ratification leaves the deployment's budget hold in force until
    the next UTC day, so every budgeted execution on the stack is refused with
    ``quota_exceeded`` until then.
    """

    def _restart(self, operator: StackOperator, action: str) -> None:
        for service in ("ai_gateway", "ai_gateway_scheduler"):
            operator.lifecycle(action, service)

    def _restore_command(self, operator: StackOperator, *args: str) -> Any:
        return operator.run_copy(
            "ai_gateway",
            f"t88-restore-{short_id()}",
            command=["python", "-m", "ai_gateway.restore", *args],
            timeout=180,
        )

    def _assert_orphan_reconciled(
        self, operator: StackOperator, vault: VaultOperator, held: _HeldWrite
    ) -> None:
        assert vault.read(held.path) is None, (
            "[SECURITY FAIL: D-43] the released pre-restore write is still in Vault"
        )
        reconciled = operator.query(
            "SELECT count(*) FROM ai_admin_audit WHERE "  # nosec B608 - sql_value
            "action = 'credential.vault_orphan_reconciled' AND "
            f"target_id = '{sql_value(held.credential_id)}'"
        )[0][0]
        assert reconciled != "0", (
            "[SECURITY FAIL: D-43] the released write was not reconciled as an "
            "orphan through the provider"
        )
        following = _pointer(operator, held.credential_id)[2]
        assert following > held.version, (
            f"[SECURITY FAIL: C-06] next_version {following} would reuse number "
            f"{held.version}, which a pre-restore path held"
        )

    def test_x01_restore_detected_reconciled_and_ratified(
        self, ai_world: AiWorld, ai_stub: Any, ai_operator: StackOperator | None
    ) -> None:
        """SECURITY PASS: execution refuses ``restore_detected`` after a snapshot
        restore; ``restore-reconcile`` resets providers, credentials and
        ``fall_through`` bindings; ``restore-ratify`` is refused until every step
        completed and then restores only what is re-confirmed.

        On Vault KV, a rotation written after the snapshot is held out of Vault
        and released after the first restore scan: it is reconciled as an
        orphan through the provider, never deleted as a stray, its number is
        never reused, and the external reconciliation completes only after
        ``AI_VAULT_QUIESCENCE_SECONDS``.
        """
        operator = require_operator(ai_operator)
        config = ai_world.gateway.config
        database = config.ai_db_name
        mount = _kv_mount(ai_world.gateway)
        vault = VaultOperator(operator, mount) if mount else None
        late_id = ai_world.credential()[0] if vault else None
        held = operator.query(
            "SELECT ratified_at IS NULL AND detected_at IS NOT NULL FROM ai_restore_state"
        )
        if held[0][0] == "t":
            pytest.skip("a restore is already held on this stack")
        tenant = f"tenants/{uuid.uuid4()}"
        tenant_credential, _ = ai_world.credential(tenant)
        ai_world.bind(
            tenant,
            ai_world.profiles["embedding"],
            tenant_credential,
            on_unavailable="fall_through",
        )
        epoch = _epoch(operator)
        operator.exec(
            config.ai_db_service,
            ["pg_dump", "-U", "postgres", "-Fc", "-f", _SNAPSHOT, database],
        )
        assert wait_for(lambda: _epoch(operator) > epoch, 180, 5), (
            "setup: the scheduler never advanced the database epoch"
        )
        time.sleep(10)  # the high-water write follows the epoch draw
        held_write = (
            _hold_rotation(ai_world, operator, vault, late_id)
            if vault and late_id
            else None
        )
        self._restart(operator, "stop")
        try:
            operator.exec(
                config.ai_db_service,
                [
                    "pg_restore",
                    "-U",
                    "postgres",
                    "--clean",
                    "--if-exists",
                    "-d",
                    database,
                    _SNAPSHOT,
                ],
                timeout=300,
            )
        finally:
            self._restart(operator, "start")
        assert operator.wait_healthy("ai_gateway"), "the gateway did not restart"
        mark = ai_stub.mark()
        detected = ai_world.execute("embedding")
        _assert_refused(detected, "restore_detected", 503)
        _assert_no_provider_request(ai_world, mark)

        self._restart(operator, "stop")
        try:
            entered = self._restore_command(operator, "reconcile")
        finally:
            self._restart(operator, "start")
        assert entered.returncode == 0, _boot_output(entered)[-400:]
        assert operator.wait_healthy("ai_gateway")
        enabled = operator.query("SELECT count(*) FROM ai_provider WHERE enabled")[0][0]
        active = operator.query(
            "SELECT count(*) FROM ai_credential WHERE status = 'active'"
        )[0][0]
        falling = operator.query(
            "SELECT count(*) FROM ai_profile_binding WHERE on_unavailable = 'fall_through'"
        )[0][0]
        assert (enabled, active, falling) == ("0", "0", "0"), (
            "[SECURITY FAIL: D-42] restore-reconcile left providers enabled, "
            f"credentials active or fall_through bindings: {enabled}/{active}/{falling}"
        )
        _assert_refused(ai_world.execute("embedding"), "restore_detected", 503)
        early = self._restore_command(operator, "ratify", "--evidence", "t88 early")
        assert early.returncode == 1, (
            "[SECURITY FAIL: D-42] restore-ratify succeeded before every step completed"
        )
        if vault and held_write:
            entered_at = operator.query("SELECT now()")[0][0]
            assert wait_for(
                lambda: _restore_pass_after(operator, entered_at), 300, 5
            ), "the scheduler never ran a restore pass"
            vault.write(held_write.path, held_write.data)  # released after a scan
            assert (
                _restore_state(operator, "external_reconciliation_completed_at IS NULL")
                == "t"
            ), (
                "[SECURITY FAIL: C-06] the external reconciliation completed before "
                "AI_VAULT_QUIESCENCE_SECONDS"
            )

        complete = wait_for(
            lambda: (
                operator.query(
                    "SELECT replay_safety_completed_at IS NOT NULL AND "
                    "external_reconciliation_completed_at IS NOT NULL AND "
                    "security_report_completed_at IS NOT NULL FROM ai_restore_state"
                )[0][0]
                == "t"
            ),
            _steps_timeout(operator),
            15,
        )
        assert complete, "the scheduler never completed the restore steps"
        if vault and held_write:
            self._assert_orphan_reconciled(operator, vault, held_write)
        self._restart(operator, "stop")
        try:
            ratified = self._restore_command(operator, "ratify", "--evidence", "t88")
        finally:
            self._restart(operator, "start")
        assert ratified.returncode == 0, _boot_output(ratified)[-400:]
        assert operator.wait_healthy("ai_gateway")
        mark = ai_stub.mark()
        unconfirmed = ai_world.execute("embedding")
        assert error_code(unconfirmed) != "restore_detected"
        assert unconfirmed.status_code >= 400, (
            "[SECURITY FAIL: D-42] an execution ran on a provider and credential "
            "nobody re-confirmed after the restore"
        )
        assert (
            ai_world.admin.request(
                "PATCH", f"admin/providers/{ai_world.provider_id}", {"enabled": True}
            ).status_code
            == 200
        )
        assert (
            ai_world.admin.request(
                "POST", f"admin/credentials/{ai_world.credential_id}:reconfirm"
            ).status_code
            == 200
        )
        held = ai_world.execute("embedding")
        _assert_refused(held, "quota_exceeded", 429)
        _assert_no_provider_request(ai_world, mark)


# Class-level marks so they survive subclassing from another module; see the
# note at the end of `service.py`.
setattr(AiGatewayIngressSuite, "pytestmark", list(_MARKS))
for _suite in (
    AiGatewayBootSuite,
    AiGatewayRotationSuite,
    AiGatewaySettlementSuite,
    AiGatewayVaultKvSuite,
    AiGatewayReplicaSuite,
    AiGatewayRestoreSuite,
    AiGatewayContextSuite,
    AiGatewayDestinationSuite,
    AiGatewaySecretsSuite,
    AiGatewayPolicySuite,
    AiGatewayUserScopeSuite,
):
    setattr(_suite, "pytestmark", list(_STATEFUL_MARKS))

__all__ = [
    "AiGatewayBootSuite",
    "AiGatewayContextSuite",
    "AiGatewayDestinationSuite",
    "AiGatewayIngressSuite",
    "AiGatewayPolicySuite",
    "AiGatewayReplicaSuite",
    "AiGatewayRestoreSuite",
    "AiGatewayRotationSuite",
    "AiGatewaySecretsSuite",
    "AiGatewaySettlementSuite",
    "AiGatewayUserScopeSuite",
    "AiGatewayVaultKvSuite",
]
