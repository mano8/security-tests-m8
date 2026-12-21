"""Runtime configuration for reusable live security tests."""

from __future__ import annotations

import json
import os
from collections.abc import Mapping
from dataclasses import dataclass, field, replace
from pathlib import Path
from typing import Any

from security_tests_m8._requests import install_live_tls_defaults


def _env_int(name: str, default: int) -> int:
    raw = os.getenv(name)
    if raw is None:
        return default
    return int(raw)


def _env_bool(name: str, default: bool) -> bool:
    raw = os.getenv(name)
    if raw is None:
        return default
    return raw.lower() in {"1", "true", "yes", "on"}


def _env_tls_verify(name: str, default: bool | str) -> bool | str:
    raw = os.getenv(name)
    if raw is None:
        return default
    lowered = raw.lower()
    if lowered in {"1", "true", "yes", "on"}:
        return True
    if lowered in {"0", "false", "no", "off"}:
        return False
    return raw


def _env_service_bases() -> dict[str, str]:
    raw = os.getenv("LIVE_TEST_SVC_BASES")
    if raw is None:
        return {}
    decoded = json.loads(raw)
    if not isinstance(decoded, dict):
        raise ValueError("LIVE_TEST_SVC_BASES must be a JSON object")
    return {str(key): str(value).rstrip("/") for key, value in decoded.items()}


def _env_endpoint_map(name: str) -> dict[str, list[str]]:
    raw = os.getenv(name)
    if raw is None:
        return {}
    decoded = json.loads(raw)
    if not isinstance(decoded, dict):
        raise ValueError(f"{name} must be a JSON object")
    endpoints: dict[str, list[str]] = {}
    for service, values in decoded.items():
        if not isinstance(values, list):
            raise ValueError(f"{name} values must be arrays")
        endpoints[str(service)] = [str(value) for value in values]
    return endpoints


def _env_endpoint_str_map(name: str) -> dict[str, str]:
    raw = os.getenv(name)
    if raw is None:
        return {}
    decoded = json.loads(raw)
    if not isinstance(decoded, dict):
        raise ValueError(f"{name} must be a JSON object")
    return {str(service): str(endpoint) for service, endpoint in decoded.items()}


def _env_optional_int(name: str) -> int | None:
    raw = os.getenv(name)
    return int(raw) if raw else None


def _env_path(name: str) -> Path | None:
    raw = os.getenv(name)
    return Path(raw).resolve() if raw else None


def _env_url(name: str) -> str | None:
    return os.getenv(name, "").rstrip("/") or None


def _env_csv(name: str, default: tuple[str, ...]) -> tuple[str, ...]:
    raw = os.getenv(name)
    if raw is None:
        return default
    return tuple(raw.split(","))


def _normalize_prefixes(prefixes: tuple[str, ...] | list[str]) -> tuple[str, ...]:
    """Strip slashes and blanks from path prefixes, keeping first-seen order."""
    cleaned = (prefix.strip().strip("/") for prefix in prefixes)
    return tuple(dict.fromkeys(prefix for prefix in cleaned if prefix))


DEFAULT_PLACEHOLDER_VALUE = "changethis"

INTERNAL_TOKEN_HEADER = "X-Internal-Token"
INTERNAL_CLIENT_HEADER = "X-Internal-Client"
STUB_CONTROL_HEADER = "X-Stub-Control"

#: Public path prefixes whose ``<prefix>/metrics`` the public router must
#: refuse: auth, media, prompt, reparto and the AI gateway.
DEFAULT_METRICS_PUBLIC_PREFIXES = ("user", "media", "prompt", "reparto", "ai")

_FIELD_ENV_NAMES = {
    "auth_base_url": ("LIVE_TEST_AUTH_BASE",),
    "internal_auth_base_url": ("LIVE_TEST_INTERNAL_AUTH_BASE",),
    "auth_health_url": ("LIVE_TEST_AUTH_HEALTH_URL",),
    "admin_email": ("LIVE_TEST_ADMIN_EMAIL",),
    "admin_password": ("LIVE_TEST_ADMIN_PASSWORD",),
    "service_base_url": ("LIVE_TEST_SVC_BASE",),
    "service_base_urls": ("LIVE_TEST_SVC_BASES",),
    "default_service": ("LIVE_TEST_DEFAULT_SVC",),
    "timeout": ("LIVE_TEST_TIMEOUT",),
    "repo_root": ("LIVE_TEST_REPO_ROOT",),
    "deployment_root": ("LIVE_TEST_DEPLOYMENT_ROOT",),
    "public_base_url": ("LIVE_TEST_PUBLIC_BASE",),
    "public_tls_verify": ("LIVE_TEST_PUBLIC_TLS_VERIFY",),
    "private_api_secret": ("LIVE_TEST_PRIVATE_API_SECRET",),
    "private_api_client_id": ("LIVE_TEST_PRIVATE_API_CLIENT_ID",),
    "health_detail_credential": ("LIVE_TEST_HEALTH_DETAIL_CREDENTIAL",),
    "refresh_secret_key": ("LIVE_TEST_REFRESH_SECRET_KEY",),
    "fail_fast_preflight": ("LIVE_TEST_FAIL_FAST_PREFLIGHT",),
    "forbid_bootstrap_superuser": ("LIVE_TEST_FORBID_BOOTSTRAP_SUPERUSER",),
    "protected_endpoints": ("LIVE_TEST_PROTECTED_ENDPOINTS",),
    "cross_service_endpoints": ("LIVE_TEST_CROSS_SERVICE_ENDPOINTS",),
    "media_public_prefix": ("LIVE_TEST_MEDIA_PUBLIC_PREFIX",),
    "media_internal_token": ("LIVE_TEST_MEDIA_INTERNAL_TOKEN",),
    "metrics_public_prefixes": ("LIVE_TEST_METRICS_PUBLIC_PREFIXES",),
    "api_key": ("LIVE_TEST_API_KEY",),
    "api_key_strict_rate_limit": ("LIVE_TEST_API_KEY_STRICT_RATE_LIMIT",),
    "ai_base_url": ("LIVE_TEST_AI_BASE",),
    "ai_public_prefix": ("LIVE_TEST_AI_PUBLIC_PREFIX",),
    "ai_client_id": ("LIVE_TEST_AI_CLIENT_ID",),
    "ai_client_secret": ("LIVE_TEST_AI_CLIENT_SECRET",),
    "ai_issuer_seed_file": ("LIVE_TEST_AI_ISSUER_SEED_FILE",),
    "ai_health_detail_credential": ("LIVE_TEST_AI_HEALTH_DETAIL_CREDENTIAL",),
    "ai_metrics_credential": ("LIVE_TEST_AI_METRICS_CREDENTIAL",),
    "ai_production": ("LIVE_TEST_AI_PRODUCTION",),
    "ai_stub_base_url": ("LIVE_TEST_AI_STUB_BASE",),
    "ai_stub_provider_url": ("LIVE_TEST_AI_STUB_PROVIDER_URL",),
    "ai_stub_control_token": ("LIVE_TEST_AI_STUB_CONTROL_TOKEN",),
    "ai_compose_project": ("LIVE_TEST_AI_COMPOSE_PROJECT",),
    "ai_db_service": ("LIVE_TEST_AI_DB_SERVICE",),
    "ai_db_name": ("LIVE_TEST_AI_DB_NAME",),
    "ai_auth_db_name": ("LIVE_TEST_AI_AUTH_DB_NAME",),
    "container_engine": ("LIVE_TEST_CONTAINER_ENGINE",),
    "ai_tenant_daily_budget_units": ("LIVE_TEST_AI_TENANT_DAILY_BUDGET_UNITS",),
    "ai_max_inflight_per_client": ("LIVE_TEST_AI_MAX_INFLIGHT_PER_CLIENT",),
    "ai_vault_operator_service": ("LIVE_TEST_AI_VAULT_OPERATOR_SERVICE",),
    "ai_vault_init_file": ("LIVE_TEST_AI_VAULT_INIT_FILE",),
}


def _auth_env_fields() -> dict[str, Any]:
    """Read the auth issuer target's fields (``LIVE_TEST_*``)."""
    return {
        "auth_base_url": os.getenv(
            "LIVE_TEST_AUTH_BASE", "http://localhost:9000/user"
        ).rstrip("/"),
        "internal_auth_base_url": (
            os.getenv("LIVE_TEST_INTERNAL_AUTH_BASE", "").rstrip("/") or None
        ),
        "auth_health_url": (
            os.getenv("LIVE_TEST_AUTH_HEALTH_URL", "").rstrip("/") or None
        ),
        "admin_email": os.getenv("LIVE_TEST_ADMIN_EMAIL", "admin@example.com"),
        "admin_password": os.getenv(
            "LIVE_TEST_ADMIN_PASSWORD", DEFAULT_PLACEHOLDER_VALUE
        ),
        "private_api_secret": os.getenv("LIVE_TEST_PRIVATE_API_SECRET"),
        "private_api_client_id": os.getenv("LIVE_TEST_PRIVATE_API_CLIENT_ID"),
        "health_detail_credential": os.getenv("LIVE_TEST_HEALTH_DETAIL_CREDENTIAL"),
        "refresh_secret_key": os.getenv("LIVE_TEST_REFRESH_SECRET_KEY"),
        "fail_fast_preflight": _env_bool("LIVE_TEST_FAIL_FAST_PREFLIGHT", False),
        "forbid_bootstrap_superuser": _env_bool(
            "LIVE_TEST_FORBID_BOOTSTRAP_SUPERUSER", True
        ),
    }


def _service_env_fields() -> dict[str, Any]:
    """Read the consumer-service, deployment and scan fields (``LIVE_TEST_*``)."""
    service_base_url = os.getenv("LIVE_TEST_SVC_BASE")
    repo_root = os.getenv("LIVE_TEST_REPO_ROOT")
    deployment_root = os.getenv("LIVE_TEST_DEPLOYMENT_ROOT")
    return {
        "service_base_url": service_base_url.rstrip("/") if service_base_url else None,
        "service_base_urls": _env_service_bases(),
        "default_service": os.getenv("LIVE_TEST_DEFAULT_SVC"),
        "timeout": _env_int("LIVE_TEST_TIMEOUT", 10),
        "repo_root": Path(repo_root).resolve() if repo_root else None,
        "deployment_root": Path(deployment_root).resolve() if deployment_root else None,
        "public_base_url": os.getenv(
            "LIVE_TEST_PUBLIC_BASE", "https://localhost:4430"
        ).rstrip("/"),
        "public_tls_verify": _env_tls_verify("LIVE_TEST_PUBLIC_TLS_VERIFY", True),
        "protected_endpoints": _env_endpoint_map("LIVE_TEST_PROTECTED_ENDPOINTS"),
        "cross_service_endpoints": _env_endpoint_str_map(
            "LIVE_TEST_CROSS_SERVICE_ENDPOINTS"
        ),
        "media_public_prefix": os.getenv("LIVE_TEST_MEDIA_PUBLIC_PREFIX", "media"),
        "media_internal_token": os.getenv("LIVE_TEST_MEDIA_INTERNAL_TOKEN"),
        "metrics_public_prefixes": _env_csv(
            "LIVE_TEST_METRICS_PUBLIC_PREFIXES", DEFAULT_METRICS_PUBLIC_PREFIXES
        ),
        "api_key": os.getenv("LIVE_TEST_API_KEY"),
        "api_key_strict_rate_limit": _env_bool(
            "LIVE_TEST_API_KEY_STRICT_RATE_LIMIT", False
        ),
    }


def _ai_env_fields() -> dict[str, Any]:
    """Read the AI gateway target's fields (``LIVE_TEST_AI_*``)."""
    return {
        "ai_base_url": _env_url("LIVE_TEST_AI_BASE"),
        "ai_public_prefix": os.getenv("LIVE_TEST_AI_PUBLIC_PREFIX", "ai"),
        "ai_client_id": os.getenv("LIVE_TEST_AI_CLIENT_ID", "security-tests"),
        "ai_client_secret": os.getenv("LIVE_TEST_AI_CLIENT_SECRET"),
        "ai_issuer_seed_file": _env_path("LIVE_TEST_AI_ISSUER_SEED_FILE"),
        "ai_health_detail_credential": os.getenv(
            "LIVE_TEST_AI_HEALTH_DETAIL_CREDENTIAL"
        ),
        "ai_metrics_credential": os.getenv("LIVE_TEST_AI_METRICS_CREDENTIAL"),
        "ai_production": _env_bool("LIVE_TEST_AI_PRODUCTION", True),
        "ai_stub_base_url": _env_url("LIVE_TEST_AI_STUB_BASE"),
        "ai_stub_provider_url": _env_url("LIVE_TEST_AI_STUB_PROVIDER_URL"),
        "ai_stub_control_token": os.getenv("LIVE_TEST_AI_STUB_CONTROL_TOKEN"),
        "ai_compose_project": os.getenv("LIVE_TEST_AI_COMPOSE_PROJECT"),
        "ai_db_service": os.getenv("LIVE_TEST_AI_DB_SERVICE", "m8_db"),
        "ai_db_name": os.getenv("LIVE_TEST_AI_DB_NAME", "ai_db"),
        "ai_auth_db_name": os.getenv("LIVE_TEST_AI_AUTH_DB_NAME", "auth_db"),
        "container_engine": os.getenv("LIVE_TEST_CONTAINER_ENGINE", "docker"),
        "ai_tenant_daily_budget_units": _env_optional_int(
            "LIVE_TEST_AI_TENANT_DAILY_BUDGET_UNITS"
        ),
        "ai_max_inflight_per_client": _env_optional_int(
            "LIVE_TEST_AI_MAX_INFLIGHT_PER_CLIENT"
        ),
        "ai_vault_operator_service": os.getenv(
            "LIVE_TEST_AI_VAULT_OPERATOR_SERVICE", "vault-init"
        ),
        "ai_vault_init_file": os.getenv(
            "LIVE_TEST_AI_VAULT_INIT_FILE", "/vault/bootstrap/init.json"
        ),
    }


@dataclass(frozen=True)
class LiveTestConfig:
    """Configuration used by live security suites and pytest fixtures."""

    auth_base_url: str = "http://localhost:9000/user"
    internal_auth_base_url: str | None = None
    auth_health_url: str | None = None
    admin_email: str = "admin@example.com"
    admin_password: str = DEFAULT_PLACEHOLDER_VALUE
    service_base_url: str | None = None
    service_base_urls: dict[str, str] = field(default_factory=dict)
    default_service: str | None = None
    timeout: int = 10
    repo_root: Path | None = None
    deployment_root: Path | None = None
    public_base_url: str | None = "https://localhost:4430"
    public_tls_verify: bool | str = True
    private_api_secret: str | None = None
    private_api_client_id: str | None = None
    health_detail_credential: str | None = None
    refresh_secret_key: str | None = None
    fail_fast_preflight: bool = False
    forbid_bootstrap_superuser: bool = True
    protected_endpoints: dict[str, list[str]] = field(default_factory=dict)
    cross_service_endpoints: dict[str, str] = field(default_factory=dict)
    media_public_prefix: str = "media"
    media_internal_token: str | None = None
    metrics_public_prefixes: tuple[str, ...] = DEFAULT_METRICS_PUBLIC_PREFIXES
    api_key: str | None = None
    api_key_strict_rate_limit: bool = False
    ai_base_url: str | None = None
    ai_public_prefix: str = "ai"
    ai_client_id: str = "security-tests"
    ai_client_secret: str | None = None
    ai_issuer_seed_file: Path | None = None
    ai_health_detail_credential: str | None = None
    ai_metrics_credential: str | None = None
    ai_production: bool = True
    ai_stub_base_url: str | None = None
    ai_stub_provider_url: str | None = None
    ai_stub_control_token: str | None = None
    ai_compose_project: str | None = None
    ai_db_service: str = "m8_db"
    ai_db_name: str = "ai_db"
    ai_auth_db_name: str = "auth_db"
    container_engine: str = "docker"
    ai_tenant_daily_budget_units: int | None = None
    ai_max_inflight_per_client: int | None = None
    ai_vault_operator_service: str = "vault-init"
    ai_vault_init_file: str = "/vault/bootstrap/init.json"

    @classmethod
    def from_env(cls) -> LiveTestConfig:
        """Build a configuration object from environment variables."""
        return cls(
            **_auth_env_fields(),
            **_service_env_fields(),
            **_ai_env_fields(),
        ).normalized()

    def normalized(self) -> LiveTestConfig:
        """Return a copy with URL mappings normalized."""
        urls, service_base_url, default_service = self._service_routing()
        return replace(
            self,
            auth_base_url=self.auth_base_url.rstrip("/"),
            internal_auth_base_url=_strip_url(self.internal_auth_base_url),
            auth_health_url=_strip_url(self.auth_health_url),
            service_base_url=service_base_url,
            service_base_urls=urls,
            default_service=default_service,
            public_base_url=_strip_url(self.public_base_url),
            protected_endpoints={
                key: list(endpoints)
                for key, endpoints in self.protected_endpoints.items()
            },
            cross_service_endpoints={
                key: endpoint
                for key, endpoint in self.cross_service_endpoints.items()
                if endpoint
            },
            media_public_prefix=self.media_public_prefix.strip("/"),
            metrics_public_prefixes=_normalize_prefixes(self.metrics_public_prefixes),
            ai_base_url=_strip_url(self.ai_base_url),
            ai_public_prefix=self.ai_public_prefix.strip("/"),
            ai_stub_base_url=_strip_url(self.ai_stub_base_url),
            ai_stub_provider_url=_strip_url(self.ai_stub_provider_url),
        )

    def _service_routing(self) -> tuple[dict[str, str], str | None, str | None]:
        """Return the normalized service URLs, base URL and default service.

        ``LIVE_TEST_SVC_BASE`` becomes the ``default`` service when no other
        default is named.
        """
        urls = {key: value.rstrip("/") for key, value in self.service_base_urls.items()}
        service_base_url = _strip_url(self.service_base_url)
        if service_base_url:
            urls.setdefault("default", service_base_url)
        default_service = self.default_service
        if default_service is None and service_base_url:
            default_service = "default"
        return urls, service_base_url, default_service

    def resolve_service_base_url(self, service: str | None = None) -> str:
        """Resolve a named service URL, falling back to the configured default."""
        if service is not None:
            try:
                return self.service_base_urls[service]
            except KeyError as exc:
                names = ", ".join(sorted(self.service_base_urls)) or "<none>"
                raise LookupError(
                    f"Service {service!r} is not configured. Known services: {names}"
                ) from exc
        if self.default_service:
            return self.resolve_service_base_url(self.default_service)
        if self.service_base_url:
            return self.service_base_url
        raise LookupError(
            "No service URL configured. Set LIVE_TEST_SVC_BASE or "
            "LIVE_TEST_SVC_BASES, or call configure(service_base_url=...)."
        )

    def service_names(self) -> list[str]:
        """Return every configured service name, the default service first.

        Covers both configuration shapes: the ``LIVE_TEST_SVC_BASES`` mapping
        and the single ``LIVE_TEST_SVC_BASE`` URL, which ``normalized()``
        registers under the ``"default"`` key.
        """
        names = list(self.service_base_urls)
        default = self.default_service
        if default in names:
            names.remove(default)
            names.insert(0, default)
        return names

    def resolve_cross_service_endpoint(self, service: str) -> str | None:
        """Return the probe path used to exercise *service* with an auth token.

        Cross-service suites need one authenticated route per consumer, and no
        route name is universal across stacks: the consumer decides its own API
        surface. Resolution is therefore configuration-driven —
        ``LIVE_TEST_CROSS_SERVICE_ENDPOINTS`` when the probe route is pinned
        explicitly, otherwise the first entry declared for the service in
        ``LIVE_TEST_PROTECTED_ENDPOINTS``. Returns ``None`` when neither is
        configured, so the caller skips instead of probing a guessed route
        whose 404 would read as a security finding.
        """
        pinned = self.cross_service_endpoints.get(service)
        if pinned:
            return pinned
        for endpoint in self.protected_endpoints.get(service, []):
            if endpoint:
                return endpoint
        return None

    def cross_service_probe_targets(self) -> list[tuple[str, str]]:
        """Return ``(service, url)`` probe targets for cross-service suites."""
        targets: list[tuple[str, str]] = []
        for name in self.service_names():
            endpoint = self.resolve_cross_service_endpoint(name)
            if endpoint is None:
                continue
            base_url = self.service_base_urls[name]
            targets.append((name, f"{base_url}/{endpoint.lstrip('/')}"))
        return targets

    def private_api_base_url(self) -> str:
        """Return the base URL that exposes ``/private/*`` routes.

        Hardened stacks block ``/private`` at the public edge (Traefik returns
        404), so private-route probes must target the internal service-to-service
        entrypoint. ``LIVE_TEST_INTERNAL_AUTH_BASE`` carries that URL when set;
        otherwise we fall back to ``auth_base_url`` for simple stacks where the
        public base reaches private routes directly.
        """
        return self.internal_auth_base_url or self.auth_base_url

    def internal_headers(self) -> dict[str, str]:
        """Return private-API auth headers for the configured consumer model.

        Emits ``X-Internal-Token`` when a private secret is set, and adds
        ``X-Internal-Client`` when a consumer id is configured — the
        per-consumer model required by fa-auth-m8 >= 1.0.0 (no shared-secret
        fallback). With no secret configured the probe stays unauthenticated.
        """
        if not self.private_api_secret:
            return {}
        headers = {INTERNAL_TOKEN_HEADER: self.private_api_secret}
        if self.private_api_client_id:
            headers[INTERNAL_CLIENT_HEADER] = self.private_api_client_id
        return headers

    def health_detail_headers(self) -> dict[str, str]:
        """Return headers that unlock the deep ``/health`` infrastructure detail.

        fa-auth-m8 >= 1.0.0 gates the detail body (token mode, Redis/DB
        reachability, degradation modes) on a dedicated ``HEALTH_DETAIL_CREDENTIAL``
        sent via ``X-Internal-Token`` — decoupled from ``PRIVATE_API_SECRET``
        (plan 9.3). Probes that read health detail (stack detection, token-mode
        and disclosure suites) must present that credential. Falls back to
        ``private_api_secret`` for legacy stacks that still reuse it for the
        health-detail gate; empty when neither is configured (shallow status only).
        """
        credential = self.health_detail_credential or self.private_api_secret
        if not credential:
            return {}
        return {INTERNAL_TOKEN_HEADER: credential}

    def media_internal_base_url(self) -> str | None:
        """Return the public-edge base for media internal callback routes.

        Media internal worker callbacks live at ``/media/v1/internal/*`` behind
        the ``media_public_prefix`` segment. A hardened public router must exclude
        that prefix (plan 11.1), so probing this URL from the public entrypoint
        must return a proxy-layer 404. Returns ``None`` when no public entrypoint
        is configured, so exposure probes can skip instead of guessing a URL.
        """
        if self.public_base_url is None:
            return None
        return f"{self.public_base_url}/{self.media_public_prefix}/v1/internal"

    def metrics_public_url(self, prefix: str) -> str | None:
        """Return ``<public-base>/<prefix>/metrics`` on the public entrypoint.

        Every service mounts its Prometheus scrape endpoint at
        ``{API_PREFIX}/metrics``. Its public router must exclude that path
        (red-team ``R6``), so this URL must answer a proxy-layer 404. ``None``
        when no public entrypoint is configured, so the probe skips.
        """
        if self.public_base_url is None:
            return None
        return f"{self.public_base_url}/{prefix.strip('/')}/metrics"

    def media_internal_headers(self) -> dict[str, str]:
        """Return the worker bearer header for media internal callbacks.

        Emits ``Authorization: Bearer <token>`` when
        ``LIVE_TEST_MEDIA_INTERNAL_TOKEN`` (the ``MEDIA_INTERNAL_SERVICE_TOKEN``
        the worker presents) is configured, so an exposure probe can prove that
        even a *valid* worker token is still blocked at the public edge. Empty
        when unset, keeping the probe unauthenticated.
        """
        if not self.media_internal_token:
            return {}
        return {"Authorization": f"Bearer {self.media_internal_token}"}

    def api_key_verify_headers(self) -> dict[str, str]:
        """Return the ``X-API-Key`` header for the Redis-degraded verify probe.

        Emits ``X-API-Key: <key>`` when ``LIVE_TEST_API_KEY`` (a known-valid
        plaintext API key) is configured, so the degraded-mode suite can prove
        that a *valid* key is still refused when Redis rate limiting is
        unavailable in strict posture. The key is supplied out of band because
        during a Redis outage a stateful stack may be unable to mint a fresh key
        via login. Empty when unset, so the probe skips instead of guessing.
        """
        if not self.api_key:
            return {}
        return {"X-API-Key": self.api_key}

    def expect_api_key_fail_closed(self) -> bool:
        """Whether the target stack is declared to enforce strict API-key limiting.

        Set ``LIVE_TEST_API_KEY_STRICT_RATE_LIMIT=true`` when the stack runs in
        production/strict posture (``ENVIRONMENT=production``,
        ``STRICT_PRODUCTION_MODE``, ``AUTH_STRICT_MODE``, or an explicit
        ``API_KEY_STRICT_RATE_LIMIT``). In that posture a valid API key must be
        refused (503) rather than silently accepted without rate limiting when
        Redis is down (plan 11.3). Non-strict development stacks may fail open,
        so the degraded assertion only runs when this is opted in.
        """
        return self.api_key_strict_rate_limit

    def ai_public_base_url(self) -> str | None:
        """Return the AI gateway's base on the public entrypoint.

        The public router mounts the gateway under ``ai_public_prefix``
        (default ``ai``) of ``LIVE_TEST_PUBLIC_BASE``. ``None`` when no public
        entrypoint is configured, so ingress probes skip instead of guessing.
        """
        if self.public_base_url is None:
            return None
        return f"{self.public_base_url}/{self.ai_public_prefix}"

    def ai_service_client_headers(self) -> dict[str, str]:
        """Return the suite's service-client headers for the AI gateway.

        ``X-Internal-Client`` names ``LIVE_TEST_AI_CLIENT_ID`` (the stacks
        register ``security-tests``) and ``X-Internal-Token`` carries its
        plaintext secret. Empty when no secret is configured.
        """
        if not self.ai_client_secret:
            return {}
        return {
            INTERNAL_CLIENT_HEADER: self.ai_client_id,
            INTERNAL_TOKEN_HEADER: self.ai_client_secret,
        }

    def ai_health_detail_headers(self) -> dict[str, str]:
        """Return the header that unlocks the gateway's ``/health`` detail."""
        if not self.ai_health_detail_credential:
            return {}
        return {INTERNAL_TOKEN_HEADER: self.ai_health_detail_credential}

    def ai_metrics_headers(self) -> dict[str, str]:
        """Return the bearer header the gateway's metrics scrape guard accepts."""
        if not self.ai_metrics_credential:
            return {}
        return {"Authorization": f"Bearer {self.ai_metrics_credential}"}

    def ai_stub_gateway_url(self) -> str | None:
        """Return the stub provider's ``base_url`` as the gateway reaches it.

        ``LIVE_TEST_AI_STUB_PROVIDER_URL`` when the gateway's view differs
        from the suite's (another network name), else ``LIVE_TEST_AI_STUB_BASE``.
        """
        return self.ai_stub_provider_url or self.ai_stub_base_url

    def ai_stub_control_headers(self) -> dict[str, str]:
        """Return the stub provider's control header, when a token is set."""
        if not self.ai_stub_control_token:
            return {}
        return {STUB_CONTROL_HEADER: self.ai_stub_control_token}

    def legacy_internal_headers(self) -> dict[str, str]:
        """Return the legacy ``X-Internal-Token``-only private-API headers.

        Always omits ``X-Internal-Client`` so negative/legacy-detection probes
        can assert that a per-consumer issuer rejects the retired shared-secret
        shape. Empty when no secret is configured.
        """
        if not self.private_api_secret:
            return {}
        return {INTERNAL_TOKEN_HEADER: self.private_api_secret}


def _strip_url(url: str | None) -> str | None:
    return url.rstrip("/") if url else None


_CONFIG = LiveTestConfig.from_env()
install_live_tls_defaults(_CONFIG)


def configure(**kwargs: object) -> LiveTestConfig:
    """Update the module-level live-test configuration."""
    global _CONFIG
    current = _CONFIG
    # Annotated: mypy 2.5 infers dict[str, object] for this union, which
    # cannot be unpacked into the typed LiveTestConfig fields.
    data: dict[str, Any] = current.__dict__ | kwargs
    if isinstance(data.get("repo_root"), str):
        data["repo_root"] = Path(str(data["repo_root"])).resolve()
    if isinstance(data.get("deployment_root"), str):
        data["deployment_root"] = Path(str(data["deployment_root"])).resolve()
    if isinstance(data.get("ai_issuer_seed_file"), str):
        data["ai_issuer_seed_file"] = Path(str(data["ai_issuer_seed_file"])).resolve()
    if isinstance(data.get("service_base_urls"), Mapping):
        data["service_base_urls"] = dict(data["service_base_urls"])
    if isinstance(data.get("cross_service_endpoints"), Mapping):
        data["cross_service_endpoints"] = dict(data["cross_service_endpoints"])
    _CONFIG = LiveTestConfig(**data).normalized()
    install_live_tls_defaults(_CONFIG)
    return _CONFIG


def load_env_file(path: str | Path, *, override: bool = False) -> dict[str, str]:
    """Load KEY=VALUE pairs from an env file into ``os.environ``."""
    env_path = Path(path)
    loaded: dict[str, str] = {}
    if not env_path.exists():
        return loaded
    for line in env_path.read_text(encoding="utf-8").splitlines():
        stripped = line.strip()
        if not stripped or stripped.startswith("#") or "=" not in stripped:
            continue
        name, value = stripped.split("=", 1)
        name = name.strip()
        value = value.strip().strip("'\"")
        if not name:
            continue
        loaded[name] = value
        if override or name not in os.environ:
            os.environ[name] = value
    return loaded


def configure_from_env(
    env_file: str | Path | None = None,
    *,
    override_env_file: bool = False,
    **defaults: Any,
) -> LiveTestConfig:
    """Load an optional env file and configure live tests from env plus defaults."""
    env_path = Path.cwd() / ".env" if env_file is None else Path(env_file)
    load_env_file(env_path, override=override_env_file)

    config = LiveTestConfig.from_env()
    data: dict[str, Any] = {}
    for field_name, default in defaults.items():
        env_names = _FIELD_ENV_NAMES.get(field_name, ())
        if not any(name in os.environ for name in env_names):
            data[field_name] = default

    return configure(**(config.__dict__ | data))


def get_config() -> LiveTestConfig:
    """Return the active live-test configuration."""
    return _CONFIG
