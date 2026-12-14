import os
from pathlib import Path

import pytest

from security_tests_m8 import (
    LiveTestConfig,
    configure,
    configure_from_env,
    get_config,
    load_env_file,
)
from security_tests_m8._config import (
    INTERNAL_CLIENT_HEADER,
    INTERNAL_TOKEN_HEADER,
)

_PLACEHOLDER = "pw"
_OPT_IN_PRIVATE_VALUE = "private"
_OPT_IN_REFRESH_VALUE = "refresh"


def test_single_service_base_normalized_and_resolved() -> None:
    config = LiveTestConfig(
        auth_base_url="http://auth/",
        admin_email="admin@example.com",
        admin_password=_PLACEHOLDER,
        service_base_url="http://svc/",
    ).normalized()

    assert config.auth_base_url == "http://auth"
    assert config.auth_health_url is None
    assert config.resolve_service_base_url() == "http://svc"
    assert config.service_base_urls["default"] == "http://svc"


def test_auth_health_url_normalized() -> None:
    config = LiveTestConfig(
        auth_base_url="http://auth/",
        auth_health_url="http://auth-internal/health/",
    ).normalized()

    assert config.auth_health_url == "http://auth-internal/health"


def test_internal_auth_base_url_normalized_when_set() -> None:
    config = LiveTestConfig(
        auth_base_url="https://edge/user/",
        internal_auth_base_url="http://localhost:9000/user/",
    ).normalized()

    assert config.internal_auth_base_url == "http://localhost:9000/user"


def test_internal_auth_base_url_stays_none_when_unset() -> None:
    config = LiveTestConfig(auth_base_url="https://edge/user").normalized()

    assert config.internal_auth_base_url is None


def test_private_api_base_url_prefers_internal_entrypoint() -> None:
    config = LiveTestConfig(
        auth_base_url="https://edge/user",
        internal_auth_base_url="http://localhost:9000/user",
    )

    assert config.private_api_base_url() == "http://localhost:9000/user"


def test_private_api_base_url_falls_back_to_auth_base() -> None:
    config = LiveTestConfig(auth_base_url="http://localhost:9000/user")

    assert config.private_api_base_url() == "http://localhost:9000/user"


def test_named_service_resolution_prefers_requested_service() -> None:
    config = LiveTestConfig(
        service_base_urls={"catalog": "http://catalog/", "orders": "http://orders"},
        default_service="catalog",
    ).normalized()

    assert config.resolve_service_base_url("orders") == "http://orders"
    assert config.resolve_service_base_url() == "http://catalog"


def test_unknown_service_raises_clear_error() -> None:
    config = LiveTestConfig(service_base_urls={"catalog": "http://catalog"})

    with pytest.raises(LookupError, match="Known services: catalog"):
        config.resolve_service_base_url("orders")


def test_configure_updates_singleton(tmp_path: Path) -> None:
    configure(
        auth_base_url="http://auth/",
        admin_email="admin@example.com",
        admin_password=_PLACEHOLDER,
        service_base_url="http://svc/",
        repo_root=tmp_path,
    )

    config = get_config()
    assert config.auth_base_url == "http://auth"
    assert config.auth_health_url is None
    assert config.repo_root == tmp_path.resolve()
    assert config.resolve_service_base_url() == "http://svc"


def test_from_env_parses_all_overrides(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    monkeypatch.setenv("LIVE_TEST_AUTH_BASE", "http://auth/")
    monkeypatch.setenv("LIVE_TEST_INTERNAL_AUTH_BASE", "http://localhost:9000/user/")
    monkeypatch.setenv("LIVE_TEST_AUTH_HEALTH_URL", "http://auth-internal/health/")
    monkeypatch.setenv("LIVE_TEST_ADMIN_EMAIL", "ops@example.com")
    monkeypatch.setenv("LIVE_TEST_ADMIN_PASSWORD", _PLACEHOLDER)
    monkeypatch.setenv("LIVE_TEST_SVC_BASE", "http://default/")
    monkeypatch.setenv("LIVE_TEST_SVC_BASES", '{"catalog": "http://catalog/"}')
    monkeypatch.setenv("LIVE_TEST_DEFAULT_SVC", "catalog")
    monkeypatch.setenv("LIVE_TEST_TIMEOUT", "3")
    monkeypatch.setenv("LIVE_TEST_REPO_ROOT", str(tmp_path))
    monkeypatch.setenv("LIVE_TEST_DEPLOYMENT_ROOT", str(tmp_path / "deploy"))
    monkeypatch.setenv("LIVE_TEST_PUBLIC_BASE", "https://public/")
    monkeypatch.setenv("LIVE_TEST_PUBLIC_TLS_VERIFY", "false")
    monkeypatch.setenv("LIVE_TEST_PRIVATE_API_SECRET", _OPT_IN_PRIVATE_VALUE)
    monkeypatch.setenv("LIVE_TEST_PRIVATE_API_CLIENT_ID", "media-service")
    monkeypatch.setenv("LIVE_TEST_HEALTH_DETAIL_CREDENTIAL", "health-detail")
    monkeypatch.setenv("LIVE_TEST_REFRESH_SECRET_KEY", _OPT_IN_REFRESH_VALUE)
    monkeypatch.setenv("LIVE_TEST_MEDIA_PUBLIC_PREFIX", "/media/")
    monkeypatch.setenv("LIVE_TEST_MEDIA_INTERNAL_TOKEN", "worker-token")
    monkeypatch.setenv("LIVE_TEST_API_KEY", "ak_live_probe")
    monkeypatch.setenv("LIVE_TEST_API_KEY_STRICT_RATE_LIMIT", "true")

    config = LiveTestConfig.from_env()

    assert config.auth_base_url == "http://auth"
    assert config.internal_auth_base_url == "http://localhost:9000/user"
    assert config.auth_health_url == "http://auth-internal/health"
    assert config.admin_email == "ops@example.com"
    assert config.admin_password == _PLACEHOLDER
    assert config.timeout == 3
    assert config.repo_root == tmp_path.resolve()
    assert config.deployment_root == (tmp_path / "deploy").resolve()
    assert config.public_base_url == "https://public"
    assert config.public_tls_verify is False
    assert config.private_api_secret == _OPT_IN_PRIVATE_VALUE
    assert config.private_api_client_id == "media-service"
    assert config.health_detail_credential == "health-detail"
    assert config.refresh_secret_key == _OPT_IN_REFRESH_VALUE
    assert config.media_public_prefix == "media"
    assert config.media_internal_token == "worker-token"
    assert config.api_key == "ak_live_probe"
    assert config.api_key_strict_rate_limit is True
    assert config.resolve_service_base_url() == "http://catalog"


def test_media_public_prefix_defaults_to_media() -> None:
    config = LiveTestConfig()

    assert config.media_public_prefix == "media"
    assert config.media_internal_token is None


def test_media_internal_base_url_none_without_public_base() -> None:
    config = LiveTestConfig(public_base_url=None)

    assert config.media_internal_base_url() is None


def test_media_internal_base_url_built_from_public_base_and_prefix() -> None:
    config = LiveTestConfig(
        public_base_url="https://edge:4430/",
        media_public_prefix="/media/",
    ).normalized()

    assert config.public_base_url == "https://edge:4430"
    assert config.media_public_prefix == "media"
    assert config.media_internal_base_url() == "https://edge:4430/media/v1/internal"


def test_media_internal_headers_empty_without_token() -> None:
    config = LiveTestConfig()

    assert config.media_internal_headers() == {}


def test_media_internal_headers_carry_worker_bearer() -> None:
    config = LiveTestConfig(media_internal_token="worker-token")

    assert config.media_internal_headers() == {"Authorization": "Bearer worker-token"}


def test_metrics_public_prefixes_default_to_every_service() -> None:
    config = LiveTestConfig()

    assert config.metrics_public_prefixes == (
        "user",
        "media",
        "prompt",
        "reparto",
        "ai",
    )


def test_metrics_public_prefixes_read_from_env(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("LIVE_TEST_METRICS_PUBLIC_PREFIXES", " /user/, reparto,,user ")

    config = LiveTestConfig.from_env()

    assert config.metrics_public_prefixes == ("user", "reparto")


def test_metrics_public_prefixes_env_unset_keeps_default(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.delenv("LIVE_TEST_METRICS_PUBLIC_PREFIXES", raising=False)

    config = LiveTestConfig.from_env()

    assert config.metrics_public_prefixes == LiveTestConfig().metrics_public_prefixes


def test_configure_accepts_a_metrics_prefix_list() -> None:
    config = configure(metrics_public_prefixes=["/reparto/"])

    try:
        assert config.metrics_public_prefixes == ("reparto",)
    finally:
        configure(metrics_public_prefixes=LiveTestConfig().metrics_public_prefixes)


def test_metrics_public_url_none_without_public_base() -> None:
    config = LiveTestConfig(public_base_url=None)

    assert config.metrics_public_url("reparto") is None


def test_metrics_public_url_built_from_public_base_and_prefix() -> None:
    config = LiveTestConfig(public_base_url="https://edge:4430/").normalized()

    assert config.metrics_public_url("/reparto/") == (
        "https://edge:4430/reparto/metrics"
    )


def test_api_key_defaults_are_opt_out() -> None:
    config = LiveTestConfig()

    assert config.api_key is None
    assert config.api_key_strict_rate_limit is False
    assert config.api_key_verify_headers() == {}
    assert config.expect_api_key_fail_closed() is False


def test_api_key_verify_headers_carry_key() -> None:
    config = LiveTestConfig(api_key="ak_live_probe")

    assert config.api_key_verify_headers() == {"X-API-Key": "ak_live_probe"}


def test_expect_api_key_fail_closed_reflects_flag() -> None:
    config = LiveTestConfig(api_key_strict_rate_limit=True)

    assert config.expect_api_key_fail_closed() is True


def test_internal_headers_empty_without_secret() -> None:
    config = LiveTestConfig()

    assert config.internal_headers() == {}
    assert config.legacy_internal_headers() == {}


def test_internal_headers_token_only_without_client_id() -> None:
    config = LiveTestConfig(private_api_secret=_OPT_IN_PRIVATE_VALUE)

    assert config.internal_headers() == {INTERNAL_TOKEN_HEADER: _OPT_IN_PRIVATE_VALUE}


def test_internal_headers_include_client_for_per_consumer_model() -> None:
    config = LiveTestConfig(
        private_api_secret=_OPT_IN_PRIVATE_VALUE,
        private_api_client_id="media-service",
    )

    assert config.internal_headers() == {
        INTERNAL_TOKEN_HEADER: _OPT_IN_PRIVATE_VALUE,
        INTERNAL_CLIENT_HEADER: "media-service",
    }


def test_legacy_internal_headers_omit_client_even_when_configured() -> None:
    config = LiveTestConfig(
        private_api_secret=_OPT_IN_PRIVATE_VALUE,
        private_api_client_id="media-service",
    )

    assert config.legacy_internal_headers() == {
        INTERNAL_TOKEN_HEADER: _OPT_IN_PRIVATE_VALUE
    }


def test_health_detail_headers_empty_without_any_credential() -> None:
    config = LiveTestConfig()

    assert config.health_detail_headers() == {}


def test_health_detail_headers_fall_back_to_private_api_secret() -> None:
    config = LiveTestConfig(private_api_secret=_OPT_IN_PRIVATE_VALUE)

    assert config.health_detail_headers() == {
        INTERNAL_TOKEN_HEADER: _OPT_IN_PRIVATE_VALUE
    }


def test_health_detail_headers_prefer_dedicated_credential() -> None:
    config = LiveTestConfig(
        private_api_secret=_OPT_IN_PRIVATE_VALUE,
        health_detail_credential="health-detail",
    )

    assert config.health_detail_headers() == {INTERNAL_TOKEN_HEADER: "health-detail"}
    assert INTERNAL_CLIENT_HEADER not in config.health_detail_headers()


def test_from_env_parses_boolean_override(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("LIVE_TEST_FAIL_FAST_PREFLIGHT", "true")

    config = LiveTestConfig.from_env()

    assert config.fail_fast_preflight is True


def test_from_env_accepts_tls_verify_bundle_path(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    bundle = tmp_path / "local.crt"
    monkeypatch.setenv("LIVE_TEST_PUBLIC_TLS_VERIFY", str(bundle))

    config = LiveTestConfig.from_env()

    assert config.public_tls_verify == str(bundle)


def test_from_env_accepts_tls_verify_true(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("LIVE_TEST_PUBLIC_TLS_VERIFY", "true")

    config = LiveTestConfig.from_env()

    assert config.public_tls_verify is True


def test_env_service_bases_requires_json_object(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("LIVE_TEST_SVC_BASES", '["not", "object"]')

    with pytest.raises(ValueError, match="JSON object"):
        LiveTestConfig.from_env()


def test_from_env_parses_protected_endpoint_map(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv(
        "LIVE_TEST_PROTECTED_ENDPOINTS",
        '{"fastapi": ["/category/", 123]}',
    )

    config = LiveTestConfig.from_env()

    assert config.protected_endpoints == {"fastapi": ["/category/", "123"]}


def test_env_endpoint_map_requires_json_object(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("LIVE_TEST_PROTECTED_ENDPOINTS", '["not", "object"]')

    with pytest.raises(ValueError, match="JSON object"):
        LiveTestConfig.from_env()


def test_env_endpoint_map_values_must_be_arrays(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("LIVE_TEST_PROTECTED_ENDPOINTS", '{"fastapi": "/category/"}')

    with pytest.raises(ValueError, match="values must be arrays"):
        LiveTestConfig.from_env()


def test_unconfigured_service_resolution_fails() -> None:
    config = LiveTestConfig()

    with pytest.raises(LookupError, match="No service URL configured"):
        config.resolve_service_base_url()


def test_raw_service_base_url_fallback_without_normalization() -> None:
    config = LiveTestConfig(service_base_url="http://svc")

    assert config.resolve_service_base_url() == "http://svc"


def test_configure_accepts_repo_root_string(tmp_path: Path) -> None:
    config = configure(
        repo_root=str(tmp_path), deployment_root=str(tmp_path / "deploy")
    )

    assert config.repo_root == tmp_path.resolve()
    assert config.deployment_root == (tmp_path / "deploy").resolve()


def test_load_env_file_missing_path_returns_empty(tmp_path: Path) -> None:
    assert load_env_file(tmp_path / "missing.env") == {}


def test_load_env_file_preserves_existing_env(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    env_file = tmp_path / ".env"
    env_file.write_text("LIVE_TEST_ADMIN_EMAIL=file@example.com\n", encoding="utf-8")
    monkeypatch.setenv("LIVE_TEST_ADMIN_EMAIL", "shell@example.com")

    loaded = load_env_file(env_file)

    assert loaded == {"LIVE_TEST_ADMIN_EMAIL": "file@example.com"}
    assert os.environ["LIVE_TEST_ADMIN_EMAIL"] == "shell@example.com"


def test_load_env_file_skips_invalid_lines(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    env_file = tmp_path / ".env"
    env_file.write_text(
        "\n# comment\nNO_EQUALS\n =bad\nLIVE_TEST_TIMEOUT='12'\n",
        encoding="utf-8",
    )
    monkeypatch.delenv("LIVE_TEST_TIMEOUT", raising=False)

    loaded = load_env_file(env_file)

    assert loaded == {"LIVE_TEST_TIMEOUT": "12"}
    assert os.environ["LIVE_TEST_TIMEOUT"] == "12"


def test_configure_from_env_applies_defaults_when_env_missing(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    monkeypatch.delenv("LIVE_TEST_ADMIN_EMAIL", raising=False)
    monkeypatch.delenv("LIVE_TEST_FAIL_FAST_PREFLIGHT", raising=False)
    monkeypatch.delenv("LIVE_TEST_PROTECTED_ENDPOINTS", raising=False)
    env_file = tmp_path / ".env"
    env_file.write_text("LIVE_TEST_ADMIN_EMAIL=tester@example.com\n", encoding="utf-8")

    config = configure_from_env(
        env_file,
        fail_fast_preflight=True,
        protected_endpoints={"fastapi": ["/category/"]},
    )

    assert config.admin_email == "tester@example.com"
    assert config.fail_fast_preflight is True
    assert config.protected_endpoints == {"fastapi": ["/category/"]}


def test_configure_from_env_loads_dotenv_from_current_directory(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    monkeypatch.delenv("LIVE_TEST_ADMIN_EMAIL", raising=False)
    monkeypatch.chdir(tmp_path)
    (tmp_path / ".env").write_text(
        "LIVE_TEST_ADMIN_EMAIL=cwd@example.com\n", encoding="utf-8"
    )

    config = configure_from_env()

    assert config.admin_email == "cwd@example.com"


def test_from_env_parses_cross_service_endpoint_map(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv(
        "LIVE_TEST_CROSS_SERVICE_ENDPOINTS",
        '{"reparto": "/schools/", "media": "/category/"}',
    )

    config = LiveTestConfig.from_env()

    assert config.cross_service_endpoints == {
        "reparto": "/schools/",
        "media": "/category/",
    }


def test_env_cross_service_endpoints_requires_json_object(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("LIVE_TEST_CROSS_SERVICE_ENDPOINTS", '["not", "object"]')

    with pytest.raises(ValueError, match="JSON object"):
        LiveTestConfig.from_env()


def test_service_names_lists_default_service_first() -> None:
    config = LiveTestConfig(
        service_base_urls={
            "media": "http://svc/media",
            "reparto": "http://svc/reparto",
        },
        default_service="reparto",
    ).normalized()

    assert config.service_names() == ["reparto", "media"]


def test_service_names_without_default_keeps_declaration_order() -> None:
    config = LiveTestConfig(
        service_base_urls={
            "media": "http://svc/media",
            "reparto": "http://svc/reparto",
        },
    ).normalized()

    assert config.service_names() == ["media", "reparto"]


def test_cross_service_targets_use_first_protected_endpoint() -> None:
    config = LiveTestConfig(
        service_base_urls={
            "reparto": "http://svc/reparto/",
            "media": "http://svc/media",
        },
        default_service="reparto",
        protected_endpoints={
            "reparto": ["/schools/", "/departments/"],
            "media": ["/category/"],
        },
    ).normalized()

    assert config.cross_service_probe_targets() == [
        ("reparto", "http://svc/reparto/schools/"),
        ("media", "http://svc/media/category/"),
    ]


def test_cross_service_endpoint_override_wins_over_protected_endpoints() -> None:
    config = LiveTestConfig(
        service_base_url="http://svc/reparto",
        default_service="default",
        protected_endpoints={"default": ["/schools/"]},
        cross_service_endpoints={"default": "academic-years/"},
    ).normalized()

    assert config.resolve_cross_service_endpoint("default") == "academic-years/"
    assert config.cross_service_probe_targets() == [
        ("default", "http://svc/reparto/academic-years/")
    ]


def test_cross_service_targets_skip_services_without_endpoint() -> None:
    config = LiveTestConfig(
        service_base_urls={
            "reparto": "http://svc/reparto",
            "media": "http://svc/media",
        },
        default_service="reparto",
        protected_endpoints={"media": ["", "/category/"]},
    ).normalized()

    assert config.resolve_cross_service_endpoint("reparto") is None
    assert config.cross_service_probe_targets() == [
        ("media", "http://svc/media/category/")
    ]


def test_cross_service_targets_empty_without_configuration() -> None:
    assert LiveTestConfig().normalized().cross_service_probe_targets() == []


def test_configure_copies_cross_service_endpoint_mapping() -> None:
    source = {"media": "/category/"}

    config = configure(cross_service_endpoints=source)

    assert config.cross_service_endpoints == source
    assert config.cross_service_endpoints is not source


_AI_ENV = {
    "LIVE_TEST_AI_BASE": "http://ai_gateway:8000/ai/",
    "LIVE_TEST_AI_PUBLIC_PREFIX": "/gw/",
    "LIVE_TEST_AI_CLIENT_ID": "suite-client",
    "LIVE_TEST_AI_CLIENT_SECRET": "client-value",
    "LIVE_TEST_AI_HEALTH_DETAIL_CREDENTIAL": "detail-value",
    "LIVE_TEST_AI_METRICS_CREDENTIAL": "scrape-value",
    "LIVE_TEST_AI_PRODUCTION": "false",
    "LIVE_TEST_AI_STUB_BASE": "http://ollama:11434/",
    "LIVE_TEST_AI_STUB_PROVIDER_URL": "http://stub:11434/",
    "LIVE_TEST_AI_STUB_CONTROL_TOKEN": "control-value",
    "LIVE_TEST_AI_COMPOSE_PROJECT": "ai-gateway-encrypted-db-m8",
    "LIVE_TEST_AI_DB_SERVICE": "db",
    "LIVE_TEST_AI_DB_NAME": "gateway_db",
    "LIVE_TEST_AI_AUTH_DB_NAME": "issuer_db",
    "LIVE_TEST_CONTAINER_ENGINE": "podman",
    "LIVE_TEST_AI_TENANT_DAILY_BUDGET_UNITS": "100000",
    "LIVE_TEST_AI_MAX_INFLIGHT_PER_CLIENT": "16",
    "LIVE_TEST_AI_VAULT_OPERATOR_SERVICE": "vault-ops",
    "LIVE_TEST_AI_VAULT_INIT_FILE": "/bootstrap/init.json",
}


def test_from_env_parses_the_ai_gateway_target(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    for name, value in _AI_ENV.items():
        monkeypatch.setenv(name, value)
    monkeypatch.setenv("LIVE_TEST_AI_ISSUER_SEED_FILE", str(tmp_path / "seed"))

    config = LiveTestConfig.from_env()

    assert config.ai_base_url == "http://ai_gateway:8000/ai"
    assert config.ai_public_prefix == "gw"
    assert config.ai_client_id == "suite-client"
    assert config.ai_issuer_seed_file == (tmp_path / "seed").resolve()
    assert config.ai_production is False
    assert config.ai_stub_base_url == "http://ollama:11434"
    assert config.ai_stub_gateway_url() == "http://stub:11434"
    assert config.ai_compose_project == "ai-gateway-encrypted-db-m8"
    assert (config.ai_db_service, config.ai_db_name, config.ai_auth_db_name) == (
        "db",
        "gateway_db",
        "issuer_db",
    )
    assert config.container_engine == "podman"
    assert config.ai_tenant_daily_budget_units == 100000
    assert config.ai_max_inflight_per_client == 16
    assert config.ai_vault_operator_service == "vault-ops"
    assert config.ai_vault_init_file == "/bootstrap/init.json"


def test_ai_gateway_target_defaults(monkeypatch: pytest.MonkeyPatch) -> None:
    for name in (*_AI_ENV, "LIVE_TEST_AI_ISSUER_SEED_FILE"):
        monkeypatch.delenv(name, raising=False)

    config = LiveTestConfig.from_env()

    assert config.ai_base_url is None
    assert config.ai_public_prefix == "ai"
    assert config.ai_client_id == "security-tests"
    assert config.ai_issuer_seed_file is None
    assert config.ai_production is True
    assert config.ai_stub_gateway_url() is None
    assert config.container_engine == "docker"
    assert config.ai_tenant_daily_budget_units is None
    assert config.ai_vault_operator_service == "vault-init"
    assert config.ai_vault_init_file == "/vault/bootstrap/init.json"
    assert config.ai_service_client_headers() == {}
    assert config.ai_health_detail_headers() == {}
    assert config.ai_metrics_headers() == {}
    assert config.ai_stub_control_headers() == {}


def test_ai_gateway_header_helpers() -> None:
    config = LiveTestConfig(
        ai_client_id="suite-client",
        ai_client_secret="client-value",
        ai_health_detail_credential="detail-value",
        ai_metrics_credential="scrape-value",
        ai_stub_control_token="control-value",
    )

    assert config.ai_service_client_headers() == {
        INTERNAL_CLIENT_HEADER: "suite-client",
        INTERNAL_TOKEN_HEADER: "client-value",
    }
    assert config.ai_health_detail_headers() == {INTERNAL_TOKEN_HEADER: "detail-value"}
    assert config.ai_metrics_headers() == {"Authorization": "Bearer scrape-value"}
    assert config.ai_stub_control_headers() == {"X-Stub-Control": "control-value"}


def test_ai_public_base_follows_the_public_entrypoint() -> None:
    edge = LiveTestConfig(public_base_url="https://edge:4431/", ai_public_prefix="/ai/")
    none = LiveTestConfig(public_base_url=None)

    assert edge.normalized().ai_public_base_url() == "https://edge:4431/ai"
    assert none.ai_public_base_url() is None


def test_ai_stub_gateway_url_prefers_the_provider_view() -> None:
    same = LiveTestConfig(ai_stub_base_url="http://ollama:11434")
    other = LiveTestConfig(
        ai_stub_base_url="http://127.0.0.1:11434",
        ai_stub_provider_url="http://ollama:11434",
    )

    assert same.ai_stub_gateway_url() == "http://ollama:11434"
    assert other.ai_stub_gateway_url() == "http://ollama:11434"


def test_configure_resolves_a_string_seed_path(tmp_path: Path) -> None:
    config = configure(ai_issuer_seed_file=str(tmp_path / "seed"))

    try:
        assert config.ai_issuer_seed_file == (tmp_path / "seed").resolve()
    finally:
        configure(ai_issuer_seed_file=None)


def test_configure_from_env_keeps_ai_defaults_unless_set(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.delenv("LIVE_TEST_AI_BASE", raising=False)
    env_file = tmp_path / "live.env"
    env_file.write_text("LIVE_TEST_AI_BASE=http://gw/ai\n", encoding="utf-8")

    try:
        config = configure_from_env(env_file, ai_client_id="default-client")
        assert config.ai_base_url == "http://gw/ai"
        assert config.ai_client_id == "default-client"
    finally:
        monkeypatch.delenv("LIVE_TEST_AI_BASE", raising=False)
        configure(ai_base_url=None, ai_client_id="security-tests")
