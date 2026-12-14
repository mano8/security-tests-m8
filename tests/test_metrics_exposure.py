"""Behaviour of the per-prefix metrics exposure check (red-team R6b).

``MetricsAPISuite.test_f2_01`` must pass only on a 404 the edge produced
(Traefik's bare body or a frontend catch-all's HTML) and fail when a public
router forwards ``/<prefix>/metrics`` to the service, even when the service
itself answers 404 (``METRICS_ENABLED=false``). The suite is
imported inside each test so no live URL is resolved at collection.
"""

from __future__ import annotations

from collections.abc import Callable, Iterator

import pytest
import requests

from security_tests_m8 import _availability, configure

_PUBLIC = "https://edge:4430"
_PROXY_404 = (404, b"404 page not found\n")
_CATCH_ALL_404 = (404, b"<!doctype html><title>404: Not Found</title>")
_APP_404 = (404, b'{"detail":"Not Found"}')
_METRICS_BODY = (200, b"# HELP reparto_http_requests_total Total requests\n")


def _response(status: int, body: bytes) -> requests.Response:
    response = requests.Response()
    response.status_code = status
    response._content = body
    return response


def _route(
    monkeypatch: pytest.MonkeyPatch,
    table: dict[str, tuple[int, bytes]],
    seen_guard: list[bool] | None = None,
) -> None:
    def fake_get(url: str, **_: object) -> requests.Response:
        if seen_guard is not None:
            seen_guard.append(_availability.guard_active())
        prefix, _sep, leaf = url.rpartition("/")
        if leaf.startswith("m8-route-probe-"):
            return _response(*table[f"{prefix}/<control>"])
        return _response(*table[url])

    monkeypatch.setattr(requests, "get", fake_get)


@pytest.fixture
def run_f2_01() -> Iterator[Callable[[str], None]]:
    from security_tests_m8.suites.universal import MetricsAPISuite

    configure(public_base_url=_PUBLIC)

    def run(prefix: str) -> None:
        MetricsAPISuite().test_f2_01_metrics_blocked_by_traefik(prefix)

    yield run
    configure(public_base_url="https://localhost:4430")


@pytest.mark.parametrize("edge_404", [_PROXY_404, _CATCH_ALL_404])
def test_passes_on_an_edge_404_with_the_guard_disarmed(
    monkeypatch: pytest.MonkeyPatch,
    run_f2_01: Callable[[str], None],
    edge_404: tuple[int, bytes],
) -> None:
    seen_guard: list[bool] = []
    _route(
        monkeypatch,
        {
            f"{_PUBLIC}/reparto/<control>": _APP_404,
            f"{_PUBLIC}/reparto/metrics": edge_404,
        },
        seen_guard,
    )
    _availability.set_guard_active(True)
    try:
        run_f2_01("reparto")
    finally:
        _availability.set_guard_active(False)

    assert seen_guard == [False, False]


@pytest.mark.parametrize(
    "answer", [_APP_404, _METRICS_BODY, (401, b'{"detail":"Unauthorized"}')]
)
def test_fails_when_the_router_forwards_metrics(
    monkeypatch: pytest.MonkeyPatch,
    run_f2_01: Callable[[str], None],
    answer: tuple[int, bytes],
) -> None:
    _route(
        monkeypatch,
        {
            f"{_PUBLIC}/reparto/<control>": _APP_404,
            f"{_PUBLIC}/reparto/metrics": answer,
        },
    )

    with pytest.raises(AssertionError, match="/reparto/metrics is publicly routed"):
        run_f2_01("reparto")


@pytest.mark.parametrize("edge_404", [_PROXY_404, _CATCH_ALL_404])
def test_skips_a_prefix_the_public_router_does_not_serve(
    monkeypatch: pytest.MonkeyPatch,
    run_f2_01: Callable[[str], None],
    edge_404: tuple[int, bytes],
) -> None:
    _route(monkeypatch, {f"{_PUBLIC}/prompt/<control>": edge_404})

    with pytest.raises(pytest.skip.Exception, match="not routed"):
        run_f2_01("prompt")


def test_skips_when_the_edge_is_unreachable(
    monkeypatch: pytest.MonkeyPatch, run_f2_01: Callable[[str], None]
) -> None:
    def refuse(url: str, **_: object) -> requests.Response:
        raise requests.exceptions.SSLError("handshake refused")

    monkeypatch.setattr(requests, "get", refuse)

    with pytest.raises(pytest.skip.Exception, match="unreachable"):
        run_f2_01("user")


def test_skips_without_a_public_entrypoint(
    run_f2_01: Callable[[str], None],
) -> None:
    configure(public_base_url=None)

    with pytest.raises(pytest.skip.Exception, match="LIVE_TEST_PUBLIC_BASE"):
        run_f2_01("user")


def test_parametrises_one_case_per_configured_prefix() -> None:
    from security_tests_m8.suites.universal import MetricsAPISuite

    class FakeMetafunc:
        fixturenames = ["metrics_prefix"]
        calls: list[tuple[object, ...]] = []

        def parametrize(self, *args: object, **kwargs: object) -> None:
            self.calls.append((*args, kwargs["ids"]))

    configure(metrics_public_prefixes=["user", "reparto"])
    try:
        metafunc = FakeMetafunc()
        MetricsAPISuite().pytest_generate_tests(metafunc)  # type: ignore[arg-type]
    finally:
        configure(metrics_public_prefixes=["user", "media", "prompt", "reparto", "ai"])

    assert metafunc.calls == [
        ("metrics_prefix", ("user", "reparto"), ["user", "reparto"])
    ]
