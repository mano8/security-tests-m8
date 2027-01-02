# Changelog

## Unreleased

Run live against `fa-ui-m8` `dev_ui_m8` (`fa-auth-m8` 2.4.0, fresh database,
`main` `b5fcbdf`): 129 passed, 48 skipped, 0 failed. The released 0.10.0 on
the same stack: 118 passed, 2 failed, 9 errors, all `401 Session revoked`.

### Fixed

- **The shared admin token is re-minted after a test logs the admin in**
  ([#53](https://github.com/mano8/security-tests-m8/issues/53)).
  - **Cause:** `admin_headers` is minted once per run, and several checks log
    the admin in again (`TestAuthAttacks::test_a01`, `fresh_login()`,
    `fresh_admin_headers`, the JWKS `kid` comparison). On an issuer with
    single-session semantics, such as `fa-auth-m8` 2.4.0 (S1D), each of
    those logins supersedes the shared session.
  - **Effect:** every later route that re-checks the session answered
    `401 Session revoked`. That was `TestApiKeys` (the `admin_key` fixture
    and `m12`) and `TestCookieSecurity::test_l06`, a stack failure that was
    not there.
  - **Fix:** the request wrapper now reports each successful admin login
    to `security_tests_m8._admin_session`. After any test whose login
    superseded the shared token, an autouse fixture re-mints it in place,
    before the next test and its class-scoped fixtures run.
  - A failed re-mint warns and is retried after the next test.
  - `admin_token` is now function-scoped and always returns the token
    `admin_headers` carries. The tamper checks (`b05`, `b09`, `h05`,
    `h07`) therefore start from a current token, so a refusal comes from
    the tampering, never from a revoked session.
- **The shared user account follows its own refresh rotations**
  ([#65](https://github.com/mano8/security-tests-m8/issues/65)).
  - **Cause:** `test_d06` rotates the refresh token of `regular_user`, the
    account the whole run shares, until the rate limit answers `429`. On an
    issuer with single-session semantics, each rotation supersedes the
    previous access token.
  - **Effect:** in a run with the destructive tests, the later tests of that
    account got `401 Session revoked`. Against `fa-auth-m8` `postgres_m8`:
    7 failures and 3 errors that were not there.
  - **Fix:** `test_d06` updates the token, the cookies and the headers of the
    account after each rotation. The headers change in place, because
    class-scoped fixtures hold the same object. Same run after the fix, on
    `metrics_m8`: 113 passed, 0 failed; on `vault_dev_m8`: 125 passed,
    0 failed.

## 0.10.0 — 2026-12-14

Run live before release against `reparto-docente-m8` `dev_reparto_m8`
(PR #58 branch, `METRICS_ENABLED=true`), plugin armed: `test_f2_01[user]`
and `[reparto]` passed, `[media]`, `[prompt]` and `[ai]` skipped (not served
by that stack). With `!PathPrefix(`/reparto/metrics`)` removed on the
running Traefik, `test_f2_01[reparto]` failed (`Got 200 '# HELP ...'`).

### Changed

- **Metrics exposure is asserted per public prefix** (red-team `R6b`).
  `MetricsAPISuite.test_f2_01` probed `/user/metrics` only, which let
  `/reparto/metrics` stay public (`R6`). It now runs once per prefix of the
  new `LIVE_TEST_METRICS_PUBLIC_PREFIXES` (default
  `user,media,prompt,reparto,ai`); the test name is unchanged.
  - **Pass** means a `404` the service did not produce: Traefik's bare
    `404 page not found`, or the HTML `404` of a frontend catch-all router
    (as on `fa-ui-m8` `dev_ui_m8`). A JSON answer means the service saw
    the request, so a service `404` (`METRICS_ENABLED=false`), a `401` from
    a scrape guard and a `200` metrics body all fail.
  - **Positive control:** an unknown random path under the same prefix. When
    no service answers it with JSON, the stack does not serve that prefix
    and the case is skipped, not passed. TLS and connection failures skip.
  - The probes run with the availability guard disarmed. Before, the guard
    turned a correct Traefik `404` into a skip, so the old check could only
    ever pass on a service `404`, which is the insecure case.
  - **Upgrade impact:** a stack whose public router still forwards
    `/<prefix>/metrics` for a served prefix now fails `test_f2_01`, where
    0.9.0 passed or skipped. Narrow the prefixes with
    `LIVE_TEST_METRICS_PUBLIC_PREFIXES` only for a prefix that is
    deliberately not a FastAPI service.
- **Config:** `LiveTestConfig.metrics_public_prefixes` and
  `metrics_public_url(prefix)`; prefixes are normalised (slashes and blanks
  stripped, duplicates dropped).
- `unguarded()` moves from `_ai_gateway` to `_availability` (both private),
  so the universal suites can disarm the guard without the AI gateway
  helpers.

## 0.9.0 — 2026-12-07

Run live before release against `ai-gateway-m8` 0.2.0 (`main` `c06c18f`) on
its four compose stacks: `postgres_m8` 100 passed and 5 skipped (production
or Vault rows), `encrypted_db_m8` 103 passed and 2 skipped (Vault rows),
`vault_transit_m8` 104 passed and 1 skipped (the Vault KV row),
`vault_kv_m8` 105 passed.

### Added

- **AI gateway external host allowlist rows** (ai-gateway-m8 `T34e`, plan
  `T88`), in `AiGatewayDestinationSuite`:
  - `d07`: under production, an external provider whose host the gateway's
    `AI_PROVIDER_ALLOWED_EXTERNAL_HOSTS` does not list is refused at write
    (`422`, naming the variable);
  - `d08` (container access): two refused writes, one carrying userinfo, add
    two `provider.destination_refused` audit rows, one with the host; the
    userinfo canary is absent from the database dump; with a metrics
    credential, `ai_destination_alerts{event="destination_refused"}` rises
    by two.

### Changed

- `d02` is now `test_d02_external_name_resolving_private_never_called`. An
  external provider naming the stack's internal database service passes when
  refused at write (a gateway that lists its external hosts, `T34e`) or, when
  accepted outside production, refused at call time with nothing dispatched.
  A production gateway that accepts it fails the row. Before, the row's setup
  assumed the write succeeded, so it errored against a gateway with the list
  set.

### Fixed

- `d08` no longer errors before its first assertion. It passed the full
  `t88-unlisted-<id>.example.net` host to `sql_value`, whose guard admits no
  dot, so every production run raised `ValueError: refused SQL value`. The
  audit query now passes the generated label through `sql_value` and appends
  the reserved `.example.net` suffix as a literal. The guard is unchanged.
  Found by the first live run of `d08`, on the `ai-gateway-m8` 0.2.0
  candidate.
- The 0.8.0 entry below carries its release date; it shipped headed
  "unreleased".

### Documentation

- README *AI Gateway Suite*: the suite targets `ai-gateway-m8` 0.2.0 or
  later. Under production, `d07` and `d08` need the gateway's
  `AI_PROVIDER_ALLOWED_EXTERNAL_HOSTS` (first in 0.2.0) and fail against
  0.1.0.

## 0.8.0 — 2026-12-07

### Added

- **AI gateway live suite (`run --target ai-gateway`).** Twelve reusable suite
  classes for an `ai-gateway-m8` stack run on its own, without the media
  services (`security_tests_m8/suites/ai_gateway.py`, packaged as
  `security_tests_m8/ai_gateway_security.py`): ingress blocks and header
  stripping, the service-client and job-context matrix, provider destinations
  (SSRF at write and call time) and hostile provider answers, stored-secret
  canaries, boundary and data-class policy, personal BYOK, boot refusals on a
  foreign schema head or installation id, a service-client secret rotation
  overlap on the issuer and the gateway (two digests per client, auth-sdk-m8
  3.3.0 / fa-auth-m8 2.3.0: either secret accepted, no `401` window, the
  retired secret refused, out-of-bounds lists refused at boot, the overlap
  logged by client id and counted by `ai_service_clients_rotating`),
  settlement after a killed web process under a fenced scheduler lease, Vault KV write recovery (a
  `replace` interrupted between its KV write and its commit, a write delayed
  past its rollback), two-replica admission races, and snapshot-restore
  detection through ratification, with a pre-restore Vault KV write released
  after the first restore scan reconciled as an orphan. Job contexts are signed
  with the stack's own test issuer seed through `ai-sdk-m8`'s public primitive
  (new `ai` extra, also in `all`). Every class but the ingress one is
  `destructive`. The cross-service rows stay with the integrated media stack.
- **Stub AI provider (`security_tests_m8/ai_stub_provider.py`).** An
  OpenAI-compatible provider with only the standard library as a dependency,
  run on the stack's network under its allowlisted local-provider name. It
  records a fingerprint of each request's credential (never the value) and
  takes its accepted keys and answer mode (`ok`, `gzip_bomb`, `deep_json`,
  `status:<code>`, `throttle:<seconds>`, `delay:<seconds>`) from a
  token-guarded control API. Run from the gateway's own image, it needs its
  own Compose labels: the image carries the gateway's, and the suite finds a
  service's containers by those labels plus `oneoff=False`.
- **Configuration** for the target: `LIVE_TEST_AI_*` (gateway base, public
  prefix, service client, issuer seed file, stub, credentials, production
  flag, compose project, database names, budget and in-flight values, and on
  Vault KV stacks the service and file holding the learning Vault's root
  token) and `LIVE_TEST_CONTAINER_ENGINE`; the `live_ai_gateway` marker; the `ai_gateway`,
  `ai_operator`, `ai_world`, `ai_stub` and `ai_replicas` fixtures; the
  `encode_secret` and `rebase` helpers, and `StackOperator.start_copy`
  taking a command and environment.

### Changed

- **The availability guard passes typed `502`/`504` answers through.** A body
  that is a JSON object with a string `code` is the target's own answer about
  an upstream it calls (the gateway's `response_too_large`), not a proxy
  failure, so it is no longer turned into a skip.
- `constraints-all.txt` is compiled with `--extra=all` as well, pinning the
  `ai-sdk-m8` dependency tree.

## 0.7.1 — 2026-12-06

Metadata, release-workflow and dependency release. No suite or API change.

### Changed

- **Licence metadata (PEP 639).** `pyproject.toml` declares
  `license = "MIT"` and `license-files = ["LICENSE"]` and drops the
  `License ::` classifier, so the wheel carries `License-Expression: MIT`.
  The licence itself is unchanged.
- **Release SBOM declares the package.** The `sbom` job scans the built wheel
  installed with its runtime dependencies, not the checkout, and checks the
  SBOM declares `security-tests-m8` at the tag's version under `MIT` before
  attaching it with `gh release upload`. It has no checkout and no
  `id-token`. `pypi-publish` waits for it, so a release whose SBOM fails the
  check publishes nothing to PyPI.
- **CI actions** (Dependabot #29, #35, #36, #37, #38):
  `codecov/codecov-action` 7.0.0 → 7.1.1, `actions/download-artifact`
  8.0.1 → 8.0.2, `actions/upload-artifact` 7.0.1 → 7.0.2,
  `pypa/gh-action-pypi-publish` to its current `release/v1` commit, and
  `anchore/sbom-action` 0.24.2 → 0.24.4.
- **Dev constraints** (Dependabot #30, #31, #32, #33, #34), moved narrowly
  with `pip-compile --upgrade-package`: `coverage` 7.16.2, `pyparsing`
  3.3.3, `ruff` 0.16.9 (also the `dev` pin), `filelock` 4.3.0 (via
  `cachecontrol`, dev only; Dependabot proposed 4.0.5, which `pip-audit`
  flags under CVE-2026-144388), `urllib3` 2.8.0.

### Security

`pip-audit -r constraints-all.txt` reported known vulnerabilities in the
pinned snapshot. Moved narrowly with `pip-compile --upgrade-package`:

- **PyJWT `2.14.0` → `2.15.1`**: PYSEC-2026-4141, PYSEC-2026-4183.
- **certifi `2026.7.22` → `2026.10.18`**: GHSA-6q48-6c7w-9gw2 (critical).
- **filelock `4.0.5` → `4.3.0`**: CVE-2026-144388 and the advisories fixed
  in 4.0.9 / 4.2.1 / 4.2.12.
- **msgpack `1.2.2` → `1.2.3`**.

### Fixed

- The release SBOM listed only GitHub Actions and left the root package at
  `NOASSERTION`; it now declares the package, its licence and its runtime
  dependencies.

## 0.7.0 — 2026-09-14

### Added

- **Static `ACCESS_KEY_ID` / public-key binding preflight (`W0.3`).**
  `scan_deployment` gains `_scan_access_key_id_binding`
  (`security_tests_m8/deployment.py`). When `ACCESS_TOKEN_ALGORITHM` is
  RS*/ES* and `keys/public.pem` exists, it derives the expected `kid` (SHA-256
  of the SPKI DER encoding, first 16 hex characters — the same derivation as
  `fa-auth-m8`'s `derive_kid` and `init-keys.sh`) and compares it to
  `ACCESS_KEY_ID`: a mismatch is an `access-key-id-unbound` error naming the
  expected `kid` and pointing at `init-keys.sh`; a missing `ACCESS_KEY_ID` on
  an RS/ES stack is a warning; an unprovisioned stack (no `public.pem`) and
  HS* algorithms produce no finding. Only the derived fingerprint ever appears
  in a message, never key material. Because `init-common.sh` already runs this
  preflight, every stack's `bash init.sh` surfaces the finding with no change
  to the stacks.
- **Permanent JWKS `kid`/key-binding regression tests (`W3.5`).** `JWKSSuite`
  (Category H, `security_tests_m8/suites/algorithms.py`) gains
  `test_h06_jwks_deterministic_across_concurrent_requests` — N concurrent
  fetches of the JWKS endpoint, each on its own `requests.Session` and written
  into its own result slot, asserting every sample's `kid` set agrees — and
  `test_h07_jwks_kid_equals_own_key_fingerprint` — rebuilds each published
  JWK's public key from its own `n`/`e` or `x`/`y` components, recomputes the
  DER-SHA256 `kid` and asserts it equals the declared one, so an unbound
  `ACCESS_KEY_ID` (J1) fails even though the JWKS response is otherwise
  well-formed. Supporting helpers `jwk_der_kid()` and
  `fetch_jwks_concurrently()` are added to `security_tests_m8/plugin.py`.
  Closes the last open step of the 2026-09-08 `fa-auth-m8` JWKS
  `kid`/key-binding remediation plan.

### Changed

- **Release hygiene blocks the `seaweedfs/` runtime directory name** (`T22`,
  object-storage-backend migration). `_BLOCKED_RUNTIME_DIR_NAMES` in
  `security_tests_m8/release_hygiene.py` gains `seaweedfs`, the ratified
  backend's runtime data directory in every stack that runs it; `minio` is
  kept to keep guarding worktrees checked out before the migration landed.
- **Pinned dependency snapshot refreshed for the release.** `constraints-all.txt`
  is regenerated from scratch (`pip-compile --upgrade`, Python 3.12) on top of
  the September Dependabot bumps (cryptography 50.0.1, packaging 26.3,
  charset-normalizer 3.5.1, coverage 7.16.x, msgpack 1.2.2). The refresh also
  repairs a stale transitive pin the bumps had left behind — `librt==0.12.0`
  no longer satisfied `mypy 2.3.0`'s `>=0.13.0`, so the snapshot was not
  installable as a constraint set — and moves the direct runtime pins to
  `pyjwt==2.14.0` and `cryptography==50.0.1`. The `>=` ranges in
  `pyproject.toml` are unchanged. The full quality gate (`ruff format`,
  `ruff check`, `mypy`, `bandit`, `pytest` at 100% coverage) was run against
  the new snapshot on Python 3.12 and 3.14; the CI matrix and classifiers stay
  at 3.12/3.13/3.14, the current stable set.
- **`all` extra declared.** CI has always installed `.[all,dev]`, the
  fleet-wide install target, but `pyproject.toml` declared no `all` extra, so
  every install emitted pip's "does not provide the extra" warning. The extra
  now exists (empty — this package has no optional features; everything the
  suites need is a core dependency) so the target resolves cleanly and can
  grow when an optional feature lands.

## 0.6.0 — 2026-08-06

### Fixed

- **`CrossServiceTokenSuite` no longer probes a hardcoded consumer route.**
  Category I built its URL as `{LIVE_TEST_SVC_BASE}/category/`, a path that
  only exists on some `fastapi-m8` consumers. Against any stack whose default
  service does not publish it — for example a `reparto-docente-m8` consumer —
  the route answered `404 {"detail":"Not Found"}`. That is an *application*
  404, which the availability guard deliberately does not treat as "target
  unreachable", so the rejection assertions reported a missing route as
  `[CRITICAL FAIL-I03] alg=none accepted by downstream fastapi service` and
  `[CRITICAL FAIL-I05] Attacker key accepted…`, while `test_i01` failed on a
  perfectly healthy stack. Four false findings, no real security signal.
  Probe routes are now resolved from live-test configuration only, and a
  service with no declared route is skipped with an explicit reason rather than
  probed on a guessed path.
- **Reusable suites carry their markers on the class, so a subclass is no longer
  silently deselected.** `ProtectedEndpointSuite`,
  `ConfiguredProtectedEndpointsSuite`, `ServiceInfoDisclosureSuite`,
  `ConfiguredServiceInfoDisclosureSuite`, `MediaInternalExposureSuite`,
  `ApiKeyRedisDegradedSuite` and `DeploymentPreflightSuite` declared
  `live`/`live_security` only through their module's `pytestmark`. That mark
  applies to tests collected from *that* module — but these suites exist to be
  subclassed from a consumer's test module (as `full_security.py` does), where
  it does not apply. The subclasses collected unmarked and were dropped by any
  marker expression, including the CLI's default
  `-m "live and not destructive"`: on a three-consumer stack, **61 checks never
  ran and never reported anything**, among them every configured
  protected-endpoint check, the media internal-callback ingress probes and the
  deployment preflight. The marks are now pinned on the classes, matching the
  idiom already used in `universal.py`, `algorithms.py` and `token_modes.py`.
  `tests/test_suite_markers.py` fails if any exported suite loses them again.
- **Acceptance checks present a token minted for the check.** The positive-path
  assertions (`test_i01_…`, `ProtectedEndpointSuite.test_valid_token_accepted`,
  `ConfiguredProtectedEndpointsSuite.test_valid_token_accepted`) used the
  session-scoped `admin_headers`, minted once at the start of the run. On a
  stack with single-session semantics — where each new login revokes the
  previous session — the suite's own later logins (`fresh_login()`, the JWKS
  kid comparison, the committed-key forge) revoked that token, and consumers
  answered `403 Token has been revoked` on a perfectly healthy stack. These
  checks now use the new `fresh_admin_headers` fixture.

  Note for stack owners: presenting a current token also means Category I no
  longer surfaces a *disagreement* between issuer and consumer about whether an
  older token is revoked. That disagreement is not something this suite ever
  claimed to test, but it is worth checking directly on a stack where the
  issuer's authoritative `/private/v1/jti-status` reports `active` while a
  consumer answers `Token has been revoked` — that is consumer-side
  over-eviction, not a token problem.

### Added

- `tests/test_changelog_version_parity.py` — asserts the current
  `pyproject.toml` `[project]` version has a matching `## x.y.z` heading in
  `CHANGELOG.md`, so a release can no longer ship undocumented
  (`A32-changelog-version-parity`).
- **`fresh_admin_headers` fixture** — function-scoped Authorization headers
  from a login performed for the individual test, for checks whose subject is
  that a valid token is accepted. `admin_headers` stays session-scoped and
  remains the right choice everywhere else.

- **`LIVE_TEST_CROSS_SERVICE_ENDPOINTS`** — optional JSON object mapping a
  service name to the single route Category I should probe for it. Resolution
  order per service: this variable, then the first entry of
  `LIVE_TEST_PROTECTED_ENDPOINTS[service]`, then skip. `LiveTestConfig` gains
  `cross_service_endpoints`, `service_names()`,
  `resolve_cross_service_endpoint()`, and `cross_service_probe_targets()`.

### Changed

- **Category I runs once per configured consumer service.** Every service in
  `LIVE_TEST_SVC_BASES` (or the single `LIVE_TEST_SVC_BASE`) is now exercised,
  default service first, instead of only the default one — the suite is
  parametrized by service and each test id names the service it probed. The
  test names lost their `fastapi_full` suffix (`…_by_service`,
  `test_i02_forged_token_rejected_by_service`), since that consumer is one
  `fa-auth-m8` example and never a property of the package.
- **Downstream rejection checks accept `401` or `403`.** Consumers differ in
  which refusal status they return; both are a refusal, and `404` is still not.
  Issuer-side checks keep their exact `403` assertions.

## 0.5.1 — 2026-07-31

### Fixed

- **The 100% coverage gate is verifiable off Linux.** Two
  `tests/test_release_hygiene.py` tests were POSIX-only and failed on a Windows
  host, which also left `release_hygiene.py`'s `except PermissionError` branch
  unmeasured and the suite at 99.67% — so the repository's own coverage gate
  held on no platform the branch had actually been run on.
  `test_permission_denied_dir_produces_warning` now emulates the denial by
  monkeypatching `Path.iterdir`, because `os.chmod(dir, 0o000)` does not deny
  directory reads on Windows; the branch is therefore measured everywhere. The
  real-filesystem variant is kept as
  `test_permission_denied_dir_produces_warning_on_real_filesystem`, skipped on
  `win32` only, so the OS-enforced behaviour is still proven where it applies.
  `test_format_produces_root_relative_path` compares against a
  `Path`-normalised separator instead of a literal `/`. Tests only — no runtime
  behaviour changed.

## 0.5.0 — 2026-07-23

### Added

- **Vendor the SDK canonical fixture matrix (Phase 5, FIXTURE-01, §5.5).**
  `security_tests_m8/testing/authorization_matrix.json` is a checked-in,
  byte-identical copy of `auth-sdk-m8`'s checksummed fixture matrix (schema
  version `"2"`), with a new `security_tests_m8.testing` loader
  (`load_authorization_fixture_matrix()`) that verifies the same
  schema-version/checksum guards on load — the harness stays SDK-free (no
  `auth-sdk-m8` import or install at runtime) while still failing closed on
  drift or a hand-edited copy. `tests/test_fixture_matrix.py` proves the
  guards are load-bearing and that `forge.py`'s canonical two-role claim
  pairing agrees with the fixture's role/flag truth table. Added
  `.gitleaks.toml` allowlisting the vendored path for its inline test-only
  signing key and JWTs (mirrors `auth-sdk-m8`'s own allowlist).

### Changed

- **Phase 4 harness realignment: forged privilege tokens use canonical claim
  pairs.** The test harness now mints forged tokens with the canonical
  invariant: `role` and `is_superuser` must form consistent pairs. All
  escalation and algorithm-forge helpers (`access_payload()`, `forge_alg_none`,
  `forge_hs256_with_pubkey`, `forge_rs256`, `forge_es256`, and
  `committed_key_forge`) now enforce that `role="superadmin"` whenever
  `is_superuser=true`. This aligns the harness with the SDK canonical
  authorization model (auth-sdk-m8 3.0.0+) and proves the real stack rejects
  inconsistent privilege claims under the canonical invariant enforcement.
- **Drop Python 3.11 support; require 3.12+.** `requires-python` is now
  `">=3.12"` and the CI test matrix covers 3.12/3.13/3.14. Consolidated the
  stray `ruff.toml` into `pyproject.toml`'s `[tool.ruff]` table — its presence
  had been silently discarding the project's curated `select`/`ignore` lint
  rules in favor of ruff's version-dependent defaults, and derived
  `target-version` from `requires-python` instead of the value declared in
  `pyproject.toml`. With the fixed config on ruff 0.16, `target-version` is
  pinned to `py312` so the formatter never emits PEP 758's unparenthesized
  `except A, B:` syntax, which only parses on 3.14+.

## 0.4.0 — 2026-07-03

### Fixed

- **Unavailable target never surfaces as a security finding.** A backend that is
  briefly unreachable behind the reverse proxy used to fail exact-status live
  assertions with misleading CRITICAL messages — e.g. cross-service
  `test_i01/i03/i04/i05` reporting "alg=none accepted" / "attacker key accepted"
  when the response was actually Traefik's bare `404 page not found` because
  `fastapi_full` was down. New `security_tests_m8/_availability.py` central guard
  is armed for the call phase of every `live` test (`plugin.pytest_runtest_call`)
  and, via the existing `Session.request` patch in `_requests.py`, converts a
  proxy-down signal (`502`/`504`, Traefik's no-route `404 page not found`) or a
  dropped connection to a **skip** instead of a failed security assertion. `503`
  is deliberately excluded so the API-key fail-closed suites keep asserting it as
  the secure response. The final report can no longer show a false security issue
  caused by an unavailable service.

### Added

- **11.7/11.8 CI workflow policy + reproducible dependency set checks.**
  `workflow_policy.py` extended with 6 new reusable helpers: `ci_has_no_duplicate_workflow`
  and `ci_has_secret_scan_job` (11.7 — canonical quality gate enforcement); and
  `constraints_file_exists`, `constraints_file_has_no_custom_index`,
  `constraints_file_pins_deps`, `lock_file_uses_require_hashes` (11.8 — locked
  resolver policy). Own-repo compliance tests updated to call the reusable wrappers.
  Own-repo 11.8 coverage: `constraints-all.txt` generated via `pip-compile
  --extra=dev --no-emit-index-url` (public PyPI only, 123 lines) with tests for
  existence, dep pinning, and no custom index URL. 18 new tests; 190 passed, 100%
  coverage; ruff/mypy/bandit clean.

- **11.2b Private API suite coverage gate.** New `tests/test_private_api_gate.py`
  uses AST-based policy tests to assert that `PrivateAPISuite` (Category F) always
  ships all 6 required F-methods (`f01`–`f06`), each with a docstring, that
  `TestPrivateAPI` in `full_security.py` inherits from `PrivateAPISuite`, and that
  `PrivateAPISuite` is listed in `suites/__init__.py __all__`. 4 policy tests;
  194 passed, 100% coverage; ruff/mypy/bandit clean.

- **11.5/11.6 Reusable workflow policy checks + PyPI Trusted Publishing.** New
  `security_tests_m8/workflow_policy.py` module provides 11 importable functions
  for asserting CI/CD workflow compliance in any M8 repo: Docker publish integrity
  (`docker_publish_job_has_oidc_permission`, `docker_publish_job_has_attestation_permission`,
  `docker_publish_has_provenance`, `docker_publish_has_sbom_step`,
  `docker_publish_has_cosign_step`) and PyPI Trusted Publishing
  (`pypi_workflow_has_no_api_token`, `pypi_publish_job_has_oidc_permission`,
  `pypi_publish_job_has_protected_environment`) plus SHA-pinning helpers
  (`action_refs`, `all_actions_sha_pinned`, `load_workflow`). `tests/test_ci_policy.py`
  adds 45 tests: 7 verify this repo's own `PiPy.yml`/`CI.yaml` invariants (11.6 gate),
  38 cover every function branch with synthetic workflow fixtures. Own `PiPy.yml`
  updated: `PYPI_API_TOKEN` removed (OIDC Trusted Publishing is now the only publish
  path) and environment URL corrected from `fastapi-m8` to `security-tests-m8`.

- **11.3 API-key Redis-degraded fail-closed suite.** New reusable
  `ApiKeyRedisDegradedSuite` (Category N) proves that in production/strict
  posture a *valid* API key is refused with `503` when Redis rate limiting is
  unavailable, rather than silently accepted without limits. It is the mirror of
  `ApiKeySuite` M03/M04 (which are `require_redis` and skip when Redis is down):
  this suite runs only while Redis is degraded. Opt-in and self-skipping — it
  asserts only when strict posture is declared and health detail confirms Redis
  is down. Wired into `full_security` as `TestApiKeyRedisDegraded`.
  - New config: opt-in `LIVE_TEST_API_KEY` (known-valid plaintext key minted
    before the outage) and `LIVE_TEST_API_KEY_STRICT_RATE_LIMIT`, exposed on
    `LiveTestConfig` via `api_key_verify_headers()` and
    `expect_api_key_fail_closed()`.

- **11.1 Media internal callback ingress exposure suite.** New reusable
  `MediaInternalExposureSuite` (Category G) proves that media worker callbacks
  under `/media/v1/internal/*` are blocked at the public edge (proxy-layer 404)
  with no bearer, a wrong bearer, and — opt-in — a *valid* worker token, so a
  stolen `MEDIA_INTERNAL_SERVICE_TOKEN` cannot be replayed through the public
  domain. Wired into `full_security` as `TestMediaInternalExposure`.
  - New config: `LIVE_TEST_MEDIA_PUBLIC_PREFIX` (default `media`) and opt-in
    `LIVE_TEST_MEDIA_INTERNAL_TOKEN`, exposed on `LiveTestConfig` via
    `media_internal_base_url()` and `media_internal_headers()`.

## 0.3.0 — 2026-06-28

### Fixed

- **F06 legacy-shape check now targets the internal entrypoint.** The
  `test_f06_legacy_token_only_rejected_under_per_consumer_model` probe built its
  URL from `LIVE_TEST_AUTH_BASE`. On hardened stacks that base is the public
  Traefik edge, which blocks `/private` (→ 404) before the request reaches the
  issuer — so F06 saw 404 instead of the expected 401 and failed, contradicting
  the F01–F04 checks that assert that same 404. The probe now targets a new
  `LIVE_TEST_INTERNAL_AUTH_BASE` (via `LiveTestConfig.private_api_base_url()`),
  the internal service-to-service entrypoint that exposes `/private/*`. It falls
  back to `LIVE_TEST_AUTH_BASE` when unset, preserving behaviour for simple
  stacks whose base reaches private routes directly.

### Changed

- **9.4 Design B harness alignment** — `HealthAPISuite` (F3) flipped from
  "assert 404 (blocked by Traefik)" to "assert 200 with constant
  `{"status":"ok"}` body; assert no detail keys in ungated response". Reflects
  the Design B decision: `/health` is publicly routed through Traefik but the
  ungated body is a constant liveness response (no Redis/DB/token-mode leak).
  Detail remains credential-gated via `HEALTH_DETAIL_CREDENTIAL` (plan 9.3).
  - `test_f3_01` renamed: `health_publicly_reachable_with_shallow_constant_body`.
  - `test_f3_02` renamed: `unauthenticated_health_body_has_no_detail_keys`.
  - `test_f3_03` added: `health_absent_from_openapi` (was the former `test_f3_02`).

- **Detection honesty** — `StackInfo` gains two new fields: `detail_available`
  (True when the health response contained readable infra detail, i.e.
  `HEALTH_DETAIL_CREDENTIAL` was honoured) and `token_mode_known` (True when
  token mode was read from health detail or from `LIVE_TEST_TOKEN_MODE` / env
  config). `require_redis` / `live_stateful` / `live_hybrid` tests now skip with
  an explicit reason when `detail_available=False`; `require_token_mode` tests
  skip with an explicit reason when `token_mode_known=False`, instead of
  silently running blind on defaults. Set `LIVE_TEST_HEALTH_DETAIL_CREDENTIAL`
  (or `LIVE_TEST_TOKEN_MODE`) to enable these suites.

## 0.2.0 — 2026-06-27

### Security

- **P2.3 trusted dependency audit in CI** — `pip-audit` added to the CI
  `security` job. Audits installed runtime dependencies against the PyPA
  advisory database on every PR and push to `main`. Audit runs inside
  GitHub Actions (a trusted environment); the local rule stands: do not
  run advisory-service queries from developer machines where private
  dependency metadata may be sent to an external service.
  Data-sharing expectation: `pip-audit` queries the PyPA advisory
  database (public vulnerability data); no private package metadata
  beyond package names and versions is transmitted. A `secret-scan` job
  using gitleaks was also added to detect accidental credential commits.
  The duplicate `ci.yml` workflow (which also ran `pip-audit` in a
  combined job) was removed; `CI.yaml` is now the canonical CI workflow.

- **P0.4 release artifact hygiene scanner** (`release_hygiene.py`) — new
  `scan_release_surface(root)` function that walks a repo worktree and flags
  runtime artifacts that must not appear on a release surface, Docker build
  context, or packaging archive:
  - `runtime-env-file` (error): non-example env files (`.env`, `auth.env`,
    `media.env`, `worker.env`, `api.env`, `test.env`, `grafana.env`).
  - `private-key-material` (error): files ending in `.key` or `.pem` (private
    keys and certificates, excluding `.example` copies).
  - `redis-dump` (error): `dump.rdb` Redis persistence snapshots.
  - `database-file` (error): `.db`, `.sqlite`, `.sqlite3` database files.
  - `runtime-data-dir` (error): runtime data directories (`minio/`, `redis/`,
    `media_redis/`, `db_data/`, `vault/`, `grafana/data/`, `prometheus/data/`).
  - `permission-denied` (warning): directories that cannot be read; scanner
    flags them rather than silently skipping, so they appear in the report
    for manual follow-up.
  - Tool caches (`.git`, `__pycache__`, `.mypy_cache`, `node_modules`, etc.)
    are skipped. Example files (`*.example`) are always safe.
  - New `scan-release` CLI subcommand (`security-tests-m8 scan-release
    [--deployment-root ROOT] [--strict-warnings]`) exits non-zero on errors
    (or on warnings when `--strict-warnings` is set), suitable for CI/release
    gates.

- **9.1 per-consumer private-API auth (harness alignment)** — the live-probe
  config/client now supports the per-consumer credential model required by
  fa-auth-m8 >= 1.0.0 (no shared-secret fallback).
  - New `LIVE_TEST_PRIVATE_API_CLIENT_ID` setting (`private_api_client_id`).
    When set, `LiveTestConfig.internal_headers()` emits `X-Internal-Client`
    alongside `X-Internal-Token`, so the preflight readiness probe, stack
    detection, and every suite that calls `internal_headers()` authenticate
    private-API calls under the per-consumer model. Unset keeps the legacy
    `X-Internal-Token`-only shape for single-secret stacks.
  - `internal_headers()` / `legacy_internal_headers()` centralised on
    `LiveTestConfig`; `_client`, `_preflight`, and `_detection` now delegate to
    it (no duplicated header builders).
  - New `test_f06` legacy-detection live check (opt-in): when a consumer id is
    configured, a private-route request carrying only `X-Internal-Token` must be
    rejected with 401 — proof the retired shared-secret fallback is gone.
  - README + `hardened_m8_full_security` example env/README aligned. New unit
    tests for the header builders and env parsing; 100% coverage, ruff + mypy +
    bandit green.

- **9.3 alignment: reach deep `/health` detail under the new token architecture**
  — fa-auth-m8 >= 1.0.0 gates the `/health` infrastructure detail (token mode,
  Redis/DB reachability, degradation modes) on a dedicated `HEALTH_DETAIL_CREDENTIAL`
  sent via `X-Internal-Token`, decoupled from `PRIVATE_API_SECRET`. The harness
  was still sending `PRIVATE_API_SECRET`, so health-dependent probes only saw the
  shallow status body.
  - New `LIVE_TEST_HEALTH_DETAIL_CREDENTIAL` setting (`health_detail_credential`)
    and `LiveTestConfig.health_detail_headers()` / `_client.health_detail_headers()`.
    Stack detection (`_detection`), readiness preflight (`_preflight`), the
    token-mode suite (`n08`), and the disclosure / security-header suites (`h05`,
    `SecurityHeadersSuite`) now read `/health` through the dedicated credential,
    falling back to `PRIVATE_API_SECRET` only for legacy stacks that still reuse it.
  - README + example env/README aligned; unit tests for the dedicated/fallback/empty
    cases.

- **0.4 P0 generic gates: Docker socket + public-bind checks** added to
  `scan_deployment` (`deployment.py`).
  - `docker-socket-mount` (error): flags any service in a hardened/production
    stack that mounts `/var/run/docker.sock` — use a static file provider or
    socket proxy instead.
  - `public-service-port` (error): flags any service in a hardened/production
    stack that publishes a port without an explicit loopback bind (i.e. binds
    on `0.0.0.0` explicitly or implicitly by omitting the host IP). No
    hardcoded port lists — matches the bind pattern, not the port number.
    Legitimately catches public MinIO, DB, Redis, or any other unintended
    public bind, as well as explicitly-intended public Traefik ports (advisory
    in `init.sh`; operator reviews findings).
  - Both checks skip non-hardened/non-production stacks.
  - 18 new tests covering all volume/port format variants (string short-form,
    string with `/tcp`/`/udp` suffix, explicit `0.0.0.0`, loopback, shell
    variable IP, long-form Mapping, bare ports, integer volume entries).
  - 72 tests, 100% coverage, ruff + mypy + bandit green.

### Changed

- **`regular_user` fixture now self-cleans.** The throwaway
  `redteam_<hex>@redteam-test.com` non-superuser created for privilege-escalation
  checks is deleted at session teardown through the admin account, so a run no
  longer leaves a standing test identity on the stack. Deletion is best-effort:
  if the stack is unreachable at teardown the cleanup is skipped rather than
  failing the run. README, the `hardened_m8_full_security` example, and the
  `shared_live_tests` READMEs (fa-auth-m8, media-service-m8, fa-ui-m8) document
  the create-and-delete lifecycle.

---

## 0.1.0

- Initial reusable pytest plugin and live suite package.
- Added config/env-driven auth, service, public entrypoint, and secret settings.
- Ported universal, algorithm-specific, token-mode, and protected endpoint suites.
- Added Python deployment preflight checks for compose env files and image policies.
