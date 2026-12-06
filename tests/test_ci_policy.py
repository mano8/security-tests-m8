"""CI and publish-workflow policy tests — findings 11.5, 11.6, 11.7, and 11.8."""

import subprocess
import sys
import zipfile
from pathlib import Path
from typing import Any

from security_tests_m8.workflow_policy import (
    action_refs,
    all_actions_sha_pinned,
    ci_has_no_duplicate_workflow,
    ci_has_secret_scan_job,
    constraints_file_exists,
    constraints_file_has_no_custom_index,
    constraints_file_pins_deps,
    docker_publish_has_cosign_step,
    docker_publish_has_provenance,
    docker_publish_has_sbom_step,
    docker_publish_job_has_attestation_permission,
    docker_publish_job_has_oidc_permission,
    load_workflow,
    lock_file_uses_require_hashes,
    pypi_publish_job_has_oidc_permission,
    pypi_publish_job_has_protected_environment,
    pypi_workflow_has_no_api_token,
)

REPO_ROOT = Path(__file__).resolve().parents[1]
WORKFLOWS = REPO_ROOT / ".github" / "workflows"
CI_YAML = WORKFLOWS / "CI.yaml"
PIPY_YML = WORKFLOWS / "PiPy.yml"
CONSTRAINTS_ALL = REPO_ROOT / "constraints-all.txt"

_KEY_RUNTIME_DEPS = ["cryptography", "pyjwt", "pytest", "pyyaml", "requests"]

_GOOD_SHA = "a" * 40

# ── Own repo compliance — finding 11.6 (PyPI Trusted Publishing) ────────────


def test_pipy_no_api_token() -> None:
    """PiPy.yml must not reference PYPI_API_TOKEN; OIDC Trusted Publishing only."""
    assert pypi_workflow_has_no_api_token(PIPY_YML)


def test_pypi_publish_job_has_oidc_permission() -> None:
    """The pypi-publish job must declare id-token: write for OIDC."""
    wf = load_workflow(PIPY_YML)
    assert pypi_publish_job_has_oidc_permission(wf)


def test_pypi_publish_job_uses_protected_environment() -> None:
    """The pypi-publish job must target a named protected environment."""
    wf = load_workflow(PIPY_YML)
    assert pypi_publish_job_has_protected_environment(wf)


def test_no_duplicate_ci_yml() -> None:
    """ci.yml must not exist — CI.yaml is the single canonical quality gate."""
    assert ci_has_no_duplicate_workflow(WORKFLOWS)


def test_ci_yaml_has_secret_scan_job() -> None:
    """CI.yaml must contain the gitleaks secret-scan job."""
    wf = load_workflow(CI_YAML)
    assert ci_has_secret_scan_job(wf)


# ── Own repo compliance — finding 11.8 (reproducible dependency sets) ────────


def test_constraints_all_exists() -> None:
    """constraints-all.txt must exist as a pinned resolver snapshot."""
    assert constraints_file_exists(CONSTRAINTS_ALL)


def test_constraints_all_pins_key_runtime_deps() -> None:
    """constraints-all.txt must pin all declared runtime dependencies."""
    assert constraints_file_pins_deps(CONSTRAINTS_ALL, _KEY_RUNTIME_DEPS)


def test_constraints_no_custom_index_url() -> None:
    """constraints-all.txt must not reference a custom index URL (public PyPI only)."""
    assert constraints_file_has_no_custom_index(CONSTRAINTS_ALL)


def test_ci_yaml_actions_are_sha_pinned() -> None:
    """Every action reference in CI.yaml must be pinned to a 40-char commit SHA."""
    assert all_actions_sha_pinned(CI_YAML)


def test_pipy_yml_actions_are_sha_pinned() -> None:
    """Every action reference in PiPy.yml must be pinned to a 40-char commit SHA."""
    assert all_actions_sha_pinned(PIPY_YML)


# ── Reusable helpers — action_refs / all_actions_sha_pinned ─────────────────


def test_action_refs_parses_uses_lines(tmp_path: Path) -> None:
    wf = tmp_path / "wf.yaml"
    wf.write_text(f"uses: actions/checkout@{_GOOD_SHA} # v6", encoding="utf-8")
    refs = action_refs(wf)
    assert refs == [(f"actions/checkout@{_GOOD_SHA}", _GOOD_SHA)]


def test_action_refs_strips_comment_from_sha(tmp_path: Path) -> None:
    wf = tmp_path / "wf.yaml"
    wf.write_text(f"uses: owner/action@{_GOOD_SHA}#comment", encoding="utf-8")
    refs = action_refs(wf)
    assert refs[0][1] == _GOOD_SHA


def test_action_refs_empty_for_no_uses(tmp_path: Path) -> None:
    wf = tmp_path / "wf.yaml"
    wf.write_text("name: CI\njobs: {}", encoding="utf-8")
    assert action_refs(wf) == []


def test_all_actions_sha_pinned_true(tmp_path: Path) -> None:
    wf = tmp_path / "wf.yaml"
    wf.write_text(f"uses: owner/action@{_GOOD_SHA}", encoding="utf-8")
    assert all_actions_sha_pinned(wf)


def test_all_actions_sha_pinned_false_tag(tmp_path: Path) -> None:
    wf = tmp_path / "wf.yaml"
    wf.write_text("uses: owner/action@v3", encoding="utf-8")
    assert not all_actions_sha_pinned(wf)


def test_all_actions_sha_pinned_false_no_refs(tmp_path: Path) -> None:
    wf = tmp_path / "wf.yaml"
    wf.write_text("name: no actions", encoding="utf-8")
    assert not all_actions_sha_pinned(wf)


def test_all_actions_sha_pinned_false_mixed(tmp_path: Path) -> None:
    wf = tmp_path / "wf.yaml"
    wf.write_text(
        f"uses: owner/a@{_GOOD_SHA}\nuses: owner/b@v2",
        encoding="utf-8",
    )
    assert not all_actions_sha_pinned(wf)


# ── Reusable Docker publish integrity checks — finding 11.5 ────────────────


def _docker_wf(steps: list[dict]) -> dict:  # type: ignore[type-arg]
    return {
        "jobs": {
            "build-and-push": {
                "permissions": {"id-token": "write", "attestations": "write"},
                "steps": steps,
            }
        }
    }


_COSIGN_INSTALLER_STEP = {"uses": "sigstore/cosign-installer@abc"}
_COSIGN_SIGN_STEP = {"run": 'cosign sign --yes "img@${{ steps.push.outputs.digest }}"'}
_SBOM_STEP = {"uses": "anchore/sbom-action@abc"}
_BUILD_PUSH_PROVENANCE_STEP = {
    "uses": "docker/build-push-action@abc",
    "with": {"provenance": "mode=max", "push": True},
}
_BUILD_PUSH_NO_PROVENANCE_STEP = {
    "uses": "docker/build-push-action@abc",
    "with": {"push": True},
}
_BUILD_PUSH_WRONG_PROVENANCE_STEP = {
    "uses": "docker/build-push-action@abc",
    "with": {"provenance": "mode=min"},
}
_BUILD_PUSH_NULL_WITH_STEP = {
    "uses": "docker/build-push-action@abc",
    "with": None,
}


def test_docker_job_oidc_permission_present() -> None:
    wf = _docker_wf([])
    assert docker_publish_job_has_oidc_permission(wf)


def test_docker_job_oidc_permission_missing() -> None:
    wf: dict[str, Any] = {"jobs": {"build-and-push": {"permissions": {}, "steps": []}}}
    assert not docker_publish_job_has_oidc_permission(wf)


def test_docker_job_oidc_permission_wrong_job() -> None:
    wf = _docker_wf([])
    assert not docker_publish_job_has_oidc_permission(wf, "other-job")


def test_docker_job_attestation_permission_present() -> None:
    wf = _docker_wf([])
    assert docker_publish_job_has_attestation_permission(wf)


def test_docker_job_attestation_permission_missing() -> None:
    wf: dict[str, Any] = {"jobs": {"build-and-push": {"permissions": {}, "steps": []}}}
    assert not docker_publish_job_has_attestation_permission(wf)


def test_docker_publish_provenance_present() -> None:
    assert docker_publish_has_provenance(_docker_wf([_BUILD_PUSH_PROVENANCE_STEP]))


def test_docker_publish_provenance_absent_no_with() -> None:
    assert not docker_publish_has_provenance(
        _docker_wf([_BUILD_PUSH_NO_PROVENANCE_STEP])
    )


def test_docker_publish_provenance_absent_wrong_mode() -> None:
    assert not docker_publish_has_provenance(
        _docker_wf([_BUILD_PUSH_WRONG_PROVENANCE_STEP])
    )


def test_docker_publish_provenance_absent_null_with() -> None:
    assert not docker_publish_has_provenance(_docker_wf([_BUILD_PUSH_NULL_WITH_STEP]))


def test_docker_publish_provenance_absent_non_build_step() -> None:
    wf = {"jobs": {"j": {"steps": [{"uses": "actions/checkout@abc", "with": {}}]}}}
    assert not docker_publish_has_provenance(wf)


def test_docker_publish_provenance_no_jobs() -> None:
    assert not docker_publish_has_provenance({})


def test_docker_publish_sbom_present() -> None:
    assert docker_publish_has_sbom_step(_docker_wf([_SBOM_STEP]))


def test_docker_publish_sbom_absent() -> None:
    wf = {"jobs": {"j": {"steps": [{"uses": "actions/checkout@abc"}]}}}
    assert not docker_publish_has_sbom_step(wf)


def test_docker_publish_cosign_present() -> None:
    wf = _docker_wf([_COSIGN_INSTALLER_STEP, _COSIGN_SIGN_STEP])
    assert docker_publish_has_cosign_step(wf)


def test_docker_publish_cosign_missing_installer() -> None:
    wf = _docker_wf([_COSIGN_SIGN_STEP])
    assert not docker_publish_has_cosign_step(wf)


def test_docker_publish_cosign_missing_sign_run() -> None:
    wf = _docker_wf([_COSIGN_INSTALLER_STEP])
    assert not docker_publish_has_cosign_step(wf)


def test_docker_publish_cosign_sign_without_digest() -> None:
    wf = _docker_wf([_COSIGN_INSTALLER_STEP, {"run": "cosign sign --yes img:tag"}])
    assert not docker_publish_has_cosign_step(wf)


def test_docker_publish_cosign_no_steps() -> None:
    assert not docker_publish_has_cosign_step({})


def test_iter_steps_handles_null_steps() -> None:
    wf = _docker_wf([_SBOM_STEP])
    wf["jobs"]["null-steps"] = {"steps": None}  # type: ignore[index]
    assert docker_publish_has_sbom_step(wf)


# ── Reusable PyPI Trusted Publishing checks — finding 11.6 ─────────────────


def test_pypi_no_api_token_passes(tmp_path: Path) -> None:
    wf = tmp_path / "PiPy.yml"
    wf.write_text(
        "name: Upload\njobs:\n  pypi-publish:\n    steps: []", encoding="utf-8"
    )
    assert pypi_workflow_has_no_api_token(wf)


def test_pypi_api_token_detected(tmp_path: Path) -> None:
    wf = tmp_path / "PiPy.yml"
    wf.write_text("password: ${{ secrets.PYPI_API_TOKEN }}", encoding="utf-8")
    assert not pypi_workflow_has_no_api_token(wf)


def test_pypi_job_oidc_permission_present() -> None:
    wf = {"jobs": {"pypi-publish": {"permissions": {"id-token": "write"}}}}
    assert pypi_publish_job_has_oidc_permission(wf)


def test_pypi_job_oidc_permission_missing() -> None:
    wf: dict[str, Any] = {"jobs": {"pypi-publish": {"permissions": {}}}}
    assert not pypi_publish_job_has_oidc_permission(wf)


def test_pypi_job_oidc_permission_no_jobs() -> None:
    assert not pypi_publish_job_has_oidc_permission({})


def test_pypi_protected_environment_string() -> None:
    wf = {"jobs": {"pypi-publish": {"environment": "pypi"}}}
    assert pypi_publish_job_has_protected_environment(wf)


def test_pypi_protected_environment_dict_with_name() -> None:
    wf = {
        "jobs": {
            "pypi-publish": {"environment": {"name": "pypi", "url": "https://pypi.org"}}
        }
    }
    assert pypi_publish_job_has_protected_environment(wf)


def test_pypi_protected_environment_missing() -> None:
    wf: dict[str, Any] = {"jobs": {"pypi-publish": {}}}
    assert not pypi_publish_job_has_protected_environment(wf)


def test_pypi_protected_environment_empty_string() -> None:
    wf = {"jobs": {"pypi-publish": {"environment": ""}}}
    assert not pypi_publish_job_has_protected_environment(wf)


def test_pypi_protected_environment_dict_empty_name() -> None:
    wf = {"jobs": {"pypi-publish": {"environment": {"name": ""}}}}
    assert not pypi_publish_job_has_protected_environment(wf)


def test_pypi_protected_environment_dict_no_name_key() -> None:
    wf = {"jobs": {"pypi-publish": {"environment": {"url": "https://pypi.org"}}}}
    assert not pypi_publish_job_has_protected_environment(wf)


def test_pypi_protected_environment_no_jobs() -> None:
    assert not pypi_publish_job_has_protected_environment({})


# ── Reusable CI workflow consolidation checks — finding 11.7 ────────────────


def test_ci_no_duplicate_workflow_passes(tmp_path: Path) -> None:
    wf_dir = tmp_path / "workflows"
    wf_dir.mkdir()
    (wf_dir / "CI.yaml").write_text("name: CI", encoding="utf-8")
    assert ci_has_no_duplicate_workflow(wf_dir)


def test_ci_no_duplicate_workflow_fails_when_ci_yml_exists(tmp_path: Path) -> None:
    wf_dir = tmp_path / "workflows"
    wf_dir.mkdir()
    (wf_dir / "CI.yaml").write_text("name: CI", encoding="utf-8")
    (wf_dir / "ci.yml").write_text("name: ci", encoding="utf-8")
    assert not ci_has_no_duplicate_workflow(wf_dir)


def test_ci_has_secret_scan_job_present() -> None:
    wf: dict[str, Any] = {"jobs": {"secret-scan": {}, "test": {}}}
    assert ci_has_secret_scan_job(wf)


def test_ci_has_secret_scan_job_missing() -> None:
    wf: dict[str, Any] = {"jobs": {"test": {}, "lint": {}}}
    assert not ci_has_secret_scan_job(wf)


def test_ci_has_secret_scan_job_no_jobs() -> None:
    assert not ci_has_secret_scan_job({})


# ── Reusable reproducible dependency set checks — finding 11.8 ───────────────


def test_constraints_file_exists_true(tmp_path: Path) -> None:
    f = tmp_path / "constraints-all.txt"
    f.write_text("cryptography==49.0.0\n", encoding="utf-8")
    assert constraints_file_exists(f)


def test_constraints_file_exists_false(tmp_path: Path) -> None:
    assert not constraints_file_exists(tmp_path / "missing.txt")


def test_constraints_file_has_no_custom_index_passes(tmp_path: Path) -> None:
    f = tmp_path / "c.txt"
    f.write_text("cryptography==49.0.0\npyjwt==2.10.1\n", encoding="utf-8")
    assert constraints_file_has_no_custom_index(f)


def test_constraints_file_has_no_custom_index_fails_index_url(tmp_path: Path) -> None:
    f = tmp_path / "c.txt"
    f.write_text("--index-url https://private.example.com/simple\n", encoding="utf-8")
    assert not constraints_file_has_no_custom_index(f)


def test_constraints_file_has_no_custom_index_fails_extra_index_url(
    tmp_path: Path,
) -> None:
    f = tmp_path / "c.txt"
    f.write_text("--extra-index-url https://private.example.com\n", encoding="utf-8")
    assert not constraints_file_has_no_custom_index(f)


def test_constraints_file_pins_deps_all_present(tmp_path: Path) -> None:
    f = tmp_path / "c.txt"
    f.write_text("cryptography==49.0.0\npyjwt==2.10.1\n", encoding="utf-8")
    assert constraints_file_pins_deps(f, ["cryptography", "pyjwt"])


def test_constraints_file_pins_deps_one_missing(tmp_path: Path) -> None:
    f = tmp_path / "c.txt"
    f.write_text("cryptography==49.0.0\n", encoding="utf-8")
    assert not constraints_file_pins_deps(f, ["cryptography", "pyjwt"])


def test_constraints_file_pins_deps_case_insensitive(tmp_path: Path) -> None:
    f = tmp_path / "c.txt"
    f.write_text("PyJWT==2.10.1\n", encoding="utf-8")
    assert constraints_file_pins_deps(f, ["pyjwt"])


def test_lock_file_uses_require_hashes_present(tmp_path: Path) -> None:
    f = tmp_path / "requirements.lock"
    f.write_text(
        "cryptography==49.0.0 \\\n    --hash=sha256:abc123\n", encoding="utf-8"
    )
    assert lock_file_uses_require_hashes(f)


def test_lock_file_uses_require_hashes_absent(tmp_path: Path) -> None:
    f = tmp_path / "requirements.lock"
    f.write_text("cryptography==49.0.0\n", encoding="utf-8")
    assert not lock_file_uses_require_hashes(f)


# ── SBOM declares the package and its licence (T34a) ────────────────────────


def _sbom_steps() -> list[dict[str, Any]]:
    steps: list[dict[str, Any]] = load_workflow(PIPY_YML)["jobs"]["sbom"]["steps"]
    return steps


def test_release_sbom_scans_the_wheel_not_the_checkout() -> None:
    """The SBOM scans the installed wheel, so it declares the package licence.

    A checkout scan catalogs only the workflow files' actions and never
    declares ``security-tests-m8`` or its MIT licence.
    """
    job = load_workflow(PIPY_YML)["jobs"]["sbom"]
    assert "id-token" not in job["permissions"]
    steps = _sbom_steps()
    assert not any(s.get("uses", "").startswith("actions/checkout@") for s in steps)
    install = next(s["run"] for s in steps if "--target sbom-root" in s.get("run", ""))
    assert "dist/*.whl" in install
    action = next(
        s for s in steps if s.get("uses", "").startswith("anchore/sbom-action@")
    )
    assert action["with"]["format"] == "spdx-json"
    assert action["with"]["path"] == "sbom-root"
    assert action["with"]["upload-release-assets"] is False
    names = [s.get("name", "") for s in steps]
    check = names.index("Check the SBOM declares this release under MIT")
    attach = names.index("Attach the SBOM to the release")
    assert steps.index(action) < check < attach
    assert '"MIT"' in steps[check]["run"]
    assert '"security-tests-m8"' in steps[check]["run"]
    assert "gh release upload" in steps[attach]["run"]


def test_pypi_publish_waits_for_the_checked_sbom() -> None:
    """PyPI publishes only after the SBOM is checked and attached."""
    needs = load_workflow(PIPY_YML)["jobs"]["pypi-publish"]["needs"]
    assert set(needs) == {"release-build", "sbom"}


def test_pyproject_declares_spdx_mit_license() -> None:
    """``pyproject.toml`` uses the SPDX expression, not a classifier (PEP 639)."""
    text = (REPO_ROOT / "pyproject.toml").read_text(encoding="utf-8")
    assert 'license = "MIT"' in text
    assert 'license-files = ["LICENSE"]' in text
    assert "License ::" not in text


def test_built_wheel_declares_the_mit_license_expression(tmp_path: Path) -> None:
    """The built wheel's METADATA names the SPDX licence and licence file."""
    subprocess.run(
        [sys.executable, "-m", "pip", "wheel", "--no-deps", "-w", str(tmp_path), "."],
        cwd=REPO_ROOT,
        check=True,
        capture_output=True,
    )
    wheel = next(tmp_path.glob("*.whl"))
    with zipfile.ZipFile(wheel) as zf:
        metadata = next(
            zf.read(n).decode("utf-8")
            for n in zf.namelist()
            if n.endswith(".dist-info/METADATA")
        )
    assert "License-Expression: MIT" in metadata
    assert "License-File: LICENSE" in metadata
    assert "License ::" not in metadata
