"""Local validation of the reusable GitLab templates (no real runner)."""

from __future__ import annotations

import subprocess
from pathlib import Path
from typing import Any

import yaml
from tests.support import ROOT

from devsecops_gate.pins import check_pins, load_lock

TEMPLATE = ROOT / "ci" / "gitlab" / "security.gitlab-ci.yml"
ROOT_PIPELINE = ROOT / ".gitlab-ci.yml"
HIDDEN_JOBS = [
    ".security:secret",
    ".security:sast",
    ".security:sca",
    ".security:iac",
    ".security:container",
    ".security:sbom-sign",
    ".security:gate",
    ".security:report",
]


def _load(path: Path) -> dict[str, Any]:
    data = yaml.safe_load(path.read_text(encoding="utf-8"))
    assert isinstance(data, dict)
    return data


def test_template_has_all_hidden_jobs_with_pinned_images_and_explicit_controls() -> None:
    _, images = load_lock(ROOT / "ci" / "tools.lock.yaml")
    locked = {entry["ref"] for entry in images.values()}
    template = _load(TEMPLATE)
    for name in HIDDEN_JOBS:
        job = template[name]
        assert job["stage"] in {"security-scan", "security-gate", "security-report"}
        assert job["allow_failure"] is False
        assert job["rules"], f"{name} must declare rules"
        image = job["image"]
        assert image["name"] in locked
        assert image["entrypoint"] == [""]
        assert job["artifacts"]["paths"]
        assert job["artifacts"]["when"] == "always"
        assert job["artifacts"]["expire_in"]
        assert job["script"]
    assert template[".security:gate"]["stage"] == "security-gate"
    assert template[".security:report"]["stage"] == "security-report"
    assert template[".security:gate"]["rules"][0]["when"] == "always"
    assert template[".security:report"]["rules"][0]["when"] == "always"


def test_template_variables_pin_scanner_images_and_match_lock() -> None:
    _, images = load_lock(ROOT / "ci" / "tools.lock.yaml")
    refs = {entry["ref"] for entry in images.values()}
    variables = _load(TEMPLATE)["variables"]
    for key, value in variables.items():
        if key.endswith("_IMAGE"):
            assert value in refs
    assert variables["SECURITY_GITLEAKS_IMAGE"] == images["gitleaks"]["ref"]
    assert variables["SECURITY_SEMGREP_IMAGE"] == images["semgrep"]["ref"]
    assert variables["SECURITY_TRIVY_IMAGE"] == images["trivy"]["ref"]
    assert variables["SECURITY_SYFT_IMAGE"] == images["syft"]["ref"]
    assert variables["SECURITY_COSIGN_IMAGE"] == images["cosign"]["ref"]
    assert check_pins(ROOT, ROOT / "ci" / "tools.lock.yaml") == []


def test_gitlab_sbom_sign_uses_gitlab_oidc_token_and_pinned_cosign() -> None:
    template = _load(TEMPLATE)
    job = template[".security:sbom-sign"]
    assert job["id_tokens"] == {"SIGSTORE_ID_TOKEN": {"aud": "sigstore"}}
    script = "\n".join(job["script"])
    assert '"$SECURITY_COSIGN_IMAGE" "$@"' in script
    assert "set -- sign --yes" in script
    assert "-e SIGSTORE_ID_TOKEN" in script
    assert "-e COSIGN_YES=true" in script
    assert "--registry-username" in script
    assert "--registry-password" in script
    assert "docker login" in script
    for name in HIDDEN_JOBS:
        if name != ".security:sbom-sign":
            assert "id_tokens" not in template[name], name


def test_template_has_no_allow_failure_true_or_continue_on_error() -> None:
    text = TEMPLATE.read_text(encoding="utf-8")
    data = _load(TEMPLATE)
    for name in HIDDEN_JOBS:
        assert data[name].get("allow_failure") is False, name
    assert "allow_failure: true" not in text
    assert "continue-on-error" not in text
    assert "|| true" not in text
    # Hidden templates must not define concrete jobs or stages.
    assert all(
        key.startswith(".") for key in data if isinstance(data[key], dict) and "script" in data[key]
    )


def test_template_scripts_are_valid_posix_shell() -> None:
    template = _load(TEMPLATE)
    for name in HIDDEN_JOBS:
        for index, script in enumerate(template[name]["script"]):
            completed = subprocess.run(
                ["sh", "-n"],
                input=script,
                text=True,
                capture_output=True,
                check=False,
            )
            assert completed.returncode == 0, f"{name}[{index}]: {completed.stderr}"


def test_template_mirrors_shared_policy_and_gate_contract() -> None:
    template = _load(TEMPLATE)
    gate_script = "\n".join(template[".security:gate"]["script"])
    assert '--policy "$SECURITY_POLICY_PATH"' in gate_script
    assert "--results-dir scan-results" in gate_script
    assert "--output-dir reports" in gate_script
    assert "security-summary.md" in gate_script
    assert "Dockerfile" in gate_script
    secret_script = "\n".join(template[".security:secret"]["script"])
    assert "--redact" in secret_script
    assert "scripts/run_scanner.sh secret scan-results --" in secret_script
    for name in ("sast", "sca", "iac", "container", "sbom"):
        assert f"scripts/run_scanner.sh {name} scan-results --" in "\n".join(
            template[f".security:{'sbom-sign' if name == 'sbom' else name}"]["script"]
        )


def test_root_gitlab_pipeline_includes_template_and_wires_every_job() -> None:
    root = _load(ROOT_PIPELINE)
    template = _load(TEMPLATE)
    assert {"local": "ci/gitlab/security.gitlab-ci.yml"} in root["include"]
    assert root["stages"] == ["security-scan", "security-gate", "security-report"]
    merged = {**template["variables"], **root["variables"]}
    assert merged["SECURITY_WORKDIR"] == "examples/demo-app"
    assert merged["SECURITY_IAC_DIRECTORY"] == "examples"
    assert merged["SECURITY_POLICY_PATH"] == "policy/security-gates.yaml"
    defined_stages = set(root["stages"])
    for hidden in HIDDEN_JOBS:
        assert template[hidden]["stage"] in defined_stages
    concrete = {key: value for key, value in root.items() if key.startswith("security:")}
    assert len(concrete) == len(HIDDEN_JOBS)
    for name, job in concrete.items():
        hidden = f".{name}"
        assert hidden in HIDDEN_JOBS
        assert job["extends"] == hidden
