"""Integration tests: real pinned tools (Docker required), no fakes for OPA."""

from __future__ import annotations

import datetime as dt
import json
import os
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path
from typing import Any

import pytest

from devsecops_gate import cli
from devsecops_gate.gate import GateOptions, evaluate_gate, write_summary
from devsecops_gate.models import CommandResult
from devsecops_gate.pins import load_lock
from devsecops_gate.tools import SubprocessRunner
from tests.support import FIXTURE_POLICY, ROOT, copy_fixture

pytestmark = pytest.mark.integration

DIGEST = "sha256:" + "a" * 64
CHECKS = {
    "secret": "gitleaks/clean.json",
    "sast": "semgrep/clean.json",
    "sca": "trivy/sca-clean.json",
    "iac": "trivy/iac-clean.json",
    "container": "trivy/sca-clean.json",
}


class RealOpaFakeCosignRunner:
    """Real Docker/OPA through SubprocessRunner; Cosign is a stub for gate tests."""

    def __init__(
        self,
        cosign: CommandResult | None = None,
        cosign_by_issuer: dict[str, CommandResult] | None = None,
    ) -> None:
        self._real = SubprocessRunner()
        self._cosign = cosign or CommandResult(
            0, '[{"critical": {"type": "cosign container image signature"}}]', ""
        )
        self._cosign_by_issuer = cosign_by_issuer
        self.opa_calls = 0

    def run(
        self, argv: list[str], *, input_text: str | None = None, timeout: int = 180
    ) -> CommandResult:
        if "verify" in argv:
            if self._cosign_by_issuer is not None:
                issuer = argv[argv.index("--certificate-oidc-issuer") + 1]
                return self._cosign_by_issuer[issuer]
            return self._cosign
        self.opa_calls += 1
        return self._real.run(argv, input_text=input_text, timeout=timeout)


def stage(
    results_dir: Path,
    *,
    fixtures: dict[str, str] | None = None,
    rcs: dict[str, int] | None = None,
) -> Path:
    results_dir.mkdir(parents=True, exist_ok=True)
    for name, default in CHECKS.items():
        copy_fixture((fixtures or {}).get(name, default), results_dir / f"{name}.json")
        (results_dir / f"{name}.exit").write_text(f"{(rcs or {}).get(name, 0)}\n")
    copy_fixture("sbom/valid.cdx.json", results_dir / "sbom.cdx.json")
    (results_dir / "sbom.exit").write_text("0\n")
    return results_dir


def make_options(
    tmp_path: Path,
    *,
    policy: Path | None = None,
    fixtures: dict[str, str] | None = None,
    rcs: dict[str, int] | None = None,
    cosign: CommandResult | None = None,
    cosign_by_issuer: dict[str, CommandResult] | None = None,
    today: dt.date = dt.date(2026, 12, 29),
) -> tuple[GateOptions, RealOpaFakeCosignRunner]:
    runner = RealOpaFakeCosignRunner(cosign, cosign_by_issuer)
    opts = GateOptions(
        policy_path=policy or (FIXTURE_POLICY / "valid.yaml"),
        results_dir=stage(tmp_path / "scan-results", fixtures=fixtures, rcs=rcs),
        opa_policy_dir=ROOT / "policies" / "opa",
        opa_image=cli.OPA_IMAGE,
        cosign_image=cli.COSIGN_IMAGE,
        image_ref="ghcr.io/example/repo/demo-app",
        image_digest=DIGEST,
        today=today,
        runner=runner,
    )
    return opts, runner


def test_real_opa_passes_clean_fixtures(tmp_path: Path) -> None:
    opts, runner = make_options(tmp_path)
    evaluation = evaluate_gate(opts)
    assert runner.opa_calls == 1
    assert evaluation.decision.value == "PASS", json.dumps(evaluation.checks, indent=2)
    assert evaluation.exit_code == 0
    assert evaluation.checks["iac"]["finding_count"] == 1
    assert evaluation.checks["iac"]["decision"] == "PASS"
    assert evaluation.supply_chain["signature"]["decision"] == "PASS"
    assert evaluation.supply_chain["sbom"]["decision"] == "PASS"
    assert evaluation.supply_chain["sbom"]["component_count"] == 2
    json_path, md_path = write_summary(evaluation, tmp_path / "reports")
    summary = json.loads(json_path.read_text(encoding="utf-8"))
    assert summary["decision"] == "PASS"
    assert "Overall decision: PASS" in md_path.read_text(encoding="utf-8")


def test_real_opa_fails_on_high_sast_finding(tmp_path: Path) -> None:
    opts, _ = make_options(
        tmp_path,
        fixtures={"sast": "semgrep/finding-high.json"},
        rcs={"sast": 1},
    )
    evaluation = evaluate_gate(opts)
    assert evaluation.decision.value == "FAIL"
    assert evaluation.exit_code == 1
    sast = evaluation.checks["sast"]
    assert sast["decision"] == "FAIL"
    assert sast["reason"] == "policy_violation"
    assert sast["finding_count"] == 1
    assert sast["violations"][0]["rule"] == "demo.no-eval-exec"


def test_real_opa_medium_sast_finding_passes_threshold(tmp_path: Path) -> None:
    opts, _ = make_options(
        tmp_path,
        fixtures={"sast": "semgrep/finding-warning.json"},
        rcs={"sast": 1},
    )
    evaluation = evaluate_gate(opts)
    assert evaluation.decision.value == "PASS", json.dumps(evaluation.checks, indent=2)
    assert evaluation.checks["sast"]["finding_count"] == 1
    assert evaluation.checks["sast"]["decision"] == "PASS"


def test_real_opa_critical_container_finding_fails(tmp_path: Path) -> None:
    opts, _ = make_options(tmp_path, fixtures={"container": "trivy/container-finding.json"})
    evaluation = evaluate_gate(opts)
    assert evaluation.decision.value == "FAIL"
    assert evaluation.checks["container"]["decision"] == "FAIL"


def test_real_opa_crashed_scanner_is_error(tmp_path: Path) -> None:
    opts, _ = make_options(tmp_path, rcs={"sca": 2})
    evaluation = evaluate_gate(opts)
    assert evaluation.decision.value == "ERROR"
    assert evaluation.exit_code == 2
    assert evaluation.checks["sca"]["decision"] == "ERROR"
    assert evaluation.checks["sca"]["reason"] == "scanner_status_error"
    assert evaluation.checks["secret"]["decision"] == "PASS"


def test_real_opa_honours_valid_exception(tmp_path: Path) -> None:
    opts, _ = make_options(
        tmp_path,
        policy=FIXTURE_POLICY / "valid.yaml",
        fixtures={"sca": "trivy/sca-finding.json"},
    )
    evaluation = evaluate_gate(opts)
    assert evaluation.decision.value == "PASS", json.dumps(evaluation.checks, indent=2)
    sca = evaluation.checks["sca"]
    assert sca["finding_count"] == 1
    assert sca["violations"] == []
    assert [item["id"] for item in sca["applied_exceptions"]] == ["EXC-TEST-001"]
    assert sca["expired_exceptions"] == []


def test_real_opa_expired_exception_does_not_apply(tmp_path: Path) -> None:
    opts, _ = make_options(
        tmp_path,
        policy=FIXTURE_POLICY / "expired-exception.yaml",
        fixtures={"sca": "trivy/sca-finding.json"},
    )
    evaluation = evaluate_gate(opts)
    assert evaluation.decision.value == "FAIL"
    sca = evaluation.checks["sca"]
    assert sca["applied_exceptions"] == []
    assert [item["id"] for item in sca["expired_exceptions"]] == ["EXC-TEST-001"]
    assert sca["reason"] == "policy_violation"


def test_real_opa_exception_does_not_match_other_rule_or_path(tmp_path: Path) -> None:
    other_rule = tmp_path / "rule"
    other_rule.mkdir()
    policy = (FIXTURE_POLICY / "valid.yaml").read_text(encoding="utf-8")
    (other_rule / "policy.yaml").write_text(
        policy.replace("CVE-2026-0001", "CVE-2099-9999"), encoding="utf-8"
    )
    opts, _ = make_options(
        tmp_path, policy=other_rule / "policy.yaml", fixtures={"sca": "trivy/sca-finding.json"}
    )
    evaluation = evaluate_gate(opts)
    assert evaluation.decision.value == "FAIL"
    assert evaluation.checks["sca"]["applied_exceptions"] == []

    other_path = tmp_path / "path"
    other_path.mkdir()
    (other_path / "policy.yaml").write_text(
        policy.replace("path_prefix: examples/demo-app/", "path_prefix: production/"),
        encoding="utf-8",
    )
    opts2, _ = make_options(
        tmp_path / "second",
        policy=other_path / "policy.yaml",
        fixtures={"sca": "trivy/sca-finding.json"},
    )
    evaluation2 = evaluate_gate(opts2)
    assert evaluation2.decision.value == "FAIL"


def test_real_opa_gitlab_signer_verifies_signed_image(tmp_path: Path) -> None:
    mismatch = CommandResult(
        1,
        "",
        "Error: no matching signatures: none of the expected identities matched "
        "what was in the certificate",
    )
    opts, _ = make_options(
        tmp_path,
        policy=ROOT / "policy" / "security-gates.yaml",
        cosign_by_issuer={
            "https://token.actions.githubusercontent.com": mismatch,
            "https://gitlab.com": CommandResult(
                0, '[{"critical": {"type": "cosign container image signature"}}]', ""
            ),
        },
    )
    evaluation = evaluate_gate(opts)
    assert evaluation.decision.value == "PASS", json.dumps(evaluation_summary(evaluation), indent=2)
    signature = evaluation.supply_chain["signature"]
    assert signature["decision"] == "PASS"
    assert signature["reason"] == "verified"
    assert "https://gitlab.com" in signature["detail"]


def test_real_opa_unsigned_image_fails(tmp_path: Path) -> None:
    opts, _ = make_options(
        tmp_path,
        cosign=CommandResult(1, "", "Error: no matching signatures: no signatures"),
    )
    evaluation = evaluate_gate(opts)
    assert evaluation.decision.value == "FAIL"
    assert evaluation.exit_code == 1
    signature = evaluation.supply_chain["signature"]
    assert signature["reason"] == "signature_missing"
    assert signature["decision"] == "FAIL"


def test_real_opa_cosign_outage_is_error_not_fail(tmp_path: Path) -> None:
    opts, _ = make_options(
        tmp_path,
        cosign=CommandResult(125, "", "docker: Cannot connect to the Docker daemon"),
    )
    evaluation = evaluate_gate(opts)
    assert evaluation.decision.value == "ERROR"
    assert evaluation.exit_code == 2
    signature = evaluation.supply_chain["signature"]
    assert signature["reason"] == "signature_verification_error"
    assert signature["decision"] == "ERROR"


def test_real_opa_missing_sbom_is_error(tmp_path: Path) -> None:
    opts, _ = make_options(tmp_path)
    (opts.results_dir / "sbom.cdx.json").unlink()
    evaluation = evaluate_gate(opts)
    assert evaluation.decision.value == "ERROR"
    sbom = evaluation.supply_chain["sbom"]
    assert sbom["reason"] == "sbom_missing"
    assert sbom["decision"] == "ERROR"


def _docker(argv: list[str], timeout: int = 900) -> subprocess.CompletedProcess[str]:
    return subprocess.run(argv, capture_output=True, text=True, check=False, timeout=timeout)


def test_real_scanners_and_real_opa_end_to_end(tmp_path: Path) -> None:
    if shutil.which("docker") is None:
        pytest.skip("docker is required for scanner integration tests")
    _, images = load_lock(ROOT / "ci" / "tools.lock.yaml")
    assert {"gitleaks", "semgrep", "trivy", "syft"} <= set(images)
    # The Docker VM (Colima) only shares paths under the repository, not the
    # pytest temp dir, so run the bind-mounted scanners in a repo-local temp dir.
    with tempfile.TemporaryDirectory(dir=ROOT, prefix=".scan-") as local:
        _run_scanners_and_gate(Path(local), images)


def _run_scanners_and_gate(local: Path, images: dict[str, Any]) -> None:
    results = local / "scan-results"
    results.mkdir()
    # Keep the Trivy vulnerability DB between local runs; a fresh download is
    # slow and mirror.gcr.io is unreliable from this machine. Gitignored.
    cache = ROOT / ".cache" / "trivy"
    cache.mkdir(parents=True, exist_ok=True)

    wrapper = [sys.executable, str(ROOT / "scripts" / "run_scanner.py")]
    commands = {
        "secret": [
            "docker",
            "run",
            "--rm",
            "-v",
            f"{ROOT}:/src:ro",
            "-v",
            f"{results}:/out",
            "-w",
            "/src",
            images["gitleaks"]["ref"],
            "dir",
            "examples/demo-app",
            "--report-format",
            "json",
            "--report-path",
            "/out/secret.json",
            "--exit-code",
            "1",
            "--no-banner",
            "--redact",
            "--max-target-megabytes",
            "10",
        ],
        "sast": [
            "docker",
            "run",
            "--rm",
            "-v",
            f"{ROOT}:/src:ro",
            "-v",
            f"{results}:/out",
            "-w",
            "/src",
            images["semgrep"]["ref"],
            "semgrep",
            "scan",
            "--config",
            "semgrep.yml",
            "--json",
            "--output",
            "/out/sast.json",
            "--metrics=off",
            "--disable-version-check",
            "--error",
            "examples/demo-app",
        ],
        "sca": [
            "docker",
            "run",
            "--rm",
            "-v",
            f"{ROOT}:/src:ro",
            "-v",
            f"{results}:/out",
            "-v",
            f"{cache}:/cache",
            "-w",
            "/src",
            images["trivy"]["ref"],
            "fs",
            "--scanners",
            "vuln",
            "--db-repository",
            "ghcr.io/aquasecurity/trivy-db:2",
            "--format",
            "json",
            "--output",
            "/out/sca.json",
            "--exit-code",
            "0",
            "--cache-dir",
            "/cache",
            "--quiet",
            "examples/demo-app",
        ],
        "iac": [
            "docker",
            "run",
            "--rm",
            "-v",
            f"{ROOT}:/src:ro",
            "-v",
            f"{results}:/out",
            "-v",
            f"{cache}:/cache",
            "-w",
            "/src",
            images["trivy"]["ref"],
            "config",
            "--format",
            "json",
            "--output",
            "/out/iac.json",
            "--exit-code",
            "0",
            "--cache-dir",
            "/cache",
            "--quiet",
            "examples",
        ],
    }
    for name, command in commands.items():
        completed = _docker(
            [*wrapper, "--name", name, "--output-dir", str(results), "--", *command]
        )
        assert completed.returncode == 0, completed.stderr
    # Build the demo image to exercise the non-root Dockerfile and SBOM path.
    build = _docker(
        [
            "docker",
            "build",
            "--pull",
            "-f",
            str(ROOT / "examples/demo-app/Dockerfile"),
            "-t",
            "devsecops-demo-app:test",
            str(ROOT / "examples/demo-app"),
        ]
    )
    assert build.returncode == 0, build.stderr[-2000:]
    # Syft runs in its own container and reads an exported docker archive
    # rather than the host daemon's image store or a (private) registry.
    archive = local / "demo-app.tar"
    saved = _docker(["docker", "save", "-o", str(archive), "devsecops-demo-app:test"])
    assert saved.returncode == 0, saved.stderr
    container_cmd = [
        *wrapper,
        "--name",
        "container",
        "--output-dir",
        str(results),
        "--",
        "docker",
        "run",
        "--rm",
        "-v",
        f"{local}:/in:ro",
        "-v",
        f"{results}:/out",
        "-v",
        f"{cache}:/cache",
        images["trivy"]["ref"],
        "image",
        "--input",
        "/in/demo-app.tar",
        "--db-repository",
        "ghcr.io/aquasecurity/trivy-db:2",
        "--format",
        "json",
        "--output",
        "/out/container.json",
        "--exit-code",
        "0",
        "--cache-dir",
        "/cache",
        "--quiet",
    ]
    container = _docker(container_cmd)
    assert container.returncode == 0, container.stderr
    sbom_cmd = [
        *wrapper,
        "--name",
        "sbom",
        "--output-dir",
        str(results),
        "--",
        "docker",
        "run",
        "--rm",
        "-v",
        f"{local}:/in:ro",
        "-v",
        f"{results}:/out",
        images["syft"]["ref"],
        "docker-archive:/in/demo-app.tar",
        "-o",
        "cyclonedx-json=/out/sbom.cdx.json",
        "--quiet",
    ]
    sbom = _docker(sbom_cmd)
    assert sbom.returncode == 0, sbom.stderr

    runner = RealOpaFakeCosignRunner()
    opts = GateOptions(
        policy_path=FIXTURE_POLICY / "no-signature.yaml",
        results_dir=results,
        opa_policy_dir=ROOT / "policies" / "opa",
        opa_image=cli.OPA_IMAGE,
        cosign_image=cli.COSIGN_IMAGE,
        today=dt.date(2026, 12, 29),
        runner=runner,
    )
    evaluation = evaluate_gate(opts)
    summary = evaluation_summary(evaluation)
    assert evaluation.decision.value == "PASS", json.dumps(summary, indent=2)
    assert runner.opa_calls == 1
    for name in ("secret", "sast", "sca", "iac", "container"):
        assert evaluation.checks[name]["decision"] == "PASS", (name, evaluation.checks[name])
    sbom = evaluation.supply_chain["sbom"]
    assert sbom["decision"] == "PASS", sbom
    assert sbom["reason"] == "ok", sbom
    assert sbom["component_count"] > 0
    assert evaluation.supply_chain["signature"]["reason"] == "not_required"


def evaluation_summary(evaluation: Any) -> dict[str, Any]:
    summary: dict[str, Any] = {
        "decision": evaluation.decision.value,
        "checks": evaluation.checks,
        "supply_chain": evaluation.supply_chain,
    }
    return summary


def test_gate_image_runs_self_contained_with_baked_binaries(tmp_path: Path) -> None:
    """The GitLab gate job builds this image and runs it with local OPA/Cosign."""
    if shutil.which("docker") is None:
        pytest.skip("docker is required for integration tests")
    _, images = load_lock(ROOT / "ci" / "tools.lock.yaml")
    tag = "devsecops-gate:integration"
    built = _docker(["docker", "build", "-f", str(ROOT / "Dockerfile"), "-t", tag, str(ROOT)])
    assert built.returncode == 0, built.stderr[-2000:]
    with tempfile.TemporaryDirectory(dir=ROOT, prefix=".scan-") as local:
        staged = stage(Path(local) / "scan-results")
        run = _docker(
            [
                "docker",
                "run",
                "--rm",
                "--user",
                f"{os.getuid()}:{os.getgid()}",
                "-v",
                f"{ROOT}:/src",
                "-w",
                "/src",
                tag,
                "evaluate",
                "--policy",
                str((FIXTURE_POLICY / "no-signature.yaml").relative_to(ROOT)),
                "--results-dir",
                str(staged.relative_to(ROOT)),
                "--output-dir",
                f"{Path(local).name}/reports",
                "--today",
                "2026-12-29",
            ]
        )
        assert run.returncode == 0, run.stdout + run.stderr
        assert "decision=PASS exit_code=0" in run.stdout
        report = Path(local) / "reports" / "security-summary.md"
        assert "Overall decision: PASS" in report.read_text(encoding="utf-8")
    assert "opa" in images and "cosign" in images and "syft" in images
