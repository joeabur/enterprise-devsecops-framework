"""Gate orchestration tests with a fake OPA/Cosign runner."""

from __future__ import annotations

import datetime as dt
import json
from pathlib import Path
from typing import Any

from tests.support import FIXTURE_POLICY, ROOT, copy_fixture

from devsecops_gate.gate import GateOptions, evaluate_gate, write_summary
from devsecops_gate.models import CommandResult

FULL_DIGEST = "sha256:" + "a" * 64
SUITE = {
    "secret": ("secret", "gitleaks/clean.json"),
    "sast": ("sast", "semgrep/clean.json"),
    "sca": ("sca", "trivy/sca-clean.json"),
    "iac": ("iac", "trivy/iac-clean.json"),
    "container": ("container", "trivy/sca-clean.json"),
}


def stage_results(
    results_dir: Path,
    *,
    fixtures: dict[str, str] | None = None,
    rcs: dict[str, int] | None = None,
    sbom_fixture: str | None = "sbom/valid.cdx.json",
    sbom_rc: int = 0,
) -> Path:
    results_dir.mkdir(parents=True, exist_ok=True)
    for name, (stem, default_fixture) in SUITE.items():
        fixture = (fixtures or {}).get(name, default_fixture)
        copy_fixture(fixture, results_dir / f"{stem}.json")
        (results_dir / f"{stem}.exit").write_text(f"{(rcs or {}).get(name, 0)}\n")
    if sbom_fixture is not None:
        copy_fixture(sbom_fixture, results_dir / "sbom.cdx.json")
        (results_dir / "sbom.exit").write_text(f"{sbom_rc}\n")
    else:
        for stale in ("sbom.cdx.json", "sbom.exit"):
            (results_dir / stale).unlink(missing_ok=True)
    return results_dir


def opa_decision(
    overall: str = "PASS",
    *,
    checks: dict[str, Any] | None = None,
    supply: dict[str, Any] | None = None,
) -> dict[str, Any]:
    return {
        "decision": overall,
        "checks": checks or {},
        "supply_chain": supply
        or {
            "sbom": {"decision": "PASS", "reason": "ok"},
            "signature": {"decision": "PASS", "reason": "verified"},
        },
    }


class FakeRunner:
    def __init__(
        self,
        *,
        opa_value: dict[str, Any] | None = None,
        opa_rc: int = 0,
        opa_stdout: str | None = None,
        cosign: CommandResult | None = None,
        cosign_by_issuer: dict[str, CommandResult] | None = None,
    ) -> None:
        self.opa_value = opa_value if opa_value is not None else opa_decision()
        self.opa_rc = opa_rc
        self.opa_stdout = opa_stdout
        self.cosign = cosign
        self.cosign_by_issuer = cosign_by_issuer
        self.calls: list[tuple[list[str], str | None]] = []

    def run(
        self, argv: list[str], *, input_text: str | None = None, timeout: int = 180
    ) -> CommandResult:
        self.calls.append((argv, input_text))
        if "verify" in argv:
            if self.cosign_by_issuer is not None:
                issuer = argv[argv.index("--certificate-oidc-issuer") + 1]
                if issuer in self.cosign_by_issuer:
                    return self.cosign_by_issuer[issuer]
                raise AssertionError(f"unexpected issuer {issuer}")
            if self.cosign is not None:
                return self.cosign
            return CommandResult(
                0, '[{"critical": {"type": "cosign container image signature"}}]', ""
            )
        if self.opa_stdout is not None:
            return CommandResult(self.opa_rc, self.opa_stdout, "opa stderr")
        envelope = {"result": [{"expressions": [{"value": self.opa_value}]}]}
        return CommandResult(self.opa_rc, json.dumps(envelope), "opa stderr")


def options(
    tmp_path: Path,
    runner: FakeRunner,
    *,
    policy: Path | None = None,
    image_ref: str | None = "ghcr.io/example/repo/demo-app",
    image_digest: str | None = FULL_DIGEST,
) -> GateOptions:
    return GateOptions(
        policy_path=policy or (FIXTURE_POLICY / "valid.yaml"),
        results_dir=stage_results(tmp_path / "scan-results"),
        opa_policy_dir=ROOT / "policies" / "opa",
        opa_image="opa-test",
        cosign_image="cosign-test",
        image_ref=image_ref,
        image_digest=image_digest,
        today=dt.date(2026, 12, 29),
        runner=runner,
    )


def opa_payload(runner: FakeRunner) -> dict[str, Any]:
    for argv, input_text in runner.calls:
        if "eval" in argv:
            assert input_text is not None
            payload: dict[str, Any] = json.loads(input_text)
            return payload
    raise AssertionError("OPA was not called")


def cosign_argv(runner: FakeRunner) -> list[str]:
    for argv, _ in runner.calls:
        if "verify" in argv:
            return argv
    raise AssertionError("cosign verify was not called")


def test_passing_evaluation_exits_zero_and_writes_summary(tmp_path: Path) -> None:
    runner = FakeRunner(opa_value=opa_decision("PASS"))
    opts = options(tmp_path, runner)
    evaluation = evaluate_gate(opts)
    assert evaluation.decision.value == "PASS"
    assert evaluation.exit_code == 0
    payload = opa_payload(runner)
    assert payload["today"] == "2026-12-29"
    assert set(payload["checks"]) == {"secret", "sast", "sca", "iac", "container"}
    assert all(check["status"] == "ok" for check in payload["checks"].values())
    assert payload["supply_chain"]["signature"]["status"] == "verified"
    assert payload["supply_chain"]["sbom"]["status"] == "ok"
    assert payload["supply_chain"]["sbom"]["component_count"] == 2

    json_path, md_path = write_summary(evaluation, tmp_path / "reports")
    summary = json.loads(json_path.read_text(encoding="utf-8"))
    assert summary["decision"] == "PASS"
    assert summary["exit_code"] == 0
    assert len(summary["metadata"]["policy_sha256"]) == 64
    assert payload["policy"]["version"] == 1
    assert summary["metadata"]["image"] == f"ghcr.io/example/repo/demo-app@{FULL_DIGEST}"
    text = md_path.read_text(encoding="utf-8")
    assert "Overall decision: PASS" in text
    assert "sbom" in text and "signature" in text


def test_failing_evaluation_exits_one(tmp_path: Path) -> None:
    evaluation = evaluate_gate(options(tmp_path, FakeRunner(opa_value=opa_decision("FAIL"))))
    assert evaluation.decision.value == "FAIL"
    assert evaluation.exit_code == 1


def test_error_and_not_assessed_exit_two(tmp_path: Path) -> None:
    error = evaluate_gate(options(tmp_path, FakeRunner(opa_value=opa_decision("ERROR"))))
    assert error.exit_code == 2
    other = tmp_path / "other"
    other.mkdir()
    not_assessed = evaluate_gate(options(other, FakeRunner(opa_value=opa_decision("NOT_ASSESSED"))))
    assert not_assessed.decision.value == "NOT_ASSESSED"
    assert not_assessed.exit_code == 2


def test_invalid_policy_is_error_without_calling_opa(tmp_path: Path) -> None:
    runner = FakeRunner()
    evaluation = evaluate_gate(
        options(tmp_path, runner, policy=FIXTURE_POLICY / "bad-threshold.yaml")
    )
    assert evaluation.decision.value == "ERROR"
    assert evaluation.exit_code == 2
    assert evaluation.error is not None and evaluation.error.startswith("policy_invalid:")
    assert runner.calls == []


def test_scanner_crash_is_passed_to_opa_as_error_status(tmp_path: Path) -> None:
    runner = FakeRunner(opa_value=opa_decision("ERROR"))
    opts = options(tmp_path, runner)
    stage_results(opts.results_dir, rcs={"sast": 2})
    evaluation = evaluate_gate(opts)
    payload = opa_payload(runner)
    assert payload["checks"]["sast"]["status"] == "error"
    assert "semgrep" in payload["checks"]["sast"]["detail"]
    assert payload["checks"]["secret"]["status"] == "ok"
    assert evaluation.decision.value == "ERROR"
    assert evaluation.exit_code == 2


def test_missing_and_malformed_scanner_results_are_error_status(tmp_path: Path) -> None:
    runner = FakeRunner(opa_value=opa_decision("ERROR"))
    opts = options(tmp_path, runner)
    (opts.results_dir / "sca.exit").unlink()
    (opts.results_dir / "iac.json").write_text("{not json", encoding="utf-8")
    evaluation = evaluate_gate(opts)
    payload = opa_payload(runner)
    assert payload["checks"]["sca"]["status"] == "error"
    assert "missing" in payload["checks"]["sca"]["detail"]
    assert payload["checks"]["iac"]["status"] == "error"
    assert "malformed" in payload["checks"]["iac"]["detail"]
    assert evaluation.exit_code == 2


def test_missing_and_malformed_sbom_are_reported(tmp_path: Path) -> None:
    runner = FakeRunner()
    opts = options(tmp_path, runner)
    stage_results(opts.results_dir, sbom_fixture=None)
    evaluate_gate(opts)
    payload = opa_payload(runner)
    assert payload["supply_chain"]["sbom"]["status"] == "missing"

    other = tmp_path / "other"
    runner2 = FakeRunner()
    opts2 = options(other, runner2)
    stage_results(opts2.results_dir, sbom_fixture="sbom/malformed.json")
    evaluate_gate(opts2)
    assert opa_payload(runner2)["supply_chain"]["sbom"]["status"] == "malformed"

    third = tmp_path / "third"
    runner3 = FakeRunner()
    opts3 = options(third, runner3)
    stage_results(opts3.results_dir, sbom_rc=2)
    evaluate_gate(opts3)
    payload3 = opa_payload(runner3)
    assert payload3["supply_chain"]["sbom"]["status"] == "error"
    assert "syft exited with code 2" in payload3["supply_chain"]["sbom"]["detail"]


def test_unsigned_image_is_classified_unsigned_and_sent_to_opa(tmp_path: Path) -> None:
    runner = FakeRunner(
        opa_value=opa_decision("FAIL"),
        cosign=CommandResult(
            1,
            "",
            "Error: no matching signatures: failed to verify signature: no signatures",
        ),
    )
    opts = options(tmp_path, runner)
    evaluation = evaluate_gate(opts)
    payload = opa_payload(runner)
    assert payload["supply_chain"]["signature"]["status"] == "unsigned"
    assert evaluation.decision.value == "FAIL"
    assert evaluation.exit_code == 1
    argv = cosign_argv(runner)
    assert f"ghcr.io/example/repo/demo-app@{FULL_DIGEST}" in argv
    assert "--certificate-oidc-issuer" in argv
    assert "--certificate-identity-regexp" in argv


def test_gitlab_signed_image_verifies_after_github_identity_mismatch(tmp_path: Path) -> None:
    runner = FakeRunner(
        opa_value=opa_decision("PASS"),
        cosign_by_issuer={
            "https://token.actions.githubusercontent.com": CommandResult(
                1,
                "",
                "Error: no matching signatures: none of the expected identities matched "
                "what was in the certificate, got subjects [https://gitlab.com/example]",
            ),
            "https://gitlab.com": CommandResult(0, '[{"critical": {}}]', ""),
        },
    )
    evaluation = evaluate_gate(
        options(tmp_path, runner, policy=ROOT / "policy" / "security-gates.yaml")
    )
    payload = opa_payload(runner)
    assert payload["supply_chain"]["signature"]["status"] == "verified"
    assert evaluation.decision.value == "PASS"
    issuers = [
        argv[argv.index("--certificate-oidc-issuer") + 1]
        for argv, _ in runner.calls
        if "verify" in argv
    ]
    assert issuers == ["https://token.actions.githubusercontent.com", "https://gitlab.com"]
    assert "https://gitlab.com" in payload["supply_chain"]["signature"]["detail"]


def test_wrong_identity_for_all_signers_is_invalid_not_pass(tmp_path: Path) -> None:
    mismatch = CommandResult(
        1,
        "",
        "Error: no matching signatures: none of the expected identities matched "
        "what was in the certificate, got subjects [https://evil.example]",
    )
    runner = FakeRunner(
        opa_value=opa_decision("FAIL"),
        cosign_by_issuer={
            "https://token.actions.githubusercontent.com": mismatch,
            "https://gitlab.com": mismatch,
        },
    )
    evaluation = evaluate_gate(
        options(tmp_path, runner, policy=ROOT / "policy" / "security-gates.yaml")
    )
    payload = opa_payload(runner)
    assert payload["supply_chain"]["signature"]["status"] == "invalid"
    assert evaluation.decision.value == "FAIL"
    verify_calls = [argv for argv, _ in runner.calls if "verify" in argv]
    assert len(verify_calls) == 2


def test_cosign_tool_error_and_malformed_output_are_errors(tmp_path: Path) -> None:
    runner = FakeRunner(
        opa_value=opa_decision("ERROR"),
        cosign=CommandResult(125, "", "docker: Cannot connect to the Docker daemon"),
    )
    opts = options(tmp_path, runner)
    evaluation = evaluate_gate(opts)
    assert opa_payload(runner)["supply_chain"]["signature"]["status"] == "error"
    assert evaluation.exit_code == 2

    other = tmp_path / "other"
    runner2 = FakeRunner(
        opa_value=opa_decision("ERROR"),
        cosign=CommandResult(0, "[]", ""),
    )
    opts2 = options(other, runner2)
    evaluation2 = evaluate_gate(opts2)
    assert opa_payload(runner2)["supply_chain"]["signature"]["status"] == "error"
    assert evaluation2.exit_code == 2


def test_missing_image_is_not_assessed_when_signature_required(tmp_path: Path) -> None:
    runner = FakeRunner(opa_value=opa_decision("NOT_ASSESSED"))
    opts = options(tmp_path, runner, image_ref=None, image_digest=None)
    evaluation = evaluate_gate(opts)
    payload = opa_payload(runner)
    assert payload["supply_chain"]["signature"]["status"] == "not_assessed"
    assert not any("verify" in argv for argv, _ in runner.calls)
    assert evaluation.exit_code == 2


def test_invalid_digest_and_partial_image_are_errors(tmp_path: Path) -> None:
    runner = FakeRunner(opa_value=opa_decision("ERROR"))
    opts = options(tmp_path, runner, image_digest="sha256:short")
    evaluate_gate(opts)
    assert opa_payload(runner)["supply_chain"]["signature"]["status"] == "error"

    other = tmp_path / "other"
    runner2 = FakeRunner(opa_value=opa_decision("ERROR"))
    opts2 = options(other, runner2, image_digest=None)
    evaluate_gate(opts2)
    assert opa_payload(runner2)["supply_chain"]["signature"]["status"] == "error"


def test_opa_failure_or_malformed_output_fails_closed(tmp_path: Path) -> None:
    runner = FakeRunner(opa_stdout="", opa_rc=1)
    evaluation = evaluate_gate(options(tmp_path, runner))
    assert evaluation.decision.value == "ERROR"
    assert evaluation.exit_code == 2
    assert evaluation.error is not None and evaluation.error.startswith("gate_error:")
    assert set(evaluation.checks) == {"secret", "sast", "sca", "iac", "container"}
    assert all(item["decision"] == "ERROR" for item in evaluation.checks.values())

    other = tmp_path / "other"
    runner2 = FakeRunner(opa_stdout="not json", opa_rc=0)
    evaluation2 = evaluate_gate(options(other, runner2))
    assert evaluation2.decision.value == "ERROR"
    assert evaluation2.exit_code == 2

    third = tmp_path / "third"
    runner3 = FakeRunner(
        opa_stdout=json.dumps({"result": [{"expressions": [{"value": {"decision": "MAYBE"}}]}]}),
        opa_rc=0,
    )
    evaluation3 = evaluate_gate(options(third, runner3))
    assert evaluation3.decision.value == "ERROR"
