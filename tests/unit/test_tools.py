"""Local-binary mode for OPA/Cosign (the self-contained gate image used by GitLab)."""

from __future__ import annotations

import json
from pathlib import Path

from tests.support import ROOT

from devsecops_gate.models import CommandResult
from devsecops_gate.tools import run_opa, verify_image


class RecordingRunner:
    def __init__(self, result: CommandResult) -> None:
        self.result = result
        self.calls: list[tuple[list[str], str | None]] = []

    def run(
        self, argv: list[str], *, input_text: str | None = None, timeout: int = 180
    ) -> CommandResult:
        self.calls.append((argv, input_text))
        return self.result


def test_opa_local_binary_argv_has_no_docker_and_uses_absolute_path(tmp_path: Path) -> None:
    decision = {"decision": "PASS", "checks": {}, "supply_chain": {}}
    envelope = {"result": [{"expressions": [{"value": decision}]}]}
    runner = RecordingRunner(CommandResult(0, json.dumps(envelope), ""))
    opa_bin = tmp_path / "opa"
    result = run_opa(
        runner,
        opa_image="unused-image",
        policy_dir=ROOT / "policies" / "opa",
        payload={"policy": {}},
        opa_bin=opa_bin,
    )
    assert result == decision
    argv, input_text = runner.calls[0]
    assert argv[0] == str(opa_bin)
    assert "docker" not in argv
    assert argv[argv.index("--data") + 1] == str(
        (ROOT / "policies" / "opa" / "gate.rego").resolve()
    )
    parsed = json.loads(input_text or "null")
    assert parsed == {"policy": {}}


def test_cosign_local_binary_argv_pins_issuer_and_identity(tmp_path: Path) -> None:
    runner = RecordingRunner(CommandResult(0, '[{"critical": {}}]', ""))
    cosign_bin = tmp_path / "cosign"
    result = verify_image(
        runner,
        cosign_image="unused-image",
        image="ghcr.io/example/app@sha256:" + "a" * 64,
        signers=[
            {
                "issuer": "https://token.actions.githubusercontent.com",
                "identity_regexp": "^https://github\\.com/example/.+$",
            }
        ],
        cosign_bin=cosign_bin,
    )
    assert result["status"] == "verified"
    argv, _ = runner.calls[0]
    assert argv[0] == str(cosign_bin)
    assert "docker" not in argv
    assert argv[1] == "verify"
    assert "--certificate-oidc-issuer" in argv
    assert "--certificate-identity-regexp" in argv


def test_local_binary_missing_is_an_error_not_a_crash() -> None:
    from devsecops_gate.tools import SubprocessRunner

    runner = SubprocessRunner()
    result = verify_image(
        runner,
        cosign_image="unused-image",
        image="ghcr.io/example/app@sha256:" + "a" * 64,
        signers=[
            {
                "issuer": "https://token.actions.githubusercontent.com",
                "identity_regexp": "^https://github\\.com/example/.+$",
            }
        ],
        cosign_bin=Path("/definitely/not/a/real/cosign"),
    )
    assert result["status"] == "error"
    assert "command not found" in result["detail"]
