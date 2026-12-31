"""Invoke pinned OPA and Cosign containers (or a fake runner in tests)."""

from __future__ import annotations

import json
import subprocess
from pathlib import Path
from typing import Any, Protocol

from devsecops_gate.models import CommandResult, GateError

VALID_DECISIONS = {"PASS", "FAIL", "ERROR", "NOT_ASSESSED"}


class CommandRunner(Protocol):
    def run(
        self, argv: list[str], *, input_text: str | None = None, timeout: int = 180
    ) -> CommandResult: ...


class SubprocessRunner:
    """Run a fixed argv without a shell; failures become non-zero results."""

    def run(
        self, argv: list[str], *, input_text: str | None = None, timeout: int = 180
    ) -> CommandResult:
        try:
            completed = subprocess.run(  # noqa: S603 - fixed argv, never a shell
                argv,
                input=input_text,
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                timeout=timeout,
                check=False,
            )
        except FileNotFoundError:
            return CommandResult(127, "", f"command not found: {argv[0]}")
        except subprocess.TimeoutExpired as exc:
            stdout = exc.stdout if isinstance(exc.stdout, str) else ""
            return CommandResult(124, stdout, f"timed out after {timeout}s")
        return CommandResult(completed.returncode, completed.stdout, completed.stderr)


def _tail(text: str, limit: int = 400) -> str:
    compact = " ".join(text.split())
    return compact if len(compact) <= limit else compact[:limit] + "..."


def run_opa(
    runner: CommandRunner,
    *,
    opa_image: str,
    policy_dir: Path,
    payload: dict[str, Any],
    timeout: int = 120,
    opa_bin: Path | None = None,
) -> dict[str, Any]:
    """Evaluate ``data.devsecops.gate.decision`` with OPA.

    By default OPA runs in the digest-pinned container (GitHub-hosted runners
    provide Docker). When ``opa_bin`` is set, the OPA binary baked into the gate
    image is executed directly; this is how the GitLab gate job runs without a
    Docker socket.
    """
    mounted = policy_dir.resolve()
    if opa_bin is not None:
        argv = [
            str(opa_bin),
            "eval",
            "-I",
            "--format",
            "json",
            "--data",
            str((mounted / "gate.rego").resolve()),
            "data.devsecops.gate.decision",
        ]
    else:
        argv = [
            "docker",
            "run",
            "--rm",
            "-i",
            "-v",
            f"{mounted}:/policy:ro",
            opa_image,
            "eval",
            "-I",
            "--format",
            "json",
            "--data",
            "/policy/gate.rego",
            "data.devsecops.gate.decision",
        ]
    result = runner.run(argv, input_text=json.dumps(payload), timeout=timeout)
    if result.returncode != 0:
        raise GateError(f"opa evaluation failed (exit {result.returncode}): {_tail(result.stderr)}")
    try:
        envelope = json.loads(result.stdout)
        value = envelope["result"][0]["expressions"][0]["value"]
    except (json.JSONDecodeError, KeyError, IndexError, TypeError) as exc:
        raise GateError("opa evaluation returned malformed output") from exc
    if not isinstance(value, dict):
        raise GateError("opa evaluation returned a non-object decision")
    if value.get("decision") not in VALID_DECISIONS:
        raise GateError(f"opa evaluation returned an unknown decision: {value.get('decision')!r}")
    for key in ("checks", "supply_chain"):
        if not isinstance(value.get(key), dict):
            raise GateError(f"opa evaluation returned malformed {key}")
    return value


def _classify_cosign(result: CommandResult) -> dict[str, str]:
    if result.returncode == 0:
        try:
            payloads = json.loads(result.stdout)
        except json.JSONDecodeError:
            return {"status": "error", "detail": "cosign verify returned malformed JSON"}
        if not isinstance(payloads, list) or not payloads:
            return {"status": "error", "detail": "cosign verify returned no verification payload"}
        return {
            "status": "verified",
            "detail": f"{len(payloads)} signature verification payload(s)",
        }
    combined = f"{result.stdout}\n{result.stderr}".lower()
    if "none of the expected identities matched" in combined:
        return {
            "status": "invalid",
            "detail": _tail(result.stderr or result.stdout),
        }
    if "no signatures" in combined or "no matching signatures" in combined:
        return {"status": "unsigned", "detail": _tail(result.stderr or result.stdout)}
    detail = _tail(result.stderr or result.stdout)
    return {
        "status": "error",
        "detail": f"cosign verify failed (exit {result.returncode}): {detail}",
    }


def verify_image(
    runner: CommandRunner,
    *,
    cosign_image: str,
    image: str,
    signers: list[dict[str, str]],
    timeout: int = 180,
    cosign_bin: Path | None = None,
) -> dict[str, str]:
    """Verify a keyless Cosign signature against every allowed signer.

    Each policy signer pins an OIDC issuer and certificate identity regexp.
    Verification succeeds only if one signer verifies; a tool/parse error for
    any signer produces ``error`` (unless another signer already verified).
    An identity mismatch is ``invalid`` and an unsigned image is ``unsigned``.
    """
    if not signers:
        return {"status": "error", "detail": "no allowed signers configured"}
    outcomes: list[tuple[str, dict[str, str]]] = []
    for signer in signers:
        issuer = signer["issuer"]
        identity_regexp = signer["identity_regexp"]
        if cosign_bin is not None:
            argv = [
                str(cosign_bin),
                "verify",
                image,
                "--certificate-oidc-issuer",
                issuer,
                "--certificate-identity-regexp",
                identity_regexp,
            ]
        else:
            argv = [
                "docker",
                "run",
                "--rm",
                cosign_image,
                "verify",
                image,
                "--certificate-oidc-issuer",
                issuer,
                "--certificate-identity-regexp",
                identity_regexp,
            ]
        outcome = _classify_cosign(runner.run(argv, timeout=timeout))
        if outcome["status"] == "verified":
            return {**outcome, "detail": f"{issuer}: {outcome['detail']}"}
        outcomes.append((issuer, outcome))
    errors = [(issuer, item) for issuer, item in outcomes if item["status"] == "error"]
    if errors:
        detail = "; ".join(f"{issuer}: {item['detail']}" for issuer, item in errors)
        return {"status": "error", "detail": _tail(detail)}
    invalid = [(issuer, item) for issuer, item in outcomes if item["status"] == "invalid"]
    if invalid:
        detail = "; ".join(f"{issuer}: {item['detail']}" for issuer, item in invalid)
        return {"status": "invalid", "detail": _tail(detail)}
    detail = "; ".join(f"{issuer}: {item['detail']}" for issuer, item in outcomes)
    return {"status": "unsigned", "detail": _tail(detail)}
