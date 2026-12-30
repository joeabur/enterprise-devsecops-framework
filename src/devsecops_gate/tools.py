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
) -> dict[str, Any]:
    """Evaluate ``data.devsecops.gate.decision`` with the pinned OPA container."""
    mounted = policy_dir.resolve()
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


def verify_image(
    runner: CommandRunner,
    *,
    cosign_image: str,
    image: str,
    issuer: str,
    identity_regexp: str,
    timeout: int = 180,
) -> dict[str, str]:
    """Verify a keyless Cosign signature and classify the outcome."""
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
    result = runner.run(argv, timeout=timeout)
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
    if "no signatures" in combined or "no matching signatures" in combined:
        return {"status": "unsigned", "detail": _tail(result.stderr or result.stdout)}
    detail = _tail(result.stderr or result.stdout)
    return {
        "status": "error",
        "detail": f"cosign verify failed (exit {result.returncode}): {detail}",
    }
