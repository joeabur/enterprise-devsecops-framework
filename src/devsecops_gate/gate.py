"""Gate orchestration: load results, run OPA, build the summary."""

from __future__ import annotations

import datetime as dt
import hashlib
import json
import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from devsecops_gate.models import CHECK_NAMES, Evaluation, GateError, Status
from devsecops_gate.normalizers import scanners
from devsecops_gate.policy import PolicyError, load_policy
from devsecops_gate.tools import CommandRunner, SubprocessRunner, run_opa, verify_image

DIGEST_RE = re.compile(r"^sha256:[0-9a-f]{64}$")
REPORT_FILES = {
    "secret": "secret.json",
    "sast": "sast.json",
    "sca": "sca.json",
    "iac": "iac.json",
    "container": "container.json",
}


@dataclass
class GateOptions:
    policy_path: Path
    results_dir: Path
    opa_policy_dir: Path
    opa_image: str
    cosign_image: str
    image_ref: str | None = None
    image_digest: str | None = None
    today: dt.date | None = None
    timeout: int = 180
    runner: CommandRunner = field(default_factory=SubprocessRunner)
    # Optional local binaries baked into the gate image (GitLab self-contained
    # gate job); when unset the pinned OPA/Cosign containers are used.
    opa_bin: Path | None = None
    cosign_bin: Path | None = None


def load_check(results_dir: Path, name: str) -> dict[str, Any]:
    """Return OPA check input; any scanner failure becomes status ``error``."""
    path = results_dir / REPORT_FILES[name]
    try:
        rc = scanners.read_exit_code(results_dir, name)
        if name == "secret":
            findings = scanners.parse_gitleaks(rc, path)
        elif name == "sast":
            findings = scanners.parse_semgrep(rc, path)
        else:
            findings = scanners.parse_trivy(name, rc, path)
    except GateError as exc:
        return {"status": "error", "detail": str(exc), "findings": []}
    return {"status": "ok", "detail": "", "findings": [f.as_dict() for f in findings]}


def load_sbom(results_dir: Path) -> dict[str, Any]:
    path = results_dir / "sbom.cdx.json"
    exit_path = results_dir / "sbom.exit"
    try:
        if exit_path.exists():
            rc = scanners.read_exit_code(results_dir, "sbom")
            if rc != 0:
                return {"status": "error", "detail": f"syft exited with code {rc}"}
        if not path.is_file():
            return {"status": "missing", "detail": "sbom.cdx.json was not produced"}
        raw = path.read_bytes()
        info = scanners.parse_sbom(path, hashlib.sha256(raw).hexdigest())
    except GateError as exc:
        return {"status": "malformed", "detail": str(exc)}
    return {
        "status": "ok",
        "detail": "",
        "component_count": info.component_count,
        "component_name": info.component_name,
        "sha256": info.sha256,
        "spec_version": info.spec_version,
    }


def _signature_input(options: GateOptions, policy_data: dict[str, Any]) -> dict[str, str]:
    required = policy_data["supply_chain"]["signature_required"]
    has_ref = bool(options.image_ref)
    has_digest = bool(options.image_digest)
    if not has_ref and not has_digest:
        if required:
            return {"status": "not_assessed", "detail": "no image reference/digest provided"}
        return {"status": "not_required", "detail": "signature not required"}
    if not has_ref or not has_digest:
        return {"status": "error", "detail": "both image reference and digest are required"}
    assert options.image_digest is not None
    if not DIGEST_RE.fullmatch(options.image_digest):
        return {"status": "error", "detail": f"invalid image digest: {options.image_digest!r}"}
    image = f"{options.image_ref}@{options.image_digest}"
    supply = policy_data["supply_chain"]
    try:
        return verify_image(
            options.runner,
            cosign_image=options.cosign_image,
            image=image,
            issuer=supply["allowed_issuer"],
            identity_regexp=supply["allowed_identity_regexp"],
            timeout=options.timeout,
            cosign_bin=options.cosign_bin,
        )
    except Exception as exc:
        return {"status": "error", "detail": f"cosign invocation failed: {exc}"}


def _exit_code(decision: Status) -> int:
    if decision in (Status.ERROR, Status.NOT_ASSESSED):
        return 2
    if decision is Status.FAIL:
        return 1
    return 0


def evaluate_gate(options: GateOptions) -> Evaluation:
    now = dt.datetime.now(dt.UTC)
    today = options.today or now.date()
    metadata: dict[str, Any] = {
        "timestamp": now.isoformat().replace("+00:00", "Z"),
        "today": today.isoformat(),
        "policy_path": str(options.policy_path),
        "policy_sha256": None,
        "image": None,
    }
    try:
        policy = load_policy(options.policy_path)
    except PolicyError as exc:
        return Evaluation(
            decision=Status.ERROR,
            exit_code=2,
            metadata=metadata,
            error=f"policy_invalid: {exc}",
        )
    metadata["policy_sha256"] = policy.sha256

    image: str | None = None
    if options.image_ref and options.image_digest:
        image = f"{options.image_ref}@{options.image_digest}"
    metadata["image"] = image

    checks_input = {name: load_check(options.results_dir, name) for name in CHECK_NAMES}
    sbom = load_sbom(options.results_dir)
    signature = _signature_input(options, policy.data)
    payload = {
        "policy": policy.data,
        "today": today.isoformat(),
        "checks": checks_input,
        "supply_chain": {"sbom": sbom, "signature": signature},
    }
    try:
        decision_obj = run_opa(
            options.runner,
            opa_image=options.opa_image,
            policy_dir=options.opa_policy_dir,
            payload=payload,
            timeout=options.timeout,
            opa_bin=options.opa_bin,
        )
    except GateError as exc:
        return Evaluation(
            decision=Status.ERROR,
            exit_code=2,
            metadata=metadata,
            checks=decision_obj_placeholder(checks_input),
            error=f"gate_error: {exc}",
        )
    decision = Status(decision_obj["decision"])
    checks = dict(decision_obj["checks"])
    supply = dict(decision_obj["supply_chain"])
    supply["sbom"] = {
        **supply.get("sbom", {}),
        "component_count": sbom.get("component_count"),
        "component_name": sbom.get("component_name"),
        "sha256": sbom.get("sha256"),
        "spec_version": sbom.get("spec_version"),
    }
    supply["signature"] = {**supply.get("signature", {}), "detail": signature.get("detail", "")}
    return Evaluation(
        decision=decision,
        exit_code=_exit_code(decision),
        checks=checks,
        supply_chain=supply,
        metadata=metadata,
    )


def decision_obj_placeholder(checks_input: dict[str, dict[str, Any]]) -> dict[str, dict[str, Any]]:
    """Minimal check entries used only when OPA itself could not be evaluated."""
    return {
        name: {
            "decision": "ERROR",
            "reason": "gate_evaluation_failed",
            "finding_count": 0,
            "by_severity": {},
            "violations": [],
            "applied_exceptions": [],
            "expired_exceptions": [],
            "detail": data.get("detail", ""),
        }
        for name, data in checks_input.items()
    }


def summary_from_evaluation(evaluation: Evaluation) -> dict[str, Any]:
    summary: dict[str, Any] = {
        "schema_version": 1,
        "decision": evaluation.decision.value,
        "exit_code": evaluation.exit_code,
        "error": evaluation.error,
        "metadata": evaluation.metadata,
        "checks": evaluation.checks,
        "supply_chain": evaluation.supply_chain,
    }
    return summary


def write_summary(evaluation: Evaluation, output_dir: Path) -> tuple[Path, Path]:
    from devsecops_gate.report import render_markdown

    summary = summary_from_evaluation(evaluation)
    output_dir.mkdir(parents=True, exist_ok=True)
    json_path = output_dir / "security-summary.json"
    md_path = output_dir / "security-summary.md"
    json_path.write_text(json.dumps(summary, indent=2, sort_keys=False) + "\n", encoding="utf-8")
    md_path.write_text(render_markdown(summary), encoding="utf-8")
    return json_path, md_path
