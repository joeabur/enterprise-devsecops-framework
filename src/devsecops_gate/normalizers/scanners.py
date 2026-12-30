"""Turn raw scanner output into normalised findings.

Every parser is fail-closed: a non-zero/unexpected exit code, missing file,
malformed JSON or an unknown severity raises :class:`GateError` so the gate
records ``ERROR`` instead of an empty (passing) finding list.
"""

from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Any

from devsecops_gate.models import SEVERITIES, Finding, GateError, SbomInfo

EXIT_RE = re.compile(r"^-?[0-9]+$")
SEMGREP_SEVERITY = {"ERROR": "high", "WARNING": "medium", "INFO": "low"}


def read_exit_code(results_dir: Path, name: str) -> int:
    path = results_dir / f"{name}.exit"
    try:
        text = path.read_text(encoding="utf-8").strip()
    except OSError as exc:
        raise GateError(f"{name}: exit status file is missing") from exc
    if not EXIT_RE.fullmatch(text):
        raise GateError(f"{name}: exit status file is malformed")
    return int(text)


def read_json(path: Path, tool: str) -> Any:
    try:
        raw = path.read_bytes()
    except OSError as exc:
        raise GateError(f"{tool}: report file is missing ({path.name})") from exc
    try:
        return json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise GateError(f"{tool}: report is malformed JSON") from exc


def _severity(value: Any, tool: str) -> str:
    if not isinstance(value, str):
        raise GateError(f"{tool}: malformed severity {value!r}")
    lowered = value.strip().lower()
    # Trivy emits UNKNOWN for advisories without an assigned severity (for
    # example TEMP-* placeholders). Never treat "unrated" as low: fail closed
    # by ranking it as high so it blocks high/critical thresholds.
    if lowered == "unknown":
        return "high"
    if lowered not in SEVERITIES:
        raise GateError(f"{tool}: malformed severity {value!r}")
    return lowered


def _line(value: Any) -> int | None:
    if isinstance(value, bool):
        return None
    if isinstance(value, int) and value > 0:
        return value
    return None


def parse_gitleaks(rc: int, report_path: Path) -> list[Finding]:
    if rc not in (0, 1):
        raise GateError(f"gitleaks: scanner exited with code {rc}")
    data = read_json(report_path, "gitleaks")
    if not isinstance(data, list):
        raise GateError("gitleaks: report must be a JSON list")
    findings: list[Finding] = []
    for item in data:
        if not isinstance(item, dict):
            raise GateError("gitleaks: finding is not an object")
        rule = item.get("RuleID")
        location = item.get("File")
        if not isinstance(rule, str) or not rule or not isinstance(location, str) or not location:
            raise GateError("gitleaks: finding is missing RuleID or File")
        description = item.get("Description")
        message = description if isinstance(description, str) else ""
        # Deliberately never copy Secret/Match from the report.
        findings.append(
            Finding(
                check="secret",
                rule=rule,
                severity="high",
                path=location,
                line=_line(item.get("StartLine")),
                message=message,
            )
        )
    return findings


def parse_semgrep(rc: int, report_path: Path) -> list[Finding]:
    if rc not in (0, 1):
        raise GateError(f"semgrep: scanner exited with code {rc}")
    data = read_json(report_path, "semgrep")
    if not isinstance(data, dict):
        raise GateError("semgrep: report must be a JSON object")
    errors = data.get("errors", [])
    if not isinstance(errors, list) or errors:
        raise GateError("semgrep: report contains scan errors")
    results = data.get("results")
    if not isinstance(results, list):
        raise GateError("semgrep: report is missing results")
    findings: list[Finding] = []
    for item in results:
        if not isinstance(item, dict):
            raise GateError("semgrep: finding is not an object")
        rule = item.get("check_id")
        location = item.get("path")
        extra = item.get("extra")
        start = item.get("start")
        if not isinstance(rule, str) or not rule:
            raise GateError("semgrep: finding is missing check_id")
        if not isinstance(location, str) or not location:
            raise GateError("semgrep: finding is missing path")
        if not isinstance(extra, dict) or not isinstance(start, dict):
            raise GateError("semgrep: finding is missing extra/start")
        raw_severity = extra.get("severity")
        if not isinstance(raw_severity, str) or raw_severity.upper() not in SEMGREP_SEVERITY:
            raise GateError(f"semgrep: malformed severity {raw_severity!r}")
        message = extra.get("message")
        findings.append(
            Finding(
                check="sast",
                rule=rule,
                severity=SEMGREP_SEVERITY[raw_severity.upper()],
                path=location,
                line=_line(start.get("line")),
                message=message if isinstance(message, str) else "",
            )
        )
    return findings


def parse_trivy(check: str, rc: int, report_path: Path) -> list[Finding]:
    if rc != 0:
        raise GateError(f"trivy ({check}): scanner exited with code {rc}")
    data = read_json(report_path, f"trivy ({check})")
    if not isinstance(data, dict):
        raise GateError(f"trivy ({check}): report must be a JSON object")
    if "Results" not in data:
        # Trivy fs omits Results when the target has no dependency manifests.
        # Only that exact, valid report shape counts as "no findings".
        if check == "sca" and data.get("ArtifactType") == "filesystem":
            return []
        raise GateError(f"trivy ({check}): report is missing Results")
    results = data["Results"]
    if not isinstance(results, list):
        raise GateError(f"trivy ({check}): Results is not a list")
    findings: list[Finding] = []
    for result in results:
        if not isinstance(result, dict):
            raise GateError(f"trivy ({check}): result is not an object")
        target = result.get("Target")
        target_str = target if isinstance(target, str) and target else "unknown"
        if check in ("sca", "container"):
            vulns = result.get("Vulnerabilities")
            if vulns is None:
                vulns = []
            if not isinstance(vulns, list):
                raise GateError(f"trivy ({check}): Vulnerabilities is not a list")
            for vuln in vulns:
                if not isinstance(vuln, dict):
                    raise GateError(f"trivy ({check}): vulnerability is not an object")
                vuln_id = vuln.get("VulnerabilityID")
                if not isinstance(vuln_id, str) or not vuln_id:
                    raise GateError(f"trivy ({check}): vulnerability is missing ID")
                severity = _severity(vuln.get("Severity"), f"trivy ({check})")
                pkg = vuln.get("PkgName") if isinstance(vuln.get("PkgName"), str) else "?"
                installed = (
                    vuln.get("InstalledVersion")
                    if isinstance(vuln.get("InstalledVersion"), str)
                    else "?"
                )
                fixed = (
                    vuln.get("FixedVersion") if isinstance(vuln.get("FixedVersion"), str) else ""
                )
                title = vuln.get("Title") if isinstance(vuln.get("Title"), str) else ""
                detail = f"{pkg} {installed}"
                if fixed:
                    detail += f" (fixed in {fixed})"
                if title:
                    detail += f": {title}"
                findings.append(
                    Finding(
                        check=check,
                        rule=vuln_id,
                        severity=severity,
                        path=target_str,
                        message=detail,
                    )
                )
        else:
            misconfigs = result.get("Misconfigurations")
            if misconfigs is None:
                misconfigs = []
            if not isinstance(misconfigs, list):
                raise GateError(f"trivy ({check}): Misconfigurations is not a list")
            for misconfig in misconfigs:
                if not isinstance(misconfig, dict):
                    raise GateError(f"trivy ({check}): misconfiguration is not an object")
                rule = misconfig.get("ID")
                if not isinstance(rule, str) or not rule:
                    raise GateError(f"trivy ({check}): misconfiguration is missing ID")
                severity = _severity(misconfig.get("Severity"), f"trivy ({check})")
                cause = misconfig.get("CauseMetadata")
                line = _line(cause.get("StartLine")) if isinstance(cause, dict) else None
                message = misconfig.get("Message") or misconfig.get("Title") or ""
                findings.append(
                    Finding(
                        check=check,
                        rule=rule,
                        severity=severity,
                        path=target_str,
                        line=line,
                        message=message if isinstance(message, str) else "",
                    )
                )
    return findings


def parse_sbom(report_path: Path, sha256: str) -> SbomInfo:
    data = read_json(report_path, "syft")
    if not isinstance(data, dict):
        raise GateError("syft: SBOM must be a JSON object")
    if data.get("bomFormat") != "CycloneDX":
        raise GateError("syft: SBOM is not CycloneDX")
    spec_version = data.get("specVersion")
    if not isinstance(spec_version, str) or not spec_version:
        raise GateError("syft: SBOM is missing specVersion")
    components = data.get("components")
    if not isinstance(components, list):
        raise GateError("syft: SBOM is missing components")
    metadata = data.get("metadata")
    component = metadata.get("component") if isinstance(metadata, dict) else None
    name = ""
    if isinstance(component, dict):
        for key in ("name", "purl"):
            value = component.get(key)
            if isinstance(value, str) and value:
                name = value
                break
    if not name:
        raise GateError("syft: SBOM is missing the scanned component name")
    return SbomInfo(
        component_count=len(components),
        component_name=name,
        sha256=sha256,
        spec_version=spec_version,
    )
