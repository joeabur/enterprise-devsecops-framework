"""Markdown summary rendering from the structured summary JSON."""

from __future__ import annotations

from typing import Any

from devsecops_gate.report import render_markdown


def _summary() -> dict[str, Any]:
    return {
        "schema_version": 1,
        "decision": "FAIL",
        "exit_code": 1,
        "error": None,
        "metadata": {
            "timestamp": "2026-12-29T00:00:00Z",
            "today": "2026-12-29",
            "policy_path": "policy/security-gates.yaml",
            "policy_sha256": "a" * 64,
            "image": "ghcr.io/example/repo/demo-app@sha256:" + "b" * 64,
        },
        "checks": {
            "sca": {
                "decision": "FAIL",
                "reason": "policy_violation",
                "finding_count": 2,
                "by_severity": {"high": 1, "medium": 1},
                "violations": [
                    {
                        "check": "sca",
                        "rule": "CVE-2026-0001",
                        "severity": "high",
                        "path": "requirements.txt",
                        "line": 7,
                        "message": "pkg 1.0 | fixed in 1.0.1",
                    }
                ],
                "applied_exceptions": [
                    {
                        "id": "EXC-OLD",
                        "check": "sca",
                        "rule": "CVE-2025-0001",
                        "owner": "security-team",
                        "reason": "tracked",
                        "expires": "2026-01-01",
                    }
                ],
                "expired_exceptions": [
                    {
                        "id": "EXC-EXPIRED",
                        "check": "sca",
                        "rule": "CVE-2026-0002",
                        "owner": "security-team",
                        "reason": "tracked",
                        "expires": "2026-01-01",
                    }
                ],
                "detail": "",
            },
            "secret": {
                "decision": "PASS",
                "reason": "ok",
                "finding_count": 0,
                "violations": [],
                "applied_exceptions": [],
                "expired_exceptions": [],
                "detail": "",
            },
        },
        "supply_chain": {
            "sbom": {
                "decision": "PASS",
                "reason": "ok",
                "component_count": 2,
                "component_name": "demo-app",
                "sha256": "c" * 64,
            },
            "signature": {
                "decision": "FAIL",
                "reason": "signature_missing",
                "detail": "no matching signatures",
            },
        },
    }


def test_markdown_contains_decision_checks_violations_and_exceptions() -> None:
    text = render_markdown(_summary())
    assert "**Overall decision: FAIL** (exit code 1)" in text
    assert "2026-12-29T00:00:00Z" in text
    assert "`policy/security-gates.yaml`" in text
    assert "| sca | FAIL | policy_violation | 2 | 1 | 1 | 1 |" in text
    assert "| secret | PASS | ok | 0 | 0 | 0 | 0 |" in text
    assert "`CVE-2026-0001` (high) at `requirements.txt:7`" in text
    assert "pkg 1.0 \\| fixed in 1.0.1" in text
    assert "Applied: `EXC-OLD`" in text
    assert "**Expired (not honoured)**: `EXC-EXPIRED`" in text
    assert "| sbom | PASS | ok | 2 component(s), name=demo-app" in text
    assert "| signature | FAIL | signature_missing | no matching signatures |" in text


def test_markdown_reports_gate_error_and_unknown_supply_chain() -> None:
    summary: dict[str, Any] = {
        "decision": "ERROR",
        "exit_code": 2,
        "error": "gate_error: opa evaluation failed",
        "metadata": {},
        "checks": {},
        "supply_chain": {},
    }
    text = render_markdown(summary)
    assert "## Gate error" in text
    assert "gate_error: opa evaluation failed" in text
    assert "| sbom | UNKNOWN |" in text
    assert "| signature | UNKNOWN |" in text
