"""CLI behaviour: exit codes, report re-rendering and check-pins."""

from __future__ import annotations

import json
from pathlib import Path

from tests.support import FIXTURE_POLICY, ROOT

from devsecops_gate.cli import main


def test_evaluate_with_invalid_policy_exits_two_and_writes_report(
    tmp_path: Path, capsys: object
) -> None:
    out = tmp_path / "reports"
    code = main(
        [
            "evaluate",
            "--policy",
            str(FIXTURE_POLICY / "bad-threshold.yaml"),
            "--results-dir",
            str(tmp_path / "empty-results"),
            "--output-dir",
            str(out),
            "--opa-policy-dir",
            str(ROOT / "policies" / "opa"),
        ]
    )
    assert code == 2
    summary = json.loads((out / "security-summary.json").read_text(encoding="utf-8"))
    assert summary["decision"] == "ERROR"
    assert summary["exit_code"] == 2
    assert summary["error"].startswith("policy_invalid:")
    assert "Overall decision: ERROR" in (out / "security-summary.md").read_text(encoding="utf-8")


def test_report_subcommand_rerenders_markdown(tmp_path: Path) -> None:
    summary = {
        "decision": "PASS",
        "exit_code": 0,
        "error": None,
        "metadata": {"timestamp": "2026-12-29T00:00:00Z", "today": "2026-12-29"},
        "checks": {},
        "supply_chain": {},
    }
    path = tmp_path / "summary.json"
    path.write_text(json.dumps(summary), encoding="utf-8")
    out = tmp_path / "reports"
    assert main(["report", "--summary-json", str(path), "--output-dir", str(out)]) == 0
    text = (out / "security-summary.md").read_text(encoding="utf-8")
    assert "**Overall decision: PASS** (exit code 0)" in text


def test_report_subcommand_rejects_missing_or_malformed_json(tmp_path: Path) -> None:
    assert main(["report", "--summary-json", str(tmp_path / "missing.json")]) == 2
    bad = tmp_path / "bad.json"
    bad.write_text("{not json", encoding="utf-8")
    assert main(["report", "--summary-json", str(bad)]) == 2


def test_check_pins_cli_passes_on_repository() -> None:
    assert (
        main(
            [
                "check-pins",
                "--root",
                str(ROOT),
                "--lock",
                str(ROOT / "ci" / "tools.lock.yaml"),
            ]
        )
        == 0
    )


def test_check_pins_cli_fails_on_violation_and_missing_lock(tmp_path: Path) -> None:
    root = tmp_path / "repo"
    (root / ".github" / "workflows").mkdir(parents=True)
    (root / "ci").mkdir(parents=True)
    (root / "ci" / "tools.lock.yaml").write_text(
        "actions:\n"
        "  checkout:\n"
        "    ref: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1\n"
        "images:\n"
        "  python:\n"
        "    ref: python:3.12-slim@sha256:" + "0" * 64 + "\n",
        encoding="utf-8",
    )
    (root / ".github" / "workflows" / "ci.yml").write_text(
        "jobs:\n  x:\n    steps:\n      - uses: actions/checkout@v4\n", encoding="utf-8"
    )
    assert (
        main(["check-pins", "--root", str(root), "--lock", str(root / "ci" / "tools.lock.yaml")])
        == 1
    )
    assert main(["check-pins", "--root", str(root), "--lock", str(tmp_path / "missing.yaml")]) == 2
