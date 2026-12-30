"""Normaliser tests: passing fixture, failing fixture and test for every parser."""

from __future__ import annotations

from pathlib import Path

import pytest
from tests.support import FIXTURES

from devsecops_gate.models import GateError
from devsecops_gate.normalizers import scanners


def _fixture(relative: str) -> Path:
    return FIXTURES / relative


# ------------------------------------------------------------------ exit codes


def test_read_exit_code_accepts_integer_with_whitespace(tmp_path: Path) -> None:
    (tmp_path / "sca.exit").write_text(" 0\n", encoding="utf-8")
    assert scanners.read_exit_code(tmp_path, "sca") == 0


@pytest.mark.parametrize("content", ["", "abc", "1\n2", "1.0", "0; rm -rf /", "\u0661"])
def test_read_exit_code_rejects_malformed_values(tmp_path: Path, content: str) -> None:
    (tmp_path / "sca.exit").write_text(content, encoding="utf-8")
    with pytest.raises(GateError, match="malformed"):
        scanners.read_exit_code(tmp_path, "sca")


def test_read_exit_code_rejects_missing_file(tmp_path: Path) -> None:
    with pytest.raises(GateError, match="missing"):
        scanners.read_exit_code(tmp_path, "sca")


# -------------------------------------------------------------------- gitleaks


def test_gitleaks_clean_passes() -> None:
    assert scanners.parse_gitleaks(0, _fixture("gitleaks/clean.json")) == []


def test_gitleaks_finding_is_high_and_drops_secret_fields() -> None:
    findings = scanners.parse_gitleaks(1, _fixture("gitleaks/finding.json"))
    assert len(findings) == 1
    finding = findings[0]
    assert finding.check == "secret"
    assert finding.rule == "private-key"
    assert finding.severity == "high"
    assert finding.path == "examples/demo-app/key.pem"
    assert finding.line == 1
    serialised = str(finding) + str(finding.as_dict())
    assert "SHOULD_NEVER_APPEAR_IN_FINDINGS" not in serialised


@pytest.mark.parametrize("rc", [2, 126, 127, -9, 124])
def test_gitleaks_nonzero_error_exit_fails_closed(rc: int) -> None:
    with pytest.raises(GateError, match="exited with code"):
        scanners.parse_gitleaks(rc, _fixture("gitleaks/finding.json"))


@pytest.mark.parametrize(
    ("rc", "fixture"),
    [
        (0, "gitleaks/malformed.json"),
        (0, "gitleaks/not-list.json"),
        (0, "gitleaks/missing-rule.json"),
    ],
)
def test_gitleaks_malformed_report_fails_closed(rc: int, fixture: str) -> None:
    with pytest.raises(GateError):
        scanners.parse_gitleaks(rc, _fixture(fixture))


def test_gitleaks_missing_report_fails_closed(tmp_path: Path) -> None:
    with pytest.raises(GateError, match="missing"):
        scanners.parse_gitleaks(0, tmp_path / "absent.json")


# --------------------------------------------------------------------- semgrep


def test_semgrep_clean_passes() -> None:
    assert scanners.parse_semgrep(0, _fixture("semgrep/clean.json")) == []


@pytest.mark.parametrize(
    ("fixture", "severity"),
    [
        ("semgrep/finding-high.json", "high"),
        ("semgrep/finding-warning.json", "medium"),
        ("semgrep/finding-info.json", "low"),
    ],
)
def test_semgrep_severity_mapping(fixture: str, severity: str) -> None:
    findings = scanners.parse_semgrep(1, _fixture(fixture))
    assert len(findings) == 1
    assert findings[0].severity == severity
    assert findings[0].check == "sast"
    assert findings[0].path == "examples/demo-app/app.py"
    assert findings[0].line == 4


@pytest.mark.parametrize(
    ("rc", "fixture"),
    [
        (0, "semgrep/malformed-severity.json"),
        (0, "semgrep/scan-errors.json"),
        (0, "semgrep/malformed.json"),
        (0, "semgrep/not-object.json"),
        (0, "semgrep/missing-results.json"),
        (2, "semgrep/clean.json"),
        (124, "semgrep/clean.json"),
    ],
)
def test_semgrep_failures_fail_closed(rc: int, fixture: str) -> None:
    with pytest.raises(GateError):
        scanners.parse_semgrep(rc, _fixture(fixture))


# ----------------------------------------------------------------------- trivy


def test_trivy_sca_clean_passes() -> None:
    assert scanners.parse_trivy("sca", 0, _fixture("trivy/sca-clean.json")) == []


def test_trivy_sca_without_manifests_is_a_valid_empty_report() -> None:
    assert scanners.parse_trivy("sca", 0, _fixture("trivy/sca-no-manifests.json")) == []


def test_trivy_sca_finding() -> None:
    findings = scanners.parse_trivy("sca", 0, _fixture("trivy/sca-finding.json"))
    assert len(findings) == 1
    finding = findings[0]
    assert finding.check == "sca"
    assert finding.rule == "CVE-2026-0001"
    assert finding.severity == "high"
    assert finding.path == "examples/demo-app/requirements.txt"
    assert "demo-pkg 1.0.0" in finding.message
    assert "fixed in 1.0.1" in finding.message


def test_trivy_container_critical_finding() -> None:
    findings = scanners.parse_trivy("container", 0, _fixture("trivy/container-finding.json"))
    assert len(findings) == 1
    assert findings[0].check == "container"
    assert findings[0].severity == "critical"
    assert findings[0].rule == "CVE-2026-0002"


def test_trivy_unknown_severity_is_treated_as_high_not_ignored() -> None:
    findings = scanners.parse_trivy("container", 0, _fixture("trivy/unknown-severity.json"))
    assert len(findings) == 1
    assert findings[0].severity == "high"
    assert findings[0].rule == "TEMP-0000000-EXAMPLE"


def test_trivy_iac_finding_has_line_and_clean_low_is_kept() -> None:
    findings = scanners.parse_trivy("iac", 0, _fixture("trivy/iac-finding.json"))
    assert len(findings) == 1
    assert findings[0].rule == "AWS-0086"
    assert findings[0].severity == "high"
    assert findings[0].path == "terraform/main.tf"
    assert findings[0].line == 8

    low = scanners.parse_trivy("iac", 0, _fixture("trivy/iac-clean.json"))
    assert len(low) == 1
    assert low[0].severity == "low"


@pytest.mark.parametrize(
    ("check", "rc", "fixture"),
    [
        ("sca", 2, "trivy/sca-clean.json"),
        ("sca", 0, "trivy/malformed-severity.json"),
        ("sca", 0, "trivy/bad-results.json"),
        ("sca", 0, "trivy/malformed.json"),
        ("container", 0, "trivy/missing-results-container.json"),
        ("container", 1, "trivy/container-finding.json"),
        ("iac", 0, "trivy/malformed-severity.json"),
    ],
)
def test_trivy_failures_fail_closed(check: str, rc: int, fixture: str) -> None:
    with pytest.raises(GateError):
        scanners.parse_trivy(check, rc, _fixture(fixture))


# ------------------------------------------------------------------------ sbom


def test_sbom_valid_returns_component_count_and_hash() -> None:
    raw = _fixture("sbom/valid.cdx.json").read_bytes()
    import hashlib

    expected = hashlib.sha256(raw).hexdigest()
    info = scanners.parse_sbom(_fixture("sbom/valid.cdx.json"), expected)
    assert info.component_count == 2
    assert info.component_name == "demo-app"
    assert info.spec_version == "1.7"
    assert info.sha256 == expected


def test_sbom_empty_components_parses_and_opa_will_reject_it() -> None:
    info = scanners.parse_sbom(_fixture("sbom/empty.cdx.json"), "0" * 64)
    assert info.component_count == 0


@pytest.mark.parametrize(
    "fixture",
    [
        "sbom/missing-name.cdx.json",
        "sbom/bad-format.json",
        "sbom/malformed.json",
    ],
)
def test_sbom_malformed_fails_closed(fixture: str) -> None:
    with pytest.raises(GateError):
        scanners.parse_sbom(_fixture(fixture), "0" * 64)
