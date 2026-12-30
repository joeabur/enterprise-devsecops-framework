"""Shared data types for the DevSecOps gate."""

from __future__ import annotations

from dataclasses import dataclass, field
from enum import StrEnum
from typing import Any

CHECK_NAMES: tuple[str, ...] = ("secret", "sast", "sca", "iac", "container")
SEVERITIES: tuple[str, ...] = ("info", "low", "medium", "high", "critical")
SEVERITY_RANK: dict[str, int] = {name: index for index, name in enumerate(SEVERITIES)}


class Status(StrEnum):
    PASS = "PASS"  # noqa: S105 - status label, not a password
    FAIL = "FAIL"
    ERROR = "ERROR"
    NOT_ASSESSED = "NOT_ASSESSED"
    SKIPPED = "SKIPPED"


class GateError(Exception):
    """A scanner output, tool invocation or policy failed; the gate fails closed."""


@dataclass(frozen=True)
class Finding:
    """A normalised scanner finding."""

    check: str
    rule: str
    severity: str
    path: str
    line: int | None = None
    message: str = ""

    def as_dict(self) -> dict[str, Any]:
        data: dict[str, Any] = {
            "check": self.check,
            "rule": self.rule,
            "severity": self.severity,
            "path": self.path,
            "message": self.message,
        }
        if self.line is not None:
            data["line"] = self.line
        return data


@dataclass(frozen=True)
class CommandResult:
    returncode: int
    stdout: str
    stderr: str


@dataclass(frozen=True)
class SbomInfo:
    component_count: int
    component_name: str
    sha256: str
    spec_version: str


@dataclass
class Evaluation:
    """Result of one gate evaluation before rendering."""

    decision: Status
    exit_code: int
    checks: dict[str, dict[str, Any]] = field(default_factory=dict)
    supply_chain: dict[str, dict[str, Any]] = field(default_factory=dict)
    metadata: dict[str, Any] = field(default_factory=dict)
    error: str | None = None


EXIT_CODES: dict[Status, int] = {
    Status.PASS: 0,
    Status.FAIL: 1,
    Status.ERROR: 2,
    Status.NOT_ASSESSED: 2,
    Status.SKIPPED: 0,
}
