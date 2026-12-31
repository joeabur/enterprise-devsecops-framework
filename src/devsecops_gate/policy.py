"""Load and strictly validate the single policy file."""

from __future__ import annotations

import datetime as dt
import hashlib
import re
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import yaml

from devsecops_gate.models import CHECK_NAMES, SEVERITIES

TOP_LEVEL_KEYS = {"version", "checks", "supply_chain", "exceptions"}
CHECK_KEYS = {"required", "fail_on_severity"}
SUPPLY_CHAIN_KEYS = {"sbom_required", "signature_required", "allowed_signers"}
SIGNER_KEYS = {"issuer", "identity_regexp"}
EXCEPTION_KEYS = {"id", "check", "rule", "path_prefix", "owner", "reason", "expires"}
DATE_RE = re.compile(r"^[0-9]{4}-[0-9]{2}-[0-9]{2}$")


class PolicyError(ValueError):
    """The policy file is missing, malformed or violates the schema."""


class _UniqueKeyLoader(yaml.SafeLoader):
    pass


def _construct_mapping(loader: _UniqueKeyLoader, node: yaml.MappingNode) -> dict[Any, Any]:
    mapping: dict[Any, Any] = {}
    for key_node, value_node in node.value:
        key = loader.construct_object(key_node, deep=True)
        if key in mapping:
            raise PolicyError(f"duplicate policy key: {key!r}")
        mapping[key] = loader.construct_object(value_node, deep=True)
    return mapping


_UniqueKeyLoader.add_constructor(yaml.resolver.BaseResolver.DEFAULT_MAPPING_TAG, _construct_mapping)


@dataclass(frozen=True)
class Policy:
    path: str
    sha256: str
    data: dict[str, Any]


def _expect_keys(obj: Any, expected: set[str], where: str) -> dict[str, Any]:
    if not isinstance(obj, dict):
        raise PolicyError(f"{where} must be a mapping")
    keys = set(obj)
    unknown = sorted(keys - expected)
    missing = sorted(expected - keys)
    if unknown:
        raise PolicyError(f"{where} has unknown keys: {', '.join(map(str, unknown))}")
    if missing:
        raise PolicyError(f"{where} is missing keys: {', '.join(missing)}")
    return obj


def _expect_string(value: Any, where: str, *, allow_empty: bool = False) -> str:
    if not isinstance(value, str):
        raise PolicyError(f"{where} must be a string")
    if not allow_empty and not value.strip():
        raise PolicyError(f"{where} must not be empty")
    return value


def _expect_bool(value: Any, where: str) -> bool:
    if not isinstance(value, bool):
        raise PolicyError(f"{where} must be a boolean")
    return value


def _parse_expiry(value: Any, where: str) -> str:
    if isinstance(value, dt.datetime):
        raise PolicyError(f"{where} must be a date (YYYY-MM-DD), not a timestamp")
    if isinstance(value, dt.date):
        return value.isoformat()
    if isinstance(value, str):
        if not DATE_RE.fullmatch(value):
            raise PolicyError(f"{where} must be YYYY-MM-DD, got {value!r}")
        try:
            return dt.date.fromisoformat(value).isoformat()
        except ValueError as exc:
            raise PolicyError(f"{where} is not a valid calendar date: {value!r}") from exc
    raise PolicyError(f"{where} must be a date (YYYY-MM-DD)")


def validate_policy(raw: Any, *, today: dt.date | None = None) -> dict[str, Any]:
    """Validate raw policy data and return a JSON-serialisable normalised copy.

    ``today`` is accepted for callers that want a policy loaded before a date
    check; expiry is evaluated by OPA, not rejected here.
    """
    del today
    data = _expect_keys(raw, TOP_LEVEL_KEYS, "policy")
    version = data["version"]
    if isinstance(version, bool) or not isinstance(version, int) or version != 1:
        raise PolicyError("policy.version must be the integer 1")

    checks = data["checks"]
    if not isinstance(checks, dict):
        raise PolicyError("policy.checks must be a mapping")
    unknown_checks = sorted(set(checks) - set(CHECK_NAMES))
    missing_checks = sorted(set(CHECK_NAMES) - set(checks))
    if unknown_checks:
        raise PolicyError(f"unknown check names: {', '.join(unknown_checks)}")
    if missing_checks:
        raise PolicyError(f"missing check definitions: {', '.join(missing_checks)}")
    normalised_checks: dict[str, dict[str, Any]] = {}
    for name in CHECK_NAMES:
        entry = _expect_keys(checks[name], CHECK_KEYS, f"checks.{name}")
        required = _expect_bool(entry["required"], f"checks.{name}.required")
        threshold = entry["fail_on_severity"]
        if not isinstance(threshold, str) or threshold not in SEVERITIES:
            raise PolicyError(
                f"checks.{name}.fail_on_severity must be one of {', '.join(SEVERITIES)}"
            )
        normalised_checks[name] = {"required": required, "fail_on_severity": threshold}

    supply = _expect_keys(data["supply_chain"], SUPPLY_CHAIN_KEYS, "policy.supply_chain")
    sbom_required = _expect_bool(supply["sbom_required"], "supply_chain.sbom_required")
    signature_required = _expect_bool(
        supply["signature_required"], "supply_chain.signature_required"
    )
    signers = supply["allowed_signers"]
    if not isinstance(signers, list) or not signers:
        raise PolicyError("supply_chain.allowed_signers must be a non-empty list")
    normalised_signers: list[dict[str, str]] = []
    for index, item in enumerate(signers):
        where = f"supply_chain.allowed_signers[{index}]"
        entry = _expect_keys(item, SIGNER_KEYS, where)
        issuer = _expect_string(entry["issuer"], f"{where}.issuer")
        if not issuer.startswith("https://"):
            raise PolicyError(f"{where}.issuer must be an https:// URL")
        identity = _expect_string(entry["identity_regexp"], f"{where}.identity_regexp")
        try:
            re.compile(identity)
        except re.error as exc:
            raise PolicyError(f"{where}.identity_regexp is not valid: {exc}") from exc
        normalised_signers.append({"issuer": issuer, "identity_regexp": identity})

    exceptions = data["exceptions"]
    if not isinstance(exceptions, list):
        raise PolicyError("policy.exceptions must be a list")
    seen_ids: set[str] = set()
    normalised_exceptions: list[dict[str, Any]] = []
    for index, item in enumerate(exceptions):
        where = f"exceptions[{index}]"
        entry = _expect_keys(item, EXCEPTION_KEYS, where)
        exception_id = _expect_string(entry["id"], f"{where}.id")
        if exception_id in seen_ids:
            raise PolicyError(f"duplicate exception id: {exception_id}")
        seen_ids.add(exception_id)
        check = _expect_string(entry["check"], f"{where}.check")
        if check not in CHECK_NAMES:
            raise PolicyError(f"{where}.check is not a known check: {check}")
        normalised_exceptions.append(
            {
                "id": exception_id,
                "check": check,
                "rule": _expect_string(entry["rule"], f"{where}.rule"),
                "path_prefix": _expect_string(
                    entry["path_prefix"], f"{where}.path_prefix", allow_empty=True
                ),
                "owner": _expect_string(entry["owner"], f"{where}.owner"),
                "reason": _expect_string(entry["reason"], f"{where}.reason"),
                "expires": _parse_expiry(entry["expires"], f"{where}.expires"),
            }
        )

    return {
        "version": 1,
        "checks": normalised_checks,
        "supply_chain": {
            "sbom_required": sbom_required,
            "signature_required": signature_required,
            "allowed_signers": normalised_signers,
        },
        "exceptions": normalised_exceptions,
    }


def load_policy(path: Path) -> Policy:
    try:
        text = path.read_text(encoding="utf-8")
    except OSError as exc:
        raise PolicyError(f"cannot read policy {path}: {exc}") from exc
    try:
        raw = yaml.load(text, Loader=_UniqueKeyLoader)  # noqa: S506 - SafeLoader subclass
    except PolicyError:
        raise
    except yaml.YAMLError as exc:
        raise PolicyError(f"policy is not valid YAML: {exc}") from exc
    except (ValueError, TypeError) as exc:
        raise PolicyError(f"policy contains an invalid value: {exc}") from exc
    data = validate_policy(raw)
    return Policy(
        path=str(path),
        sha256=hashlib.sha256(text.encode("utf-8")).hexdigest(),
        data=data,
    )
