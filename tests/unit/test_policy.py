"""Policy schema validation: passing fixture, failing fixtures, expiry shape."""

from __future__ import annotations

from pathlib import Path

import pytest
from tests.support import FIXTURE_POLICY, ROOT

from devsecops_gate.policy import PolicyError, load_policy, validate_policy

INVALID_FIXTURES = [
    "unknown-top-key.yaml",
    "missing-check.yaml",
    "unknown-check.yaml",
    "bad-threshold.yaml",
    "bad-expiry.yaml",
    "timestamp-expiry.yaml",
    "duplicate-exception-id.yaml",
    "duplicate-yaml-key.yaml",
    "bad-issuer.yaml",
    "bad-regexp.yaml",
    "bad-signers-empty.yaml",
    "bad-signers-not-list.yaml",
    "bad-signer-extra-key.yaml",
    "bad-bool.yaml",
    "missing-owner.yaml",
    "not-mapping.yaml",
    "bad-yaml.yaml",
]


def test_repository_policy_is_valid() -> None:
    policy = load_policy(ROOT / "policy" / "security-gates.yaml")
    assert policy.data["version"] == 1
    assert set(policy.data["checks"]) == {"secret", "sast", "sca", "iac", "container"}
    assert all(check["required"] for check in policy.data["checks"].values())
    assert policy.data["supply_chain"]["signature_required"] is True
    signers = policy.data["supply_chain"]["allowed_signers"]
    assert [signer["issuer"] for signer in signers] == [
        "https://token.actions.githubusercontent.com",
        "https://gitlab.com",
    ]
    assert signers[1]["identity_regexp"] == (
        "^https://gitlab\\.com/joeabur/enterprise-devsecops-framework//"
        "\\.gitlab-ci\\.yml@refs/(heads|tags)/.+$"
    )
    assert len(policy.sha256) == 64


def test_valid_fixture_loads_and_normalises_dates() -> None:
    policy = load_policy(FIXTURE_POLICY / "valid.yaml")
    assert policy.data["exceptions"] == [
        {
            "id": "EXC-TEST-001",
            "check": "sca",
            "rule": "CVE-2026-0001",
            "path_prefix": "examples/demo-app/",
            "owner": "security-team",
            "reason": "upgrade tracked in ticket TEST-1",
            "expires": "2027-01-31",
        }
    ]
    assert policy.data["supply_chain"]["sbom_required"] is True
    assert policy.data["supply_chain"]["allowed_signers"] == [
        {
            "issuer": "https://token.actions.githubusercontent.com",
            "identity_regexp": "^https://github\\.com/example/repo/\\.github/workflows/.+$",
        }
    ]


def test_expired_exception_is_valid_policy_and_left_for_opa() -> None:
    # Expiry is enforced by OPA against input.today; loading an expired
    # exception is not a policy error and it is never silently dropped.
    policy = load_policy(FIXTURE_POLICY / "expired-exception.yaml")
    assert policy.data["exceptions"][0]["expires"] == "2026-01-01"


@pytest.mark.parametrize("name", INVALID_FIXTURES)
def test_invalid_policy_fixtures_raise(name: str) -> None:
    with pytest.raises(PolicyError):
        load_policy(FIXTURE_POLICY / name)


def test_missing_policy_file_raises(tmp_path: Path) -> None:
    with pytest.raises(PolicyError, match="cannot read policy"):
        load_policy(tmp_path / "missing.yaml")


def test_validate_policy_rejects_bool_version() -> None:
    with pytest.raises(PolicyError, match="version must be the integer 1"):
        validate_policy(
            {
                "version": True,
                "checks": {},
                "supply_chain": {},
                "exceptions": [],
            }
        )


def test_validate_policy_rejects_unknown_exception_check() -> None:
    policy = load_policy(FIXTURE_POLICY / "valid.yaml").data
    policy["exceptions"][0]["check"] = "dast"
    with pytest.raises(PolicyError, match="not a known check"):
        validate_policy(policy)


def test_validate_policy_requires_all_supply_chain_keys() -> None:
    policy = load_policy(FIXTURE_POLICY / "valid.yaml").data
    del policy["supply_chain"]["sbom_required"]
    with pytest.raises(PolicyError, match="missing keys"):
        validate_policy(policy)
