"""Pin checker tests: pinned passing fixture and unpinned failing fixtures."""

from __future__ import annotations

import shutil
from pathlib import Path
from typing import Any

import pytest
import yaml
from tests.support import ROOT

from devsecops_gate import cli
from devsecops_gate.pins import PinConfigError, check_pins, load_lock

LOCK_PATH = ROOT / "ci" / "tools.lock.yaml"


def _refs() -> tuple[dict[str, Any], dict[str, Any]]:
    actions, images = load_lock(LOCK_PATH)
    return (
        {name: entry["ref"] for name, entry in actions.items()},
        {name: entry["ref"] for name, entry in images.items()},
    )


def _repo(
    tmp_path: Path,
    *,
    workflow: str | None = None,
    gitlab: str | None = None,
    dockerfile: str | None = None,
) -> Path:
    root = tmp_path / "repo"
    (root / "ci").mkdir(parents=True)
    shutil.copyfile(LOCK_PATH, root / "ci" / "tools.lock.yaml")
    if workflow is not None:
        path = root / ".github" / "workflows" / "ci.yml"
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(workflow, encoding="utf-8")
    if gitlab is not None:
        path = root / "ci" / "gitlab" / "security.yml"
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(gitlab, encoding="utf-8")
    if dockerfile is not None:
        (root / "Dockerfile").write_text(dockerfile, encoding="utf-8")
    return root


def _passing_workflow(actions: dict[str, str], images: dict[str, str]) -> str:
    return f"""name: passing
on: [push]
permissions: {{}}
env:
  GITLEAKS_IMAGE: {images["gitleaks"]}
jobs:
  build:
    runs-on: ubuntu-latest
    permissions:
      contents: read
    container: {images["python"]}
    steps:
      - uses: {actions["checkout"]}
        with:
          persist-credentials: false
      - uses: ./local-action
"""


def test_repository_pins_pass() -> None:
    assert check_pins(ROOT, LOCK_PATH) == []


def test_cli_default_images_match_lock_file() -> None:
    _, images = _refs()
    assert images["opa"] == cli.OPA_IMAGE
    assert images["cosign"] == cli.COSIGN_IMAGE


def test_pinned_fixtures_pass(tmp_path: Path) -> None:
    actions, images = _refs()
    root = _repo(
        tmp_path,
        workflow=_passing_workflow(actions, images),
        gitlab=f"variables:\n  X: '1'\n.security:\n  image:\n    name: {images['gitleaks']}\n",
        dockerfile=(
            f"FROM {images['python']} AS base\nFROM base AS final\nFROM scratch\nUSER 10001:10001\n"
        ),
    )
    assert check_pins(root, root / "ci" / "tools.lock.yaml") == []


def test_mutable_action_tag_fails(tmp_path: Path) -> None:
    actions, images = _refs()
    workflow = _passing_workflow(actions, images).replace(
        actions["checkout"], "actions/checkout@v7"
    )
    root = _repo(tmp_path, workflow=workflow)
    violations = check_pins(root, root / "ci" / "tools.lock.yaml")
    assert any("not pinned to a 40-hex SHA" in item for item in violations)


def test_pinned_action_missing_from_lock_fails(tmp_path: Path) -> None:
    actions, images = _refs()
    workflow = _passing_workflow(actions, images).replace(
        actions["checkout"], "actions/checkout@" + "0" * 40
    )
    root = _repo(tmp_path, workflow=workflow)
    violations = check_pins(root, root / "ci" / "tools.lock.yaml")
    assert any("not in ci/tools.lock.yaml" in item for item in violations)


def test_mutable_env_image_fails(tmp_path: Path) -> None:
    actions, images = _refs()
    workflow = _passing_workflow(actions, images).replace(
        images["gitleaks"], "ghcr.io/gitleaks/gitleaks:v8.30.1"
    )
    root = _repo(tmp_path, workflow=workflow)
    violations = check_pins(root, root / "ci" / "tools.lock.yaml")
    assert any("GITLEAKS_IMAGE" in item and "not digest-pinned" in item for item in violations)


def test_env_image_digest_not_in_lock_fails(tmp_path: Path) -> None:
    actions, images = _refs()
    workflow = _passing_workflow(actions, images).replace(
        images["gitleaks"], "ghcr.io/gitleaks/gitleaks:v8.30.1@sha256:" + "0" * 64
    )
    root = _repo(tmp_path, workflow=workflow)
    violations = check_pins(root, root / "ci" / "tools.lock.yaml")
    assert any("not in ci/tools.lock.yaml" in item for item in violations)


def test_unpinned_job_container_image_fails(tmp_path: Path) -> None:
    actions, images = _refs()
    workflow = _passing_workflow(actions, images).replace(
        f"container: {images['python']}", "container: python:3.12-slim"
    )
    root = _repo(tmp_path, workflow=workflow)
    violations = check_pins(root, root / "ci" / "tools.lock.yaml")
    assert any(
        "container" in item and "not pinned to a sha256 digest" in item for item in violations
    )


def test_docker_uses_reference_must_be_pinned(tmp_path: Path) -> None:
    actions, images = _refs()
    workflow = _passing_workflow(actions, images) + "      - uses: docker://alpine:3\n"
    root = _repo(tmp_path, workflow=workflow)
    violations = check_pins(root, root / "ci" / "tools.lock.yaml")
    assert any("docker://alpine:3" in item for item in violations)


def test_unpinned_gitlab_image_fails(tmp_path: Path) -> None:
    actions, images = _refs()
    root = _repo(
        tmp_path,
        workflow=_passing_workflow(actions, images),
        gitlab=".security:\n  image: aquasec/trivy:latest\n",
    )
    violations = check_pins(root, root / "ci" / "tools.lock.yaml")
    assert any("GitLab" not in item and "image" in item for item in violations)


def test_gitlab_variables_image_digest_is_checked(tmp_path: Path) -> None:
    actions, images = _refs()
    good = f"variables:\n  TRIVY_IMAGE: {images['trivy']}\n"
    root = _repo(tmp_path / "good", workflow=_passing_workflow(actions, images), gitlab=good)
    assert check_pins(root, root / "ci" / "tools.lock.yaml") == []
    bad = "variables:\n  TRIVY_IMAGE: aquasec/trivy:0.77.0\n"
    root = _repo(tmp_path / "bad", workflow=_passing_workflow(actions, images), gitlab=bad)
    violations = check_pins(root, root / "ci" / "tools.lock.yaml")
    assert any(
        "TRIVY_IMAGE" in item and "not pinned to a sha256 digest" in item for item in violations
    )


def test_unpinned_and_unknown_dockerfile_from_fail(tmp_path: Path) -> None:
    root = _repo(
        tmp_path,
        dockerfile=("FROM python:3.12-slim\nFROM python:3.12-slim@sha256:" + "0" * 64 + "\n"),
    )
    violations = check_pins(root, root / "ci" / "tools.lock.yaml")
    assert any("Dockerfile:1 FROM" in item and "not pinned" in item for item in violations)
    assert any(
        "Dockerfile:2 FROM" in item and "not in ci/tools.lock.yaml" in item for item in violations
    )


def test_invalid_workflow_yaml_is_a_violation(tmp_path: Path) -> None:
    root = _repo(tmp_path, workflow="on: [push\n")
    violations = check_pins(root, root / "ci" / "tools.lock.yaml")
    assert any("invalid YAML" in item for item in violations)


@pytest.mark.parametrize(
    "lock_text",
    [
        None,
        "actions: {}\nimages: {}\n",
        "actions:\n  x:\n    ref: actions/x@v1\nimages: {}\n",
        "images:\n  x:\n    ref: alpine:3\n",
        "not: [valid\n",
    ],
)
def test_missing_or_unpinned_lock_fails_configuration(
    tmp_path: Path, lock_text: str | None
) -> None:
    lock = tmp_path / "lock.yaml"
    if lock_text is None:
        with pytest.raises(PinConfigError):
            load_lock(lock)
    else:
        lock.write_text(lock_text, encoding="utf-8")
        with pytest.raises(PinConfigError):
            load_lock(lock)


def test_lock_yaml_loads_real_versions() -> None:
    actions, images = _refs()
    assert {"checkout", "setup-uv", "upload-artifact", "download-artifact"} <= set(actions)
    assert {
        "gitleaks",
        "semgrep",
        "trivy",
        "syft",
        "cosign",
        "opa",
        "uv",
        "python",
        "terraform",
    } <= set(images)
    raw = yaml.safe_load(LOCK_PATH.read_text(encoding="utf-8"))
    assert raw["actions"]["checkout"]["version"] == "v7.0.1"
