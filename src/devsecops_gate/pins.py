"""Fail-closed pin checks for GitHub Actions, container images and the lock file."""

from __future__ import annotations

import re
from pathlib import Path
from typing import Any

import yaml

ACTION_REF_RE = re.compile(r"^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+(/[A-Za-z0-9_./-]+)?@[0-9a-f]{40}$")
IMAGE_REF_RE = re.compile(r"^[a-z0-9][a-z0-9._/-]*(:[A-Za-z0-9._-]+)?@sha256:[0-9a-f]{64}$")
DIGEST_IMAGE_RE = re.compile(r"@sha256:[0-9a-f]{64}$")
SKIP_DIRS = {".git", ".venv", "venv", "node_modules", "__pycache__", ".mypy_cache", ".ruff_cache"}


class PinConfigError(ValueError):
    """The lock file is missing or malformed."""


def load_lock(lock_path: Path) -> tuple[dict[str, Any], dict[str, Any]]:
    try:
        raw = yaml.safe_load(lock_path.read_text(encoding="utf-8"))
    except (OSError, yaml.YAMLError) as exc:
        raise PinConfigError(f"cannot read lock file {lock_path}: {exc}") from exc
    if not isinstance(raw, dict):
        raise PinConfigError("lock file must be a mapping")
    actions = raw.get("actions")
    images = raw.get("images")
    if not isinstance(actions, dict) or not isinstance(images, dict):
        raise PinConfigError("lock file must define 'actions' and 'images' mappings")
    if not actions or not images:
        raise PinConfigError("lock file must pin at least one action and one image")
    for name, entry in actions.items():
        ref = entry.get("ref") if isinstance(entry, dict) else None
        if not isinstance(ref, str) or not ACTION_REF_RE.fullmatch(ref):
            raise PinConfigError(f"lock action {name!r} is not pinned to a 40-hex commit SHA")
    for name, entry in images.items():
        ref = entry.get("ref") if isinstance(entry, dict) else None
        if not isinstance(ref, str) or not IMAGE_REF_RE.fullmatch(ref):
            raise PinConfigError(f"lock image {name!r} is not pinned to a sha256 digest")
    return actions, images


def _walk_uses(node: Any, where: str, locked_actions: set[str], violations: list[str]) -> None:
    if isinstance(node, dict):
        for key, value in node.items():
            if key == "uses" and isinstance(value, str):
                if value.startswith("./"):
                    continue
                if not ACTION_REF_RE.fullmatch(value):
                    violations.append(f"{where}: action {value!r} is not pinned to a 40-hex SHA")
                elif value not in locked_actions:
                    violations.append(f"{where}: action {value!r} is not in ci/tools.lock.yaml")
            else:
                _walk_uses(value, where, locked_actions, violations)
    elif isinstance(node, list):
        for item in node:
            _walk_uses(item, where, locked_actions, violations)


def _walk_env(node: Any, where: str, locked_images: set[str], violations: list[str]) -> None:
    if isinstance(node, dict):
        for key, value in node.items():
            if key == "env" and isinstance(value, dict):
                for env_key, env_value in value.items():
                    if str(env_key).endswith("_IMAGE") and isinstance(env_value, str):
                        if not DIGEST_IMAGE_RE.search(env_value):
                            violations.append(
                                f"{where}: env {env_key} image {env_value!r} is not digest-pinned"
                            )
                        elif env_value not in locked_images:
                            violations.append(
                                f"{where}: env {env_key} image {env_value!r} is not in "
                                "ci/tools.lock.yaml"
                            )
            else:
                _walk_env(value, where, locked_images, violations)
    elif isinstance(node, list):
        for item in node:
            _walk_env(item, where, locked_images, violations)


def _check_image_ref(
    value: str, where: str, locked_images: set[str], violations: list[str]
) -> None:
    if not DIGEST_IMAGE_RE.search(value):
        violations.append(f"{where}: image {value!r} is not pinned to a sha256 digest")
    elif value not in locked_images:
        violations.append(f"{where}: image {value!r} is not in ci/tools.lock.yaml")


def _check_workflow(
    path: Path, root: Path, locked_actions: set[str], locked_images: set[str]
) -> list[str]:
    violations: list[str] = []
    where = str(path.relative_to(root))
    try:
        data = yaml.safe_load(path.read_text(encoding="utf-8"))
    except yaml.YAMLError as exc:
        return [f"{where}: invalid YAML: {exc}"]
    if not isinstance(data, dict):
        return [f"{where}: workflow must be a mapping"]
    _walk_uses(data, where, locked_actions, violations)
    _walk_env(data, where, locked_images, violations)
    jobs = data.get("jobs")
    if isinstance(jobs, dict):
        for job_name, job in jobs.items():
            if not isinstance(job, dict):
                continue
            container = job.get("container")
            if isinstance(container, str):
                _check_image_ref(
                    container, f"{where}:{job_name}.container", locked_images, violations
                )
            elif isinstance(container, dict) and isinstance(container.get("image"), str):
                _check_image_ref(
                    container["image"], f"{where}:{job_name}.container", locked_images, violations
                )
            services = job.get("services")
            if isinstance(services, dict):
                for svc_name, svc in services.items():
                    if isinstance(svc, dict) and isinstance(svc.get("image"), str):
                        _check_image_ref(
                            svc["image"],
                            f"{where}:{job_name}.services.{svc_name}",
                            locked_images,
                            violations,
                        )
    return violations


def _check_gitlab(path: Path, root: Path, locked_images: set[str]) -> list[str]:
    violations: list[str] = []
    where = str(path.relative_to(root))
    try:
        data = yaml.safe_load(path.read_text(encoding="utf-8"))
    except yaml.YAMLError as exc:
        return [f"{where}: invalid YAML: {exc}"]
    if not isinstance(data, dict):
        return [f"{where}: GitLab CI template must be a mapping"]

    def walk(node: Any, scope: str) -> None:
        if isinstance(node, dict):
            for key, value in node.items():
                if key == "image":
                    ref = value if isinstance(value, str) else None
                    if isinstance(value, dict):
                        ref = value.get("name") if isinstance(value.get("name"), str) else None
                    if ref is not None:
                        _check_image_ref(ref, f"{where}:{scope}", locked_images, violations)
                elif key == "variables" and isinstance(value, dict):
                    for env_key, env_value in value.items():
                        if str(env_key).endswith("_IMAGE") and isinstance(env_value, str):
                            _check_image_ref(
                                env_value,
                                f"{where}:{scope}.{env_key}",
                                locked_images,
                                violations,
                            )
                elif isinstance(value, (dict, list)):
                    walk(value, f"{scope}.{key}" if scope else str(key))
        elif isinstance(node, list):
            for item in node:
                walk(item, scope)

    walk(data, "")
    return violations


def _check_dockerfile(path: Path, root: Path, locked_images: set[str]) -> list[str]:
    violations: list[str] = []
    where = str(path.relative_to(root))
    stages: set[str] = set()
    for number, raw_line in enumerate(path.read_text(encoding="utf-8").splitlines(), start=1):
        line = raw_line.strip()
        if not line or line.startswith("#"):
            continue
        parts = line.split()
        if parts[0].lower() != "from" or len(parts) < 2:
            continue
        ref = parts[1]
        alias: str | None = None
        if len(parts) >= 4 and parts[2].lower() == "as":
            alias = parts[3].lower()
        if ref.lower() == "scratch" or ref.lower() in stages:
            if alias:
                stages.add(alias)
            continue
        _check_image_ref(ref, f"{where}:{number} FROM", locked_images, violations)
        if alias:
            stages.add(alias)
    return violations


def check_pins(root: Path, lock_path: Path) -> list[str]:
    actions, images = load_lock(lock_path)
    locked_actions = {entry["ref"] for entry in actions.values()}
    locked_images = {entry["ref"] for entry in images.values()}
    violations: list[str] = []
    workflows = root / ".github" / "workflows"
    if workflows.is_dir():
        for path in sorted([*workflows.glob("*.yml"), *workflows.glob("*.yaml")]):
            violations += _check_workflow(path, root, locked_actions, locked_images)
    gitlab = root / "ci" / "gitlab"
    if gitlab.is_dir():
        for path in sorted([*gitlab.glob("*.yml"), *gitlab.glob("*.yaml")]):
            violations += _check_gitlab(path, root, locked_images)
    for path in sorted(root.rglob("*")):
        if any(part in SKIP_DIRS for part in path.relative_to(root).parts):
            continue
        if path.is_file() and (path.name == "Dockerfile" or path.name.endswith(".Dockerfile")):
            violations += _check_dockerfile(path, root, locked_images)
    return violations
