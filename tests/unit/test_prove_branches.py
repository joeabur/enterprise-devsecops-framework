"""scripts/prove-branches.sh creates four isolated local proof branches and never pushes."""

from __future__ import annotations

import subprocess
from pathlib import Path

from tests.support import ROOT

SCRIPT = ROOT / "scripts" / "prove-branches.sh"
BRANCHES = [
    "proof/fake-secret",
    "proof/vulnerable-dependency",
    "proof/public-storage",
    "proof/unsigned-image",
]


def _git(repo: Path, *args: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        ["git", "-C", str(repo), *args],
        capture_output=True,
        text=True,
        check=False,
    )


def _run(repo: Path, *args: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        ["sh", str(repo / "scripts" / "prove-branches.sh"), *args],
        capture_output=True,
        text=True,
        check=False,
        timeout=60,
    )


def _seed(tmp_path: Path) -> Path:
    repo = tmp_path / "repo"
    (repo / "scripts").mkdir(parents=True)
    (repo / "examples" / "demo-app").mkdir(parents=True)
    (repo / "examples" / "terraform").mkdir(parents=True)
    (repo / ".github" / "workflows").mkdir(parents=True)
    (repo / "scripts" / "prove-branches.sh").write_text(
        SCRIPT.read_text(encoding="utf-8"), encoding="utf-8"
    )
    (repo / "examples" / "demo-app" / "app.py").write_text("print('demo')\n", encoding="utf-8")
    (repo / "examples" / "terraform" / "main.tf").write_text(
        (ROOT / "examples" / "terraform" / "main.tf").read_text(encoding="utf-8"),
        encoding="utf-8",
    )
    (repo / ".github" / "workflows" / "demo.yml").write_text(
        "jobs:\n  security:\n    with:\n      sign: true\n", encoding="utf-8"
    )
    assert _git(repo, "init", "-q", "-b", "main").returncode == 0
    assert _git(repo, "config", "user.name", "Test").returncode == 0
    assert _git(repo, "config", "user.email", "test@localhost").returncode == 0
    assert _git(repo, "add", "-A").returncode == 0
    assert _git(repo, "commit", "-q", "-m", "baseline").returncode == 0
    return repo


def _branches(repo: Path) -> set[str]:
    out = _git(repo, "branch", "--format=%(refname:short)").stdout
    return set(out.split())


def _show(repo: Path, ref: str) -> str:
    return _git(repo, "show", ref).stdout


def test_dry_run_changes_nothing_and_prints_push_commands(tmp_path: Path) -> None:
    repo = _seed(tmp_path)
    completed = _run(repo)
    assert completed.returncode == 0
    assert "git push origin" in completed.stdout
    assert "proof/fake-secret" in completed.stdout
    assert _branches(repo) == {"main"}


def test_apply_creates_four_single_change_branches_and_leaves_main_clean(tmp_path: Path) -> None:
    repo = _seed(tmp_path)
    baseline = _git(repo, "rev-parse", "main").stdout.strip()
    completed = _run(repo, "--apply")
    assert completed.returncode == 0, completed.stderr
    assert _branches(repo) == {"main", *BRANCHES}
    assert _git(repo, "rev-parse", "main").stdout.strip() == baseline
    assert _git(repo, "status", "--porcelain").stdout == ""

    expected_files = {
        "proof/fake-secret": "examples/demo-app/proof-secret.pem",
        "proof/vulnerable-dependency": "examples/demo-app/requirements.txt",
        "proof/public-storage": "examples/terraform/main.tf",
        "proof/unsigned-image": ".github/workflows/demo.yml",
    }
    for branch, expected in expected_files.items():
        names = _git(repo, "diff", "--name-only", f"main..{branch}").stdout.split()
        assert names == [expected], branch

    secret = _show(repo, "proof/fake-secret:examples/demo-app/proof-secret.pem")
    assert "BEGIN PRIVATE KEY" in secret
    assert "Not a real key" in secret
    assert "Django==2.2.0" in _show(
        repo, "proof/vulnerable-dependency:examples/demo-app/requirements.txt"
    )
    iac = _show(repo, "proof/public-storage:examples/terraform/main.tf")
    assert 'acl    = "public-read"' in iac
    assert "block_public_acls       = false" in iac
    assert "sign: false" in _show(repo, "proof/unsigned-image:.github/workflows/demo.yml")


def test_apply_refuses_dirty_working_tree(tmp_path: Path) -> None:
    repo = _seed(tmp_path)
    (repo / "examples" / "demo-app" / "app.py").write_text("print('dirty')\n", encoding="utf-8")
    completed = _run(repo, "--apply")
    assert completed.returncode != 0
    assert "working tree is not clean" in completed.stderr
    assert _branches(repo) == {"main"}
