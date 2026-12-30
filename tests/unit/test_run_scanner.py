"""The scanner wrapper must always record an exit code and output, even on failure."""

from __future__ import annotations

import subprocess
import sys
from pathlib import Path

from tests.support import ROOT

WRAPPER = ROOT / "scripts" / "run_scanner.py"


def _run(*args: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [sys.executable, str(WRAPPER), *args],
        capture_output=True,
        text=True,
        check=False,
        timeout=60,
    )


def test_success_is_recorded(tmp_path: Path) -> None:
    out = tmp_path / "results"
    completed = _run(
        "--name",
        "sast",
        "--output-dir",
        str(out),
        "--",
        sys.executable,
        "-c",
        "print('ok'); print('warn', file=__import__('sys').stderr)",
    )
    assert completed.returncode == 0
    assert (out / "sast.exit").read_text(encoding="utf-8") == "0\n"
    assert (out / "sast.stdout").read_text(encoding="utf-8") == "ok\n"
    assert (out / "sast.stderr").read_text(encoding="utf-8") == "warn\n"
    assert "scanner=sast exit_code=0" in completed.stdout


def test_scanner_crash_is_recorded_and_wrapper_exits_zero(tmp_path: Path) -> None:
    out = tmp_path / "results"
    completed = _run(
        "--name",
        "sca",
        "--output-dir",
        str(out),
        "--",
        sys.executable,
        "-c",
        "import sys; print('boom', file=sys.stderr); sys.exit(3)",
    )
    assert completed.returncode == 0
    assert (out / "sca.exit").read_text(encoding="utf-8") == "3\n"
    assert (out / "sca.stderr").read_text(encoding="utf-8") == "boom\n"
    assert "scanner_tail=boom" in completed.stdout


def test_missing_command_is_recorded_as_127(tmp_path: Path) -> None:
    out = tmp_path / "results"
    completed = _run(
        "--name", "secret", "--output-dir", str(out), "--", "definitely-not-a-real-command-xyz"
    )
    assert completed.returncode == 0
    assert (out / "secret.exit").read_text(encoding="utf-8") == "127\n"
    assert "command not found" in (out / "secret.stderr").read_text(encoding="utf-8")


def test_timeout_is_recorded_as_124(tmp_path: Path) -> None:
    out = tmp_path / "results"
    completed = _run(
        "--name",
        "iac",
        "--output-dir",
        str(out),
        "--timeout",
        "1",
        "--",
        sys.executable,
        "-c",
        "import time; time.sleep(5)",
    )
    assert completed.returncode == 0
    assert (out / "iac.exit").read_text(encoding="utf-8") == "124\n"
    assert "timed out after 1s" in (out / "iac.stderr").read_text(encoding="utf-8")


def test_usage_errors_write_nothing(tmp_path: Path) -> None:
    out = tmp_path / "results"
    assert _run("--name", "../escape", "--output-dir", str(out), "--", "true").returncode == 2
    assert _run("--name", "sast", "--output-dir", str(out)).returncode == 2
    assert (
        _run("--name", "sast", "--output-dir", str(out), "--timeout", "0", "--", "true").returncode
        == 2
    )
    assert _run("--name", "sast", "--output-dir", str(out), "--").returncode == 2
    assert not out.exists() or not any(out.iterdir())


SH_WRAPPER = ROOT / "scripts" / "run_scanner.sh"


def _run_sh(*args: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        ["sh", str(SH_WRAPPER), *args],
        capture_output=True,
        text=True,
        check=False,
        timeout=60,
    )


def test_shell_wrapper_records_success_and_streams(tmp_path: Path) -> None:
    out = tmp_path / "results"
    completed = _run_sh(
        "secret",
        str(out),
        "--",
        "sh",
        "-c",
        "printf ok; printf warn >&2",
    )
    assert completed.returncode == 0
    assert (out / "secret.exit").read_text(encoding="utf-8") == "0\n"
    assert (out / "secret.stdout").read_text(encoding="utf-8") == "ok"
    assert (out / "secret.stderr").read_text(encoding="utf-8") == "warn"
    assert "scanner=secret exit_code=0" in completed.stdout


def test_shell_wrapper_records_crash_and_exits_zero(tmp_path: Path) -> None:
    out = tmp_path / "results"
    completed = _run_sh("sca", str(out), "--", "sh", "-c", "printf boom >&2; exit 7")
    assert completed.returncode == 0
    assert (out / "sca.exit").read_text(encoding="utf-8") == "7\n"
    assert (out / "sca.stderr").read_text(encoding="utf-8") == "boom"


def test_shell_wrapper_records_missing_command_as_127(tmp_path: Path) -> None:
    out = tmp_path / "results"
    completed = _run_sh("sast", str(out), "--", "definitely-not-a-real-command-xyz")
    assert completed.returncode == 0
    assert (out / "sast.exit").read_text(encoding="utf-8") == "127\n"
    assert "not found" in (out / "sast.stderr").read_text(encoding="utf-8")


def test_shell_wrapper_usage_errors_write_nothing(tmp_path: Path) -> None:
    out = tmp_path / "results"
    assert _run_sh("sast", str(out)).returncode == 2
    assert _run_sh("../escape", str(out), "--", "true").returncode == 2
    assert _run_sh("sast", str(out), "true").returncode == 2
    assert not out.exists() or not any(out.iterdir())
