#!/usr/bin/env python3
"""Run a pinned scanner command and record its exit code and output.

Usage: run_scanner.py --name <check> --output-dir <dir> [--timeout <s>] -- <argv...>

The wrapper writes ``<name>.exit``, ``<name>.stdout`` and ``<name>.stderr`` so
the gate can evaluate the outcome. It exits 0 once the result is recorded, even
when the scanner failed: scanner failure is a finding for the gate (ERROR), not
a wrapper crash. Wrapper usage errors exit 2 without writing a result file, so
the gate sees a missing result and fails closed.
"""

from __future__ import annotations

import subprocess
import sys
from pathlib import Path


def _usage() -> int:
    print(
        "usage: run_scanner.py --name NAME --output-dir DIR [--timeout SECONDS] -- COMMAND...",
        file=sys.stderr,
    )
    return 2


def main(argv: list[str]) -> int:
    name = ""
    output_dir = ""
    timeout = 600
    index = 0
    while index < len(argv) and argv[index] != "--":
        flag = argv[index]
        if flag in ("--name", "--output-dir", "--timeout") and index + 1 < len(argv):
            value = argv[index + 1]
            if flag == "--name":
                name = value
            elif flag == "--output-dir":
                output_dir = value
            else:
                try:
                    timeout = int(value)
                except ValueError:
                    return _usage()
            index += 2
        else:
            return _usage()
    if index >= len(argv) or argv[index] != "--" or not name or not output_dir or timeout <= 0:
        return _usage()
    command = argv[index + 1 :]
    if not command or "/" in name or "\\" in name or name.startswith("."):
        return _usage()

    out_dir = Path(output_dir)
    out_dir.mkdir(parents=True, exist_ok=True)
    try:
        completed = subprocess.run(  # noqa: S603 - fixed argv supplied by the workflow
            command,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=timeout,
            check=False,
        )
        rc = completed.returncode
        stdout = completed.stdout
        stderr = completed.stderr
    except FileNotFoundError:
        rc = 127
        stdout = ""
        stderr = f"command not found: {command[0]}"
    except subprocess.TimeoutExpired as exc:
        rc = 124
        stdout = exc.stdout if isinstance(exc.stdout, str) else ""
        stderr = f"scanner timed out after {timeout}s; " + (
            exc.stderr if isinstance(exc.stderr, str) else ""
        )
    except OSError as exc:
        rc = 126
        stdout = ""
        stderr = f"could not execute scanner: {exc}"

    (out_dir / f"{name}.stdout").write_text(stdout, encoding="utf-8")
    (out_dir / f"{name}.stderr").write_text(stderr, encoding="utf-8")
    (out_dir / f"{name}.exit").write_text(f"{rc}\n", encoding="utf-8")
    tail = " ".join((stderr or stdout).strip().split())[-400:]
    print(f"scanner={name} exit_code={rc} output_dir={out_dir}")
    if tail:
        print(f"scanner_tail={tail}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
