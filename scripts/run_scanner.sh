#!/bin/sh
# POSIX shell equivalent of scripts/run_scanner.py for job images that have a
# shell but no Python (the GitLab template's docker:27-cli jobs).
#
# Usage: run_scanner.sh <name> <output-dir> -- <command> [args...]
#
# Writes <name>.exit, <name>.stdout and <name>.stderr and always exits 0 after
# recording, so the scanner result is uploaded and the Python gate decides
# PASS/FAIL/ERROR from the recorded exit code and report. Usage errors exit 2
# without writing anything.
set -u

if [ "$#" -lt 4 ] || [ "$3" != "--" ]; then
  echo "usage: run_scanner.sh <name> <output-dir> -- <command> [args...]" >&2
  exit 2
fi

name=$1
out=$2
shift 3

case "$name" in
  "" | *[!a-z0-9_-]*)
    echo "invalid scanner name: $name" >&2
    exit 2
    ;;
esac

mkdir -p "$out" || exit 2

set +e
"$@" >"$out/$name.stdout" 2>"$out/$name.stderr"
rc=$?
set -e

printf '%s\n' "$rc" >"$out/$name.exit" || exit 2
echo "scanner=$name exit_code=$rc"
exit 0
