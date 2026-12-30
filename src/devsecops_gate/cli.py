"""Command line entry point: evaluate, report, check-pins."""

from __future__ import annotations

import argparse
import datetime as dt
import json
import os
import sys
from pathlib import Path
from typing import Any

from devsecops_gate.gate import GateOptions, evaluate_gate, write_summary
from devsecops_gate.pins import PinConfigError, check_pins
from devsecops_gate.report import render_markdown

# Must match ci/tools.lock.yaml; the check-pins command verifies the lock and
# workflows, and tests assert these constants match the lock entries.
OPA_IMAGE = (
    "openpolicyagent/opa:1.23.3@sha256:"
    "012b67c82077e3cefb3e461a619d76f02edc1ecac8bb6c5eb1488946ecf92b74"
)
COSIGN_IMAGE = (
    "ghcr.io/sigstore/cosign/cosign:v3.1.7@sha256:"
    "14c59b6bf8c81a92558aef3628978860e0ca4997797cff8d1bb363d61266134d"
)


def _env_path(name: str) -> Path | None:
    value = os.environ.get(name)
    return Path(value) if value else None


def _parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="devsecops-gate")
    sub = parser.add_subparsers(dest="command", required=True)

    evaluate = sub.add_parser("evaluate", help="evaluate scanner results against the policy")
    evaluate.add_argument("--policy", type=Path, default=Path("policy/security-gates.yaml"))
    evaluate.add_argument("--results-dir", type=Path, required=True)
    evaluate.add_argument("--output-dir", type=Path, default=Path("reports"))
    evaluate.add_argument("--opa-policy-dir", type=Path, default=Path("policies/opa"))
    evaluate.add_argument("--opa-image", default=OPA_IMAGE)
    evaluate.add_argument("--cosign-image", default=COSIGN_IMAGE)
    evaluate.add_argument(
        "--opa-bin",
        type=Path,
        default=_env_path("DEVSECOPS_GATE_OPA_BIN"),
        help="Run this local OPA binary instead of the pinned OPA container",
    )
    evaluate.add_argument(
        "--cosign-bin",
        type=Path,
        default=_env_path("DEVSECOPS_GATE_COSIGN_BIN"),
        help="Run this local Cosign binary instead of the pinned Cosign container",
    )
    evaluate.add_argument("--image-ref")
    evaluate.add_argument("--image-digest")
    evaluate.add_argument("--today", type=_parse_date)
    evaluate.add_argument("--timeout", type=int, default=180)

    report = sub.add_parser("report", help="re-render Markdown from an existing summary JSON")
    report.add_argument("--summary-json", type=Path, required=True)
    report.add_argument("--output-dir", type=Path, default=Path("reports"))

    pins = sub.add_parser("check-pins", help="verify action SHAs and image digests")
    pins.add_argument("--root", type=Path, default=Path("."))
    pins.add_argument("--lock", type=Path, default=Path("ci/tools.lock.yaml"))
    return parser


def _parse_date(value: str) -> dt.date:
    try:
        return dt.date.fromisoformat(value)
    except ValueError as exc:
        raise argparse.ArgumentTypeError(f"expected YYYY-MM-DD, got {value!r}") from exc


def _cmd_evaluate(args: argparse.Namespace) -> int:
    options = GateOptions(
        policy_path=args.policy,
        results_dir=args.results_dir,
        opa_policy_dir=args.opa_policy_dir,
        opa_image=args.opa_image,
        cosign_image=args.cosign_image,
        image_ref=args.image_ref,
        image_digest=args.image_digest,
        today=args.today,
        timeout=args.timeout,
        opa_bin=args.opa_bin,
        cosign_bin=args.cosign_bin,
    )
    evaluation = evaluate_gate(options)
    json_path, md_path = write_summary(evaluation, args.output_dir)
    print(f"decision={evaluation.decision.value} exit_code={evaluation.exit_code}")
    print(f"summary_json={json_path}")
    print(f"summary_md={md_path}")
    if evaluation.error:
        print(f"error={evaluation.error}", file=sys.stderr)
    return evaluation.exit_code


def _cmd_report(args: argparse.Namespace) -> int:
    try:
        summary: dict[str, Any] = json.loads(args.summary_json.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        print(f"cannot read summary JSON: {exc}", file=sys.stderr)
        return 2
    if not isinstance(summary, dict):
        print("summary JSON must be an object", file=sys.stderr)
        return 2
    args.output_dir.mkdir(parents=True, exist_ok=True)
    path = args.output_dir / "security-summary.md"
    path.write_text(render_markdown(summary), encoding="utf-8")
    print(f"summary_md={path}")
    return 0


def _cmd_check_pins(args: argparse.Namespace) -> int:
    try:
        violations = check_pins(args.root, args.lock)
    except PinConfigError as exc:
        print(f"pin configuration error: {exc}", file=sys.stderr)
        return 2
    if violations:
        for violation in violations:
            print(f"PIN VIOLATION: {violation}")
        return 1
    print("all action SHAs and image digests are pinned and match the lock file")
    return 0


def main(argv: list[str] | None = None) -> int:
    args = _parser().parse_args(argv)
    if args.command == "evaluate":
        return _cmd_evaluate(args)
    if args.command == "report":
        return _cmd_report(args)
    return _cmd_check_pins(args)


if __name__ == "__main__":
    raise SystemExit(main())
