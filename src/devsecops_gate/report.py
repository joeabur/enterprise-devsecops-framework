"""Render the single Markdown summary from the structured summary JSON."""

from __future__ import annotations

from typing import Any


def _cell(value: Any) -> str:
    text = "" if value is None else str(value)
    return text.replace("|", "\\|").replace("\n", " ")


def render_markdown(summary: dict[str, Any]) -> str:
    metadata = summary.get("metadata", {})
    lines: list[str] = [
        "# DevSecOps security gate summary",
        "",
        f"**Overall decision: {summary.get('decision')}** (exit code {summary.get('exit_code')})",
        "",
        f"- Generated (UTC): {metadata.get('timestamp', 'unknown')}",
        f"- Evaluation date (UTC): {metadata.get('today', 'unknown')}",
        f"- Policy: `{metadata.get('policy_path', '')}` "
        f"(sha256 `{metadata.get('policy_sha256') or 'n/a'}`)",
        f"- Image: `{metadata.get('image') or 'not provided'}`",
        "",
    ]
    error = summary.get("error")
    if error:
        lines += ["## Gate error", "", f"```\n{error}\n```", ""]

    lines += [
        "## Checks",
        "",
        "| Check | Decision | Reason | Findings | Violations "
        "| Applied exceptions | Expired exceptions |",
        "|---|---|---|---|---|---|---|",
    ]
    for name, check in (summary.get("checks") or {}).items():
        lines.append(
            "| "
            + " | ".join(
                [
                    _cell(name),
                    _cell(check.get("decision")),
                    _cell(check.get("reason")),
                    _cell(check.get("finding_count", 0)),
                    _cell(len(check.get("violations") or [])),
                    _cell(len(check.get("applied_exceptions") or [])),
                    _cell(len(check.get("expired_exceptions") or [])),
                ]
            )
            + " |"
        )
    lines.append("")

    violation_lines: list[str] = []
    for name, check in (summary.get("checks") or {}).items():
        for item in check.get("violations") or []:
            location = _cell(item.get("path", ""))
            if item.get("line"):
                location += f":{item['line']}"
            message = _cell(item.get("message", ""))
            suffix = f" - {message}" if message else ""
            violation_lines.append(
                f"- **{_cell(name)}** `{_cell(item.get('rule'))}` "
                f"({_cell(item.get('severity'))}) at `{location}`{suffix}"
            )
    lines += ["## Violations", ""]
    lines += violation_lines or ["None."]
    lines.append("")

    lines += ["## Exceptions", ""]
    exception_lines: list[str] = []
    for name, check in (summary.get("checks") or {}).items():
        for item in check.get("applied_exceptions") or []:
            exception_lines.append(
                f"- Applied: `{_cell(item.get('id'))}` ({_cell(name)} rule "
                f"`{_cell(item.get('rule'))}`, owner {_cell(item.get('owner'))}, "
                f"expires {_cell(item.get('expires'))})"
            )
        for item in check.get("expired_exceptions") or []:
            exception_lines.append(
                f"- **Expired (not honoured)**: `{_cell(item.get('id'))}` ({_cell(name)} rule "
                f"`{_cell(item.get('rule'))}`, expired {_cell(item.get('expires'))})"
            )
    lines += exception_lines or ["None."]
    lines.append("")

    lines += [
        "## Supply chain",
        "",
        "| Item | Decision | Reason | Detail |",
        "|---|---|---|---|",
    ]
    supply = summary.get("supply_chain") or {}
    for name in ("sbom", "signature"):
        item = supply.get(name) or {}
        if name == "sbom" and item:
            detail = (
                f"{item.get('component_count')} component(s), name={item.get('component_name')}, "
                f"sha256={item.get('sha256')}"
            )
        else:
            detail = item.get("detail") or ""
        lines.append(
            "| "
            + " | ".join(
                [
                    _cell(name),
                    _cell(item.get("decision", "UNKNOWN")),
                    _cell(item.get("reason", "")),
                    _cell(detail),
                ]
            )
            + " |"
        )
    lines.append("")
    return "\n".join(lines)
