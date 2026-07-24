"""
Reporters — output findings in table, JSON, or Markdown.
"""

import json
from datetime import datetime


SEVERITY_COLORS = {
    "CRITICAL": "\033[91m",   # red
    "HIGH":     "\033[93m",   # yellow
    "MEDIUM":   "\033[94m",   # blue
    "LOW":      "\033[92m",   # green
    "INFO":     "\033[90m",   # grey
    "UNKNOWN":  "\033[90m",
}
RESET = "\033[0m"


def _fmt_val(val: str) -> str:
    """Truncate long values for table display."""
    return val if len(val) < 80 else val[:60] + "..." + val[-17:]


def _severity_sort_key(s: str) -> int:
    return {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3, "INFO": 4}.get(s, 5)


def print_table(findings: list[dict]) -> None:
    """Print a colorized terminal table grouped by severity."""

    findings.sort(key=lambda f: (_severity_sort_key(f["severity"]), f["name"]))

    print()
    print(f" ── Found {len(findings)} potential secrets ──")
    print()

    current_sev = None
    for f in findings:
        sev = f["severity"]
        if sev != current_sev:
            color = SEVERITY_COLORS.get(sev, "")
            print(f"  {color}■ {sev}{RESET}")
            current_sev = sev

        color = SEVERITY_COLORS.get(sev, "")
        lines_str = ", ".join(str(l) for l in f["lines"][:3])
        live = f.get("live_status", "UNKNOWN")
        live_str = f" [live: {live}]" if live != "UNKNOWN" else ""

        print(f"    {color}{f['name']}{RESET}")
        print(f"      Value: {_fmt_val(f['value'])}{live_str}")
        print(f"      File:  {f['file']}:{lines_str}")
        print()

    print(f" ── End of report ──")


def print_json(findings: list[dict]) -> None:
    """Dump findings as pretty-printed JSON."""
    findings.sort(key=lambda f: (_severity_sort_key(f["severity"]), f["name"]))
    output = {
        "tool": "keep_it_a_secret",
        "timestamp": datetime.utcnow().isoformat() + "Z",
        "total_findings": len(findings),
        "findings": findings,
    }
    print(json.dumps(output, indent=2))


def print_markdown(findings: list[dict], apk_name: str) -> None:
    """Render findings as Markdown."""

    findings.sort(key=lambda f: (_severity_sort_key(f["severity"]), f["name"]))

    lines = [
        f"# Secrets Report — `{apk_name}`",
        "",
        f"Generated: {datetime.utcnow().isoformat()}Z  ",
        f"Total findings: {len(findings)}",
        "",
    ]

    for sev in ("CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"):
        group = [f for f in findings if f["severity"] == sev]
        if not group:
            continue
        emoji = {"CRITICAL": "🔴", "HIGH": "🟠", "MEDIUM": "🟡", "LOW": "🟢", "INFO": "🔵"}
        lines.append(f"## {emoji.get(sev, '')} {sev}")
        lines.append("")
        lines.append("| # | Name | Value | File | Live Status |")
        lines.append("|---|------|-------|------|-------------|")
        for i, f in enumerate(group, 1):
            val = _fmt_val(f["value"])
            fpath = f["file"]
            live = f.get("live_status", "UNKNOWN")
            lines.append(f"| {i} | {f['name']} | `{val}` | `{fpath}` | {live} |")
        lines.append("")

    print("\n".join(lines))
