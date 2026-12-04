"""Terminal, JSON, and SARIF v2.1.0 output formatters for permit-lint."""

from __future__ import annotations

import json
import sys

from permit_lint import __version__
from permit_lint.models import LintReport, RULES_CATALOG, Severity

ANSI = {
    "reset": "\033[0m",
    "bold": "\033[1m",
    "dim": "\033[2m",
    "red": "\033[91m",
    "magenta": "\033[95m",
    "yellow": "\033[93m",
    "cyan": "\033[96m",
    "green": "\033[92m",
}

BANNER = r"""
  ____                     _ _       _     _       _
 |  _ \ ___ _ __ _ __ ___ (_) |_    | |   (_)_ __ | |_
 | |_) / _ \ '__| '_ ` _ \| | __|___| |   | | '_ \| __|
 |  __/  __/ |  | | | | | | | ||____| |___| | | | | |_
 |_|   \___|_|  |_| |_| |_|_|\__|   |_____|_|_| |_|\__|
"""


def _sev_color(severity: Severity) -> str:
    return {
        Severity.CRITICAL: "red",
        Severity.HIGH: "magenta",
        Severity.MEDIUM: "yellow",
        Severity.LOW: "cyan",
    }[severity]


def format_terminal(report: LintReport, use_color: bool = True) -> str:
    def c(code: str, text: str) -> str:
        if not use_color:
            return text
        return f"{ANSI.get(code, '')}{text}{ANSI['reset']}"

    lines: list[str] = []
    lines.append(c("cyan", BANNER.strip("\n")))
    lines.append(c("dim", f"  permit-lint v{__version__} · mugosec · github.com/mugosec/permit-lint\n"))
    lines.append(f"  Target            : {report.target}")
    lines.append(f"  Solidity files    : {report.files_scanned} ({report.functions_analyzed} functions analyzed)")
    lines.append("")

    if not report.findings:
        lines.append(c("green", "  [PASS] 0 security findings detected."))
        lines.append(c("dim", f"  Completed in {report.elapsed_seconds:.3f}s"))
        return "\n".join(lines)

    for f in report.findings:
        badge = c(_sev_color(f.severity), f"[{f.severity.value}]")
        lines.append(f"  {badge} {c('bold', f.rule_id)} {f.title} [{f.swc} / {f.cwe}]")
        lines.append(f"    Location    : {f.file_path}:{f.line} (in {f.function_name})")
        lines.append(f"    Evidence    : {f.evidence}")
        lines.append(f"    Remediation : {f.remediation}")
        lines.append("")

    counts = report.counts_by_severity()
    summary = ", ".join(f"{k}={counts[k]}" for k in ("CRITICAL", "HIGH", "MEDIUM", "LOW") if counts[k])
    lines.append("  " + "-" * 60)
    lines.append(f"  Findings: {len(report.findings)} ({summary}) in {report.elapsed_seconds:.3f}s")
    return "\n".join(lines)


def format_json(report: LintReport) -> str:
    return json.dumps(
        {
            "tool": "permit-lint",
            "version": __version__,
            "target": report.target,
            "files_scanned": report.files_scanned,
            "functions_analyzed": report.functions_analyzed,
            "elapsed_seconds": report.elapsed_seconds,
            "counts": report.counts_by_severity(),
            "findings": [f.to_dict() for f in report.findings],
        },
        indent=2,
    )


def format_sarif(report: LintReport) -> str:
    used_ids = sorted({f.rule_id for f in report.findings})
    rules_payload = []
    for rid in used_ids:
        meta = RULES_CATALOG[rid]
        rules_payload.append(
            {
                "id": meta.rule_id,
                "name": meta.title,
                "shortDescription": {"text": meta.title},
                "fullDescription": {"text": meta.description},
                "defaultConfiguration": {"level": meta.severity.sarif_level},
                "properties": {"swc": meta.swc, "cwe": meta.cwe, "severity": meta.severity.value},
            }
        )

    results = [
        {
            "ruleId": f.rule_id,
            "level": f.severity.sarif_level,
            "message": {"text": f"{f.title} ({f.function_name}): {f.evidence}. {f.remediation}"},
            "locations": [
                {
                    "physicalLocation": {
                        "artifactLocation": {"uri": f.file_path.replace("\\", "/")},
                        "region": {"startLine": max(1, f.line)},
                    }
                }
            ],
            "properties": {"severity": f.severity.value, "swc": f.swc, "cwe": f.cwe},
        }
        for f in report.findings
    ]

    return json.dumps(
        {
            "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
            "version": "2.1.0",
            "runs": [
                {
                    "tool": {
                        "driver": {
                            "name": "permit-lint",
                            "version": __version__,
                            "informationUri": "https://github.com/mugosec/permit-lint",
                            "rules": rules_payload,
                        }
                    },
                    "results": results,
                }
            ],
        },
        indent=2,
    )


def emit_report(report: LintReport, fmt: str = "terminal", no_color: bool = False) -> None:
    if fmt == "json":
        print(format_json(report))
    elif fmt == "sarif":
        print(format_sarif(report))
    else:
        use_color = (not no_color) and sys.stdout.isatty()
        print(format_terminal(report, use_color=use_color))
