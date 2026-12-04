"""Command-line interface for permit-lint."""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

from permit_lint import __version__
from permit_lint.analyzer import scan_target
from permit_lint.models import LintReport, RULES_CATALOG, Severity
from permit_lint.output import emit_report


def _exit_code(report: LintReport, fail_on: str) -> int:
    if fail_on == "NONE":
        return 0
    threshold = Severity(fail_on)
    return 1 if any(f.severity.rank >= threshold.rank for f in report.findings) else 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="permit-lint",
        description="Zero-dependency Solidity security linter for EIP-2612 permits, signatures, and token accounting.",
    )
    parser.add_argument("--version", action="version", version=f"permit-lint {__version__}")

    sub = parser.add_subparsers(dest="command", required=True)
    scan_p = sub.add_parser("scan", help="Scan Solidity files or repositories for signature/permit/token bugs")
    scan_p.add_argument("path", nargs="?", default=".", help="File or directory to scan (default: .)")
    scan_p.add_argument("--format", choices=("terminal", "json", "sarif"), default="terminal")
    scan_p.add_argument("--severity", choices=("CRITICAL", "HIGH", "MEDIUM", "LOW"), default="LOW")
    scan_p.add_argument(
        "--fail-on",
        choices=("CRITICAL", "HIGH", "MEDIUM", "LOW", "NONE"),
        default="LOW",
        help="Minimum severity threshold causing exit code 1",
    )
    scan_p.add_argument("--no-color", action="store_true", help="Disable ANSI color output")

    sub.add_parser("rules", help="List all Solidity security detection rules")
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    if args.command == "rules":
        print(f"permit-lint v{__version__} rules ({len(RULES_CATALOG)} checks):\n")
        for rid, meta in RULES_CATALOG.items():
            print(f"  {rid:<8} [{meta.severity.value:<8}] {meta.swc:<8} {meta.cwe:<9} {meta.title}")
        return 0

    if args.command == "scan":
        target = Path(args.path)
        if not target.exists():
            print(f"Error: path does not exist: {target}", file=sys.stderr)
            return 2
        report = scan_target(target, min_severity=Severity(args.severity))
        emit_report(report, fmt=args.format, no_color=args.no_color)
        return _exit_code(report, args.fail_on)

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
