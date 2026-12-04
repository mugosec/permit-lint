"""Unit and CLI tests for permit-lint."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from permit_lint.analyzer import analyze_solidity_file, scan_target
from permit_lint.cli import main
from permit_lint.models import RULES_CATALOG
from permit_lint.output import format_json, format_sarif

EXAMPLES_DIR = Path(__file__).resolve().parent.parent / "examples"


def test_rules_catalog_complete() -> None:
    assert len(RULES_CATALOG) == 12
    for rid, meta in RULES_CATALOG.items():
        assert rid == meta.rule_id
        assert meta.swc.startswith("SWC-")
        assert meta.cwe.startswith("CWE-")


def test_vulnerable_vault_triggers_expected_rules() -> None:
    vuln = EXAMPLES_DIR / "VulnerableVault.sol"
    findings, fn_count = analyze_solidity_file(vuln, "examples/VulnerableVault.sol")
    assert fn_count == 3
    ids = {f.rule_id for f in findings}
    expected = {
        "PL-001",
        "PL-002",
        "PL-003",
        "PL-004",
        "PL-005",
        "PL-006",
        "PL-007",
        "PL-008",
        "PL-009",
        "PL-010",
        "PL-011",
        "PL-012",
    }
    assert expected <= ids


def test_secure_vault_produces_zero_findings() -> None:
    sec = EXAMPLES_DIR / "SecureVault.sol"
    findings, fn_count = analyze_solidity_file(sec, "examples/SecureVault.sol")
    assert fn_count == 3
    assert findings == []


def test_inline_ignore_and_permitlintignore(tmp_path: Path) -> None:
    (tmp_path / ".permitlintignore").write_text("ignored/*\n", encoding="utf-8")
    ig_dir = tmp_path / "ignored"
    ig_dir.mkdir()
    (ig_dir / "Bad.sol").write_text("pragma solidity ^0.8.0;\ncontract Bad {}\n", encoding="utf-8")

    clean = tmp_path / "Ok.sol"
    clean.write_text(
        "pragma solidity ^0.8.26; // permit-lint:ignore\ncontract Ok {}\n",
        encoding="utf-8",
    )

    report = scan_target(tmp_path)
    assert report.findings == []


def test_comments_do_not_trigger_false_positives(tmp_path: Path) -> None:
    sol = tmp_path / "CommentsOnly.sol"
    sol.write_text(
        "\n".join(
            [
                "// SPDX-License-Identifier: MIT",
                "pragma solidity 0.8.26;",
                "// Never call ecrecover(h, v, r, s) or token.permit(a, b, c, d, v, r, s);",
                "/* token.transferFrom(from, to, amt); */",
                "contract CommentsOnly {",
                "    function ping() external pure returns (uint256) { return 1; }",
                "}",
            ]
        ),
        encoding="utf-8",
    )
    findings, _ = analyze_solidity_file(sol, "CommentsOnly.sol")
    assert findings == []


def test_sarif_json_and_cli_exit_codes(capsys: pytest.CaptureFixture[str]) -> None:
    vuln = EXAMPLES_DIR / "VulnerableVault.sol"
    report = scan_target(vuln)
    sarif = json.loads(format_sarif(report))
    assert sarif["version"] == "2.1.0"
    assert sarif["runs"][0]["tool"]["driver"]["name"] == "permit-lint"
    assert len(sarif["runs"][0]["results"]) >= 12

    j = json.loads(format_json(report))
    assert j["counts"]["CRITICAL"] >= 5

    assert main(["rules"]) == 0
    capsys.readouterr()

    assert main(["scan", str(EXAMPLES_DIR / "SecureVault.sol"), "--no-color"]) == 0
    capsys.readouterr()

    assert main(["scan", str(vuln), "--fail-on", "CRITICAL", "--no-color"]) == 1
    out = capsys.readouterr().out
    assert "PL-002" in out
    assert main(["scan", str(vuln), "--fail-on", "NONE", "--format", "json"]) == 0
