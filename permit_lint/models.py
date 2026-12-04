"""Data models and rule catalog for permit-lint."""

from __future__ import annotations

from dataclasses import dataclass, field
from enum import Enum
from typing import Any


class Severity(str, Enum):
    CRITICAL = "CRITICAL"
    HIGH = "HIGH"
    MEDIUM = "MEDIUM"
    LOW = "LOW"

    @property
    def rank(self) -> int:
        return {
            Severity.LOW: 1,
            Severity.MEDIUM: 2,
            Severity.HIGH: 3,
            Severity.CRITICAL: 4,
        }[self]

    @property
    def sarif_level(self) -> str:
        if self in (Severity.CRITICAL, Severity.HIGH):
            return "error"
        if self == Severity.MEDIUM:
            return "warning"
        return "note"


@dataclass(frozen=True, slots=True)
class RuleMeta:
    rule_id: str
    title: str
    severity: Severity
    swc: str
    cwe: str
    description: str


RULES_CATALOG: dict[str, RuleMeta] = {
    "PL-001": RuleMeta(
        "PL-001",
        "Unchecked ecrecover Zero-Address Return",
        Severity.CRITICAL,
        "SWC-117",
        "CWE-347",
        "ecrecover() returns address(0) on invalid signatures; without != address(0) an uninitialized slot can authorize forgery.",
    ),
    "PL-002": RuleMeta(
        "PL-002",
        "Unprotected EIP-2612 permit() Front-Running DoS",
        Severity.CRITICAL,
        "SWC-114",
        "CWE-362",
        "Calling token.permit() without try/catch allows a mempool attacker to submit the permit first, consuming the nonce and reverting the caller's tx.",
    ),
    "PL-003": RuleMeta(
        "PL-003",
        "Signature Verification Missing Nonce or Replay Guard",
        Severity.CRITICAL,
        "SWC-121",
        "CWE-294",
        "Signature verification lacks a nonce increment or used-digest mapping, allowing infinite signature replay.",
    ),
    "PL-004": RuleMeta(
        "PL-004",
        "Signature Digest Missing Chain ID or Domain Separator",
        Severity.CRITICAL,
        "SWC-121",
        "CWE-347",
        "Custom signature hash lacks block.chainid / DOMAIN_SEPARATOR / address(this), enabling cross-chain or cross-contract replay.",
    ),
    "PL-005": RuleMeta(
        "PL-005",
        "Arbitrary 'from' Parameter Passed to transferFrom",
        Severity.CRITICAL,
        "SWC-105",
        "CWE-284",
        "External/public function pulls tokens via transferFrom(from, ...) using a caller-supplied 'from' address without verifying from == msg.sender.",
    ),
    "PL-006": RuleMeta(
        "PL-006",
        "Raw ecrecover Used Without s-Malleability Check",
        Severity.HIGH,
        "SWC-117",
        "CWE-347",
        "Raw ecrecover permits twin malleable signatures unless high-s values are rejected (prefer OpenZeppelin ECDSA.recover).",
    ),
    "PL-007": RuleMeta(
        "PL-007",
        "Fee-on-Transfer Naive Balance Accounting",
        Severity.HIGH,
        "SWC-101",
        "CWE-682",
        "Accounting credits nominal transferFrom amount without checking actual balanceAfter - balanceBefore delta.",
    ),
    "PL-008": RuleMeta(
        "PL-008",
        "Unchecked Legacy ERC-20 transfer/transferFrom Return Value",
        Severity.HIGH,
        "SWC-104",
        "CWE-252",
        "Direct token.transfer / token.transferFrom call ignores boolean return value; fails silently on non-standard tokens like USDT.",
    ),
    "PL-009": RuleMeta(
        "PL-009",
        "Signature Verification Missing Deadline Expiration Check",
        Severity.HIGH,
        "SWC-121",
        "CWE-613",
        "Off-chain signature flow omits a block.timestamp <= deadline check, leaving signed approvals valid indefinitely.",
    ),
    "PL-010": RuleMeta(
        "PL-010",
        "State Update After External Call / Token Transfer (CEI Risk)",
        Severity.MEDIUM,
        "SWC-107",
        "CWE-841",
        "State balance or claim flag updated after external token transfer/call without a nonReentrant guard.",
    ),
    "PL-011": RuleMeta(
        "PL-011",
        "ERC-4626 Share Calculation Without Virtual Offset or Dead Shares",
        Severity.MEDIUM,
        "SWC-101",
        "CWE-682",
        "Direct assets * totalSupply / totalAssets math without decimals offset is susceptible to first-depositor inflation.",
    ),
    "PL-012": RuleMeta(
        "PL-012",
        "Floating Solidity Pragma (^0.8.x)",
        Severity.LOW,
        "SWC-103",
        "CWE-1104",
        "Floating compiler pragma allows different compiler versions between audit and deployment.",
    ),
}


@dataclass(slots=True)
class Finding:
    rule_id: str
    title: str
    severity: Severity
    file_path: str
    line: int
    function_name: str
    evidence: str
    remediation: str
    swc: str
    cwe: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "rule_id": self.rule_id,
            "title": self.title,
            "severity": self.severity.value,
            "file_path": self.file_path,
            "line": self.line,
            "function_name": self.function_name,
            "evidence": self.evidence,
            "remediation": self.remediation,
            "swc": self.swc,
            "cwe": self.cwe,
        }


@dataclass(slots=True)
class LintReport:
    target: str
    files_scanned: int = 0
    functions_analyzed: int = 0
    findings: list[Finding] = field(default_factory=list)
    elapsed_seconds: float = 0.0

    def counts_by_severity(self) -> dict[str, int]:
        counts = {s.value: 0 for s in Severity}
        for f in self.findings:
            counts[f.severity.value] += 1
        return counts
