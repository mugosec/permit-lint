"""Solidity smart-contract static analyzer for permit-lint."""

from __future__ import annotations

import fnmatch
import re
import time
from pathlib import Path

from permit_lint.models import Finding, LintReport, RULES_CATALOG, Severity
from permit_lint.parser import SolFunction, extract_functions, strip_comments_preserve_lines

SKIP_DIRS = {
    ".git",
    "node_modules",
    "lib",
    "out",
    "artifacts",
    "cache",
    "typechain",
    "typechain-types",
    "__pycache__",
    ".venv",
    "venv",
    "dist",
    "build",
}

INLINE_IGNORE_MARKER = "permit-lint:ignore"
FILE_IGNORE_MARKER = "permit-lint:ignore-file"

PRAGMA_FLOAT_RE = re.compile(r"^\s*pragma\s+solidity\s+\^")
ECRECOVER_RE = re.compile(r"\becrecover\s*\(")
RECOVER_ANY_RE = re.compile(r"\b(?:ECDSA\.)?(?:ec)?recover\s*\(")
SIG_PARAM_RE = re.compile(r"\b(uint8\s+v|bytes32\s+r|bytes\s+(?:calldata|memory)\s+sig\w*)\b")
HIGH_S_BOUND = "7fffffffffffffffffffffffffffffff5d576e7357a4501ddfe92f46681b20a0"

PERMIT_CALL_RE = re.compile(r"\b[A-Za-z0-9_.()]+\.permit\s*\(")
TRY_PERMIT_RE = re.compile(r"\btry\s+[A-Za-z0-9_.()]+\.permit\s*\(", re.DOTALL)

NONCE_REPLAY_GUARD_RE = re.compile(
    r"\b(_?useNonce|nonces\s*\[|used\w*\s*\[|consumed\w*\s*\[|executed\w*\s*\[|nonce\s*\+\+|\+\+\s*nonce)"
)
DOMAIN_CHAIN_GUARD_RE = re.compile(
    r"\b(DOMAIN_SEPARATOR|_domainSeparatorV4|_hashTypedDataV4|block\.chainid|chainId)\b"
)

FROM_PARAM_RE = re.compile(r"\baddress\s+(_?from)\b")
FROM_CALL_RE_TMPL = r"\b(?:safeTransferFrom|transferFrom)\s*\(\s*{var}\b"
MSG_SENDER_CHECK_RE_TMPL = (
    r"({var}\s*==\s*msg\.sender|msg\.sender\s*==\s*{var}|"
    r"{var}\s*!=\s*msg\.sender|msg\.sender\s*!=\s*{var}|"
    r"_spendAllowance\s*\(\s*{var}\s*,\s*msg\.sender)"
)

TRANSFER_FROM_RE = re.compile(r"\b(?:safeTransferFrom|transferFrom)\s*\([^;]*,\s*([A-Za-z_][A-Za-z0-9_]*)\s*\)")
BALANCE_OF_THIS_RE = re.compile(r"\.balanceOf\s*\(\s*address\s*\(\s*this\s*\)\s*\)")

RAW_ERC20_CALL_RE = re.compile(r"(?<![A-Za-z0-9_])([A-Za-z0-9_.)]+)\.(transfer|transferFrom)\s*\(")
CHECKED_LINE_PREFIX_RE = re.compile(r"^\s*(require\s*\(|if\s*\(|bool\s+|\(bool\b|return\b|assert\s*\()")

DEADLINE_RE = re.compile(r"\b(deadline|expiry|expiration|validBefore|validUntil)\b", re.IGNORECASE)
ERC4626_MATH_RE = re.compile(r"\b(totalSupply|totalAssets)\b")
VIRTUAL_OFFSET_RE = re.compile(r"(_decimalsOffset|MINIMUM_LIQUIDITY|virtualAssets|virtualShares|\+\s*10\s*\*\*|\+\s*1e\d+)")

EXT_EFFECT_RE = re.compile(r"(\.safeTransfer\s*\(|\.transfer\s*\(|\.call\s*\{)")
STATE_DEC_RE = re.compile(
    r"\b([A-Za-z_][A-Za-z0-9_]*\s*(?:\[[^\]]+\])?\s*(?:-=|=\s*true|=\s*0))"
)


def _load_ignore_patterns(root: Path) -> list[str]:
    ig = root / ".permitlintignore"
    if not ig.is_file():
        return []
    pats: list[str] = []
    for raw in ig.read_text(encoding="utf-8", errors="replace").splitlines():
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        pats.append(line.replace("\\", "/").lstrip("./"))
    return pats


def _is_ignored(path: Path, root: Path, patterns: list[str]) -> bool:
    if not patterns:
        return False
    try:
        rel = path.relative_to(root).as_posix()
    except ValueError:
        rel = path.as_posix()
    for pat in patterns:
        clean = pat.rstrip("/")
        if fnmatch.fnmatch(rel, pat) or fnmatch.fnmatch(path.name, pat):
            return True
        if rel == clean or rel.startswith(clean + "/"):
            return True
    return False


def _find_line_in_func(func: SolFunction, needle_re: re.Pattern[str]) -> tuple[int, str]:
    for ln, raw in func.raw_lines:
        if needle_re.search(raw):
            return ln, raw.strip()[:120]
    return func.start_line, func.raw_lines[0][1].strip()[:120] if func.raw_lines else ""


def _make_finding(
    rule_id: str,
    file_path: str,
    line: int,
    func_name: str,
    evidence: str,
    remediation: str,
) -> Finding:
    meta = RULES_CATALOG[rule_id]
    return Finding(
        rule_id=rule_id,
        title=meta.title,
        severity=meta.severity,
        file_path=file_path,
        line=line,
        function_name=func_name,
        evidence=evidence,
        remediation=remediation,
        swc=meta.swc,
        cwe=meta.cwe,
    )


def _line_ignored(func: SolFunction, target_line: int) -> bool:
    for ln, raw in func.raw_lines:
        if ln == target_line:
            return INLINE_IGNORE_MARKER in raw.lower()
    return False


def analyze_solidity_file(path: Path, display_path: str) -> tuple[list[Finding], int]:
    source = path.read_text(encoding="utf-8", errors="replace")
    if FILE_IGNORE_MARKER in source.lower():
        return [], 0

    orig_lines = source.splitlines()
    clean = strip_comments_preserve_lines(source)
    clean_lines = clean.splitlines()
    findings: list[Finding] = []

    # PL-012: Floating pragma check
    for idx, line in enumerate(clean_lines, start=1):
        if PRAGMA_FLOAT_RE.match(line):
            if idx <= len(orig_lines) and INLINE_IGNORE_MARKER in orig_lines[idx - 1].lower():
                continue
            findings.append(
                _make_finding(
                    "PL-012",
                    display_path,
                    idx,
                    "<file>",
                    orig_lines[idx - 1].strip()[:120],
                    "Pin compiler pragma to a specific tested version (e.g., pragma solidity 0.8.26;).",
                )
            )

    file_has_domain = bool(DOMAIN_CHAIN_GUARD_RE.search(clean))
    functions = extract_functions(clean, orig_lines)

    for func in functions:
        body = func.body
        qual = func.qualifiers
        is_public_or_ext = ("public" in qual or "external" in qual) and (
            "view" not in qual and "pure" not in qual
        )

        # PL-001 & PL-006: ecrecover checks
        if ECRECOVER_RE.search(body):
            ln, ev = _find_line_in_func(func, ECRECOVER_RE)
            if not _line_ignored(func, ln):
                if "address(0)" not in body:
                    findings.append(
                        _make_finding(
                            "PL-001",
                            display_path,
                            ln,
                            func.name,
                            ev,
                            "Validate recovered signer != address(0) (or switch to OpenZeppelin ECDSA.recover).",
                        )
                    )
                if HIGH_S_BOUND not in body.lower():
                    findings.append(
                        _make_finding(
                            "PL-006",
                            display_path,
                            ln,
                            func.name,
                            ev,
                            "Enforce low-s malleability check or replace raw ecrecover with OpenZeppelin ECDSA.recover.",
                        )
                    )

        # PL-002: Unprotected token.permit() front-run DoS
        if PERMIT_CALL_RE.search(body) and not TRY_PERMIT_RE.search(body):
            ln, ev = _find_line_in_func(func, PERMIT_CALL_RE)
            if not _line_ignored(func, ln):
                findings.append(
                    _make_finding(
                        "PL-002",
                        display_path,
                        ln,
                        func.name,
                        ev,
                        "Wrap permit() inside try token.permit(...) {} catch {} so mempool front-running cannot DoS the outer tx.",
                    )
                )

        # PL-003, PL-004, PL-009: Signature verification completeness
        has_recover = bool(RECOVER_ANY_RE.search(body))
        has_sig_params = bool(SIG_PARAM_RE.search(func.params))
        if has_recover or (has_sig_params and "keccak256" in body):
            sig_ln, sig_ev = _find_line_in_func(func, RECOVER_ANY_RE if has_recover else re.compile(r"keccak256"))
            if not _line_ignored(func, sig_ln):
                if not NONCE_REPLAY_GUARD_RE.search(body):
                    findings.append(
                        _make_finding(
                            "PL-003",
                            display_path,
                            sig_ln,
                            func.name,
                            sig_ev,
                            "Consume a per-signer nonce (nonces[signer]++) or track usedDigests[digest] = true to block replay.",
                        )
                    )
                if not DOMAIN_CHAIN_GUARD_RE.search(body) and not file_has_domain:
                    findings.append(
                        _make_finding(
                            "PL-004",
                            display_path,
                            sig_ln,
                            func.name,
                            sig_ev,
                            "Include block.chainid and address(this) via EIP-712 DOMAIN_SEPARATOR / _hashTypedDataV4.",
                        )
                    )
                if not DEADLINE_RE.search(func.params + " " + body):
                    findings.append(
                        _make_finding(
                            "PL-009",
                            display_path,
                            sig_ln,
                            func.name,
                            sig_ev,
                            "Add a deadline parameter and enforce require(block.timestamp <= deadline).",
                        )
                    )

        # PL-005: Arbitrary 'from' in transferFrom
        from_match = FROM_PARAM_RE.search(func.params)
        if is_public_or_ext and from_match:
            var_name = from_match.group(1)
            from_call_re = re.compile(FROM_CALL_RE_TMPL.format(var=re.escape(var_name)))
            if from_call_re.search(body):
                sender_chk = re.compile(MSG_SENDER_CHECK_RE_TMPL.format(var=re.escape(var_name)))
                if not sender_chk.search(body) and "onlyOwner" not in qual and "onlyRole" not in qual:
                    ln, ev = _find_line_in_func(func, from_call_re)
                    if not _line_ignored(func, ln):
                        findings.append(
                            _make_finding(
                                "PL-005",
                                display_path,
                                ln,
                                func.name,
                                ev,
                                f"Enforce {var_name} == msg.sender or pull directly from msg.sender instead of arbitrary '{var_name}'.",
                            )
                        )

        # PL-007: Fee-on-transfer naive balance accounting
        tf_match = TRANSFER_FROM_RE.search(body)
        if tf_match:
            amt_var = tf_match.group(1)
            credit_re = re.compile(rf"\+=\s*{re.escape(amt_var)}\b|_mint\s*\([^,]+,\s*{re.escape(amt_var)}\b")
            if credit_re.search(body) and len(BALANCE_OF_THIS_RE.findall(body)) < 2:
                ln, ev = _find_line_in_func(func, TRANSFER_FROM_RE)
                if not _line_ignored(func, ln):
                    findings.append(
                        _make_finding(
                            "PL-007",
                            display_path,
                            ln,
                            func.name,
                            ev,
                            "Measure balanceBefore and balanceAfter around transferFrom and credit actual received delta.",
                        )
                    )

        # PL-008: Unchecked legacy ERC-20 transfer / transferFrom return value
        for ln, raw in func.raw_lines:
            if INLINE_IGNORE_MARKER in raw.lower():
                continue
            stripped = raw.strip()
            if stripped.startswith("//") or CHECKED_LINE_PREFIX_RE.match(stripped):
                continue
            m_raw = RAW_ERC20_CALL_RE.search(stripped)
            if m_raw:
                receiver = m_raw.group(1)
                if "payable(" in receiver or receiver.endswith("safeTransfer") or receiver.endswith("safeTransferFrom"):
                    continue
                findings.append(
                    _make_finding(
                        "PL-008",
                        display_path,
                        ln,
                        func.name,
                        stripped[:120],
                        "Use OpenZeppelin SafeERC20 (safeTransfer / safeTransferFrom) instead of unchecked legacy ERC-20 calls.",
                    )
                )

        # PL-010: CEI check (external transfer before state decrement without nonReentrant)
        if "nonReentrant" not in qual:
            ext_m = EXT_EFFECT_RE.search(body)
            if ext_m:
                tail = body[ext_m.end() :]
                if STATE_DEC_RE.search(tail):
                    ln, ev = _find_line_in_func(func, EXT_EFFECT_RE)
                    if not _line_ignored(func, ln):
                        findings.append(
                            _make_finding(
                                "PL-010",
                                display_path,
                                ln,
                                func.name,
                                ev,
                                "Update balances/flags before external calls (Checks-Effects-Interactions) or add nonReentrant.",
                            )
                        )

        # PL-011: ERC-4626 share inflation pattern
        if "totalSupply" in body and "totalAssets" in body and "/" in body and not VIRTUAL_OFFSET_RE.search(clean):
            ln, ev = _find_line_in_func(func, ERC4626_MATH_RE)
            if not _line_ignored(func, ln):
                findings.append(
                    _make_finding(
                        "PL-011",
                        display_path,
                        ln,
                        func.name,
                        ev,
                        "Use OpenZeppelin ERC4626 _decimalsOffset() virtual shares/assets or mint initial dead shares.",
                    )
                )

    return findings, len(functions)


def discover_solidity_files(target: Path) -> tuple[Path, list[Path]]:
    resolved = target.resolve()
    if resolved.is_file():
        return resolved.parent, [resolved] if resolved.suffix.lower() == ".sol" else []

    patterns = _load_ignore_patterns(resolved)
    files: list[Path] = []

    def walk(directory: Path) -> None:
        try:
            entries = sorted(directory.iterdir(), key=lambda p: p.name.lower())
        except OSError:
            return
        for entry in entries:
            if entry.is_dir():
                if entry.name in SKIP_DIRS or _is_ignored(entry, resolved, patterns):
                    continue
                walk(entry)
            elif entry.is_file() and entry.suffix.lower() == ".sol":
                if not _is_ignored(entry, resolved, patterns):
                    files.append(entry)

    walk(resolved)
    return resolved, sorted(files)


def scan_target(target: Path, min_severity: Severity = Severity.LOW) -> LintReport:
    start = time.monotonic()
    root, sol_files = discover_solidity_files(target)
    all_findings: list[Finding] = []
    total_funcs = 0

    for sf in sol_files:
        try:
            disp = sf.relative_to(root).as_posix()
        except ValueError:
            disp = sf.as_posix()
        f_list, fn_count = analyze_solidity_file(sf, disp)
        all_findings.extend(f_list)
        total_funcs += fn_count

    filtered = [f for f in all_findings if f.severity.rank >= min_severity.rank]
    filtered.sort(key=lambda f: (-f.severity.rank, f.file_path, f.line, f.rule_id))

    return LintReport(
        target=str(target),
        files_scanned=len(sol_files),
        functions_analyzed=total_funcs,
        findings=filtered,
        elapsed_seconds=round(time.monotonic() - start, 3),
    )
