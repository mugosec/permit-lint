<div align="center">

# permit-lint

**Zero-dependency Solidity security linter focused on EIP-2612 `permit` front-running, signature replay, arbitrary `from` drains, and DeFi token accounting flaws.**

[![CI](https://github.com/mugosec/permit-lint/actions/workflows/ci.yml/badge.svg)](https://github.com/mugosec/permit-lint/actions/workflows/ci.yml)
![Python 3.11+](https://img.shields.io/badge/Python-3.11%2B-blue?style=flat-square&logo=python&logoColor=white)
![Zero Dependencies](https://img.shields.io/badge/Dependencies-Zero-brightgreen?style=flat-square)
![SARIF 2.1.0](https://img.shields.io/badge/SARIF-2.1.0-purple?style=flat-square)
![License: MIT](https://img.shields.io/badge/License-MIT-gray?style=flat-square)

</div>

---

Smart-contract audit competitions and DeFi post-mortems see the same high-severity bugs repeatedly: unprotected `permit()` calls griefed in the mempool, missing chain/nonce replay guards, arbitrary `from` passed to `transferFrom`, raw `ecrecover(0)` checks, and fee-on-transfer accounting drift.

`permit-lint` scans Solidity repositories in **under a second** with **zero `solc`/Foundry/Hardhat setup required**—outputting **Terminal**, **JSON**, or **SARIF v2.1.0** alerts for GitHub Code Scanning.

---

## Detection Matrix (SWC & CWE Mapped)

| Rule | Severity | Bug Class | Standard |
|---|---|---|---|
| `PL-001` | `CRITICAL` | Unchecked `ecrecover` returning `address(0)` | `SWC-117` / `CWE-347` |
| `PL-002` | `CRITICAL` | Unprotected EIP-2612 `permit()` front-running DoS | `SWC-114` / `CWE-362` |
| `PL-003` | `CRITICAL` | Signature check missing nonce increment or replay map | `SWC-121` / `CWE-294` |
| `PL-004` | `CRITICAL` | Signature digest missing `block.chainid` / `DOMAIN_SEPARATOR` | `SWC-121` / `CWE-347` |
| `PL-005` | `CRITICAL` | Arbitrary `from` passed to `transferFrom` without `from == msg.sender` | `SWC-105` / `CWE-284` |
| `PL-006` | `HIGH` | Raw `ecrecover` without low-`s` signature malleability bound | `SWC-117` / `CWE-347` |
| `PL-007` | `HIGH` | Fee-on-transfer naive credit without `balanceAfter - balanceBefore` | `SWC-101` / `CWE-682` |
| `PL-008` | `HIGH` | Unchecked legacy ERC-20 `transfer` / `transferFrom` return value | `SWC-104` / `CWE-252` |
| `PL-009` | `HIGH` | Off-chain signature verification missing `deadline` expiry | `SWC-121` / `CWE-613` |
| `PL-010` | `MEDIUM` | State balance updated after external call without `nonReentrant` | `SWC-107` / `CWE-841` |
| `PL-011` | `MEDIUM` | ERC-4626 share math without virtual offset or dead shares | `SWC-101` / `CWE-682` |
| `PL-012` | `LOW` | Floating Solidity compiler pragma (`^0.8.x`) | `SWC-103` / `CWE-1104` |

---

## Quick Example: Vulnerable vs Hardened

```solidity
// VULNERABLE: front-runnable permit + arbitrary `from` + nominal credit
function depositWithPermit(address from, uint256 amount, uint256 deadline, uint8 v, bytes32 r, bytes32 s) external {
    token.permit(from, address(this), amount, deadline, v, r, s);
    token.transferFrom(from, address(this), amount);
    balances[msg.sender] += amount;
}
```

```solidity
// HARDENED: try/catch permit + msg.sender enforcement + SafeERC20 + balance delta
function depositWithPermit(uint256 amount, uint256 deadline, uint8 v, bytes32 r, bytes32 s) external nonReentrant {
    try IERC20Permit(address(token)).permit(msg.sender, address(this), amount, deadline, v, r, s) {} catch {}
    uint256 beforeBal = token.balanceOf(address(this));
    token.safeTransferFrom(msg.sender, address(this), amount);
    uint256 received = token.balanceOf(address(this)) - beforeBal;
    balances[msg.sender] += received;
}
```

Try it directly against the bundled examples:

```bash
permit-lint scan examples/VulnerableVault.sol
permit-lint scan examples/SecureVault.sol
```

```text
$ permit-lint scan examples/VulnerableVault.sol --no-color

  permit-lint v1.0.0 · mugosec · github.com/mugosec/permit-lint

  Target            : examples/VulnerableVault.sol
  Solidity files    : 1 (3 functions analyzed)

  [CRITICAL] PL-002 Unprotected EIP-2612 permit() Front-Running DoS [SWC-114 / CWE-362]
    Location    : VulnerableVault.sol:29 (in depositWithPermit)
    Evidence    : token.permit(from, address(this), amount, deadline, v, r, s);

  [CRITICAL] PL-005 Arbitrary 'from' Parameter Passed to transferFrom [SWC-105 / CWE-284]
    Location    : VulnerableVault.sol:30 (in depositWithPermit)
    Evidence    : token.transferFrom(from, address(this), amount);

  [CRITICAL] PL-001 Unchecked ecrecover Zero-Address Return [SWC-117 / CWE-347]
    Location    : VulnerableVault.sol:37 (in claimSigned)
    Evidence    : address signer = ecrecover(hash, v, r, s);
  ...
  ------------------------------------------------------------
  Findings: 13 (CRITICAL=5, HIGH=5, MEDIUM=2, LOW=1) in 0.013s
```

---

## Quickstart

```bash
git clone https://github.com/mugosec/permit-lint.git
cd permit-lint
pip install -e .
```

### Usage

```bash
# Scan a Foundry/Hardhat repo (automatically skips lib/, node_modules/, out/, artifacts/)
permit-lint scan .

# Fail CI only on CRITICAL or HIGH findings and export SARIF
permit-lint scan src/ --fail-on HIGH --format sarif > permit-lint.sarif

# List all rules with SWC/CWE references
permit-lint rules
```

---

## GitHub Actions Integration

```yaml
name: Smart Contract Security Lint
on: [push, pull_request]

permissions:
  contents: read
  security-events: write

jobs:
  permit-lint:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: mugosec/permit-lint@v1
        with:
          path: src
          format: sarif
          fail-on: HIGH
          sarif-file: permit-lint.sarif
      - uses: github/codeql-action/upload-sarif@v3
        if: always()
        with:
          sarif_file: permit-lint.sarif
```

---

## Ignore Directives

- Create `.permitlintignore` to exclude fixture or mock contracts (`examples/VulnerableVault.sol`, `test/mocks/*`).
- Add `// permit-lint:ignore` on intentionally audited lines, or `// permit-lint:ignore-file` at the top of a file.

---

Built by [**mugosec**](https://github.com/mugosec) · Related tooling: [**secret-scan**](https://github.com/mugosec/secret-scan) · [**mcp-audit**](https://github.com/mugosec/mcp-audit)
