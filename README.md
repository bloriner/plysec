# PlySec

[![PyPI](https://img.shields.io/pypi/v/plysec?color=10b981&label=PyPI)](https://pypi.org/project/plysec/)
[![Crypto-Agility Score](https://www.plysec.dev/api/badge?repo=bloriner/plysec)](https://www.plysec.dev/?repo=bloriner/plysec)
[![CI](https://github.com/bloriner/plysec/actions/workflows/ci.yml/badge.svg)](https://github.com/bloriner/plysec/actions/workflows/ci.yml)
[![License](https://img.shields.io/badge/License-Apache_2.0-blue.svg)](https://github.com/bloriner/plysec/blob/main/LICENSE)

**Post-quantum & crypto-agility scanner for your codebase.**

`plysec` finds hardcoded cryptographic primitives, un-hybridized post-quantum calls, vulnerable crypto dependencies, and **Harvest-Now, Decrypt-Later (HNDL)** data-lifetime risks across Python, JavaScript/TypeScript, Go, Java, Rust, manifests, and config files. It scores your repo (`0–100`), generates safe auto-fix diffs, simulates algorithm-break blast radius, runs as a zero-dep **MCP server** for AI coding agents, and exports **CycloneDX 1.6 CBOM** & **SARIF 2.1.0**.

Live zero-clone web scanner: **[https://www.plysec.dev](https://www.plysec.dev)**

---

## Quickstart (30 seconds)

```bash
pip install plysec

# Scan local repository
plysec scan ./demo_vulnerable_app

# Scan ANY public GitHub repo without cloning it
plysec scan gh:psf/requests --badge
```

Example output:

![PlySec scan of the demo app](docs/scan-demo.svg)

Export a CycloneDX CBOM + GitHub SARIF and gate CI on the score:

```bash
plysec scan . --cbom cbom.json --sarif findings.sarif --fail-under 70
```

---

## Why teams use PlySec instead of generic regex linters

1. **HNDL Mosca Inequality Engine (`X + Y > Z`)** — Instead of dumping flat warnings, PlySec inspects surrounding context (`patient_archive`, `hipaa`, `pci` vs ephemeral `session`/`cache`) to prioritize long-shelf-life secrets that are vulnerable to **Harvest-Now, Decrypt-Later** before Q-Day.
2. **Zero-Clone Public GitHub Repo Scanner & Live SVG Badges** — Audit any `owner/repo` in seconds on [plysec.dev](https://www.plysec.dev) or with `plysec scan gh:owner/repo`. Drop a live badge into your README that updates automatically and links back to the interactive report:
   ```markdown
   [![Crypto-Agility Score](https://www.plysec.dev/api/badge?repo=OWNER/REPO)](https://www.plysec.dev/?repo=OWNER/REPO)
   ```
3. **Zero-Dependency MCP Server (`plysec mcp`)** — Wire PlySec directly into Claude Code, Cursor, or Antigravity so your AI coding agent checks crypto-agility and HNDL exposure before generating `hashlib.md5`, hardcoded `RSA-2048`, or standalone PQC code.
4. **Algorithm Break Blast-Radius Simulator (`plysec simulate`)** — Answer *"If `ML-KEM` or `RSA-2048` breaks today, what % of our codebase is exposed and on which lines?"*
5. **Safe Mechanical Auto-Fix (`plysec fix`)** — Preview unified git diffs (`TLSv1.0` → `TLSv1.3`, `MD5`/`SHA-1` → `SHA-256`) without mutating code until `--apply` is passed.
6. **Supply-Chain Crypto Manifest Audit** — Scans `requirements*.txt`, `pyproject.toml`, `package.json`, `go.mod`, and `Cargo.toml` for abandoned/risky crypto dependencies (`pycrypto`, `crypto-js`, `node-forge`, `python-jose`, pure-Python `rsa`/`ecdsa`).

---

## Drop-in CI, Pre-Commit & AI Agent Guardrails

### GitHub Action (PR Scorecard + SARIF Security Tab)

```yaml
- uses: bloriner/plysec@main
  with:
    path: "./src"
    fail-under: "85"
    upload-sarif: "true"
```

### MCP Server for Claude Code / Cursor / Antigravity

```json
{
  "mcpServers": {
    "plysec": {
      "command": "plysec",
      "args": ["mcp"]
    }
  }
}
```

### Pre-Commit Hook

```yaml
repos:
  - repo: https://github.com/bloriner/plysec
    rev: main
    hooks:
      - id: plysec-scan
```

---

## What PlySec detects

| Severity | Category | Examples |
|---|---|---|
| **CRITICAL** | Broken primitives & hardcoded secrets | `MD5`, `SHA1`, `DES`, `3DES`, `RC4`, `RSA-1024`, PEM private keys, literal AES/JWT secrets, `TLSv1.0`/`SSLv3` |
| **CRITICAL / HIGH** | Supply-chain crypto dependencies | `pycrypto`, `crypto-js`, `node-forge`, `md5`/`sha1` packages, `python-jose`, pure-Python `rsa`/`ecdsa` |
| **HIGH** | Legacy asymmetric & PQC diversity review | `RSA-2048`, static `ECDSA`; standalone `ML-KEM`/`Kyber` flagged for hybrid/diversity review |
| **AGILITY_DEBT** | Scattered crypto coupling | Direct `hashlib`/`cryptography`/`node:crypto` imports spread across business-logic files |

Supported targets: **Python (AST + rules), TypeScript/JavaScript, Go, Java, Rust, YAML, JSON, `.env`, and package manifests (`requirements*.txt`, `pyproject.toml`, `package.json`, `go.mod`, `Cargo.toml`)**.

### A note on the November 2026 lattice results

In November 2026, Anthropic reported a theoretical quantum algorithm against structured-lattice problems underlying ML-KEM and ML-DSA. Anthropic and the independent Cryptography Incident Review Group both characterized the attack as impractical ("galactic" cost) at deployed parameter sizes, and ML-KEM/ML-DSA remain recommended standards. PlySec does **not** claim ML-KEM is broken. It flags single-algorithm PQC deployments for *diversity review* — the same reason hybrid key exchange (classical + PQC) is widely recommended — and inventories everything so a future algorithm change is a planned migration, not an emergency.

---

## What PlySec is not

- **Not a proof of security.** PlySec is static analysis. It can miss cryptography hidden behind wrappers, generated code, or binaries, and can flag safe code that merely mentions an algorithm name. Treat findings as a review queue, not a verdict.
- **Not a substitute for cryptographic review.** Decisions about algorithms, parameters, and protocols still require qualified review.
- **Not a runtime monitor.** PlySec reads source/config files (or fetches public repo trees via GitHub API). It does not inspect live traffic or HSM contents.

---

## The Vault (experimental agility pattern)

PlySec also ships `plysec.Vault`, a small policy-driven wrapper demonstrating crypto-agility for data at rest: application code calls `Vault.protect(data)` / `Vault.unprotect(token)` once, while cipher layers (`AES-256-GCM` + `ChaCha20-Poly1305` via `HKDF-SHA256`) and key versions live in `plysec.yaml`, so rotation requires zero business-logic edits. It strictly composes primitives from `pyca/cryptography` — no custom math.

Be clear-eyed about scope: `Vault` demonstrates the agility pattern, not post-quantum key exchange and not a replacement for KMS/HSM infrastructure.

```bash
plysec init          # writes starter plysec.yaml
plysec keygen        # prints a 256-bit base64url key
```

```python
from plysec import Vault

vault = Vault.from_yaml("plysec.yaml")
token = vault.protect(b"sensitive customer payload", aad=b"tenant:42")
plaintext = vault.unprotect(token, aad=b"tenant:42")
```

---

## Contributing & security

- Contributions: see [CONTRIBUTING.md](CONTRIBUTING.md)
- Security reports: see [SECURITY.md](SECURITY.md)

## License

Apache-2.0 — see [LICENSE](LICENSE).
