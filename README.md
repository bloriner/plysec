# PlySec

**Find the cryptography hiding in your codebase — before a migration deadline finds it for you.**

PlySec is a free, local scanner that inventories the cryptographic algorithms, keys, and libraries in a repository, scores how hard they would be to replace, and exports a CycloneDX Cryptographic Bill of Materials (CBOM). It runs entirely on your machine or in CI: no code leaves your environment.

Post-quantum migration is now ordinary engineering work: NIST has standardized ML-KEM, ML-DSA, and SLH-DSA, and the hard part for most teams is not picking an algorithm — it is knowing where the old ones live. PlySec answers that question in one command.

## Quickstart (30 seconds)

```bash
git clone https://github.com/bloriner/plysec.git
cd plysec
pip install -e .
plysec scan ./demo_vulnerable_app
```

A PyPI release (`pip install plysec`) is being prepared; until it lands, install from source as above.

Example output (abridged):

```text
╭─ PlySec Zero-Trust Audit - ./demo_vulnerable_app ─╮
│ Crypto-Agility Score: 41/100 (Grade F)   |   Files Scanned: 6
│ Findings: CRITICAL: 4  |  HIGH (PQC/Legacy): 3  |  AGILITY_DEBT: 2
│ Estimated Remediation: 18.5 hrs (~$2,775 USD)
╰──────────────────────────────────────────────────╯
```

Export a CBOM and gate CI on the score:

```bash
plysec scan . --cbom cbom.json --fail-under 70
```

## Use it in CI

Add the scan to GitHub Actions in a few lines:

```yaml
- uses: bloriner/plysec@main
  with:
    path: "."
    fail-under: "70"
    cbom: "cbom.json"
```

You can also emit SARIF (`--sarif findings.sarif`) for GitHub Code Scanning, or print a Markdown score badge for your README (`--badge`).

## What PlySec detects

| Severity | Category | Examples |
|---|---|---|
| **CRITICAL** | Broken primitives & hardcoded secrets | `MD5`, `SHA1`, `DES`, `3DES`, `RC4`, `RSA-1024`, hardcoded PEM private keys, literal AES/JWT secrets |
| **HIGH** | Legacy asymmetric & PQC diversity review | `RSA-2048`, static `ECDSA`; standalone `ML-KEM`/`Kyber` flagged for hybrid/diversity review (see note below) |
| **AGILITY_DEBT** | Scattered crypto coupling | Direct `hashlib`/`cryptography`/`node:crypto` imports spread across business-logic files |

Supported languages & configs: **Python (AST + rules), TypeScript/JavaScript, Go, Java, Rust, YAML, JSON, and `.env`**.

### A note on the November 2026 lattice results

In November 2026, Anthropic reported a theoretical quantum algorithm against structured-lattice problems underlying ML-KEM and ML-DSA. Anthropic and the independent Cryptography Incident Review Group both characterized the attack as impractical ("galactic" cost) at deployed parameter sizes, and ML-KEM/ML-DSA remain recommended standards. PlySec does **not** claim ML-KEM is broken. It flags single-algorithm PQC deployments for *diversity review* — the same reason hybrid key exchange (classical + PQC) is widely recommended — and it inventories everything so a future algorithm change is a planned migration, not an emergency.

## What PlySec is not

- **Not a proof of security.** PlySec is static analysis. It can miss cryptography hidden behind wrappers, generated code, or binaries, and it can flag safe code that merely mentions an algorithm name. Treat findings as a review queue, not a verdict.
- **Not a substitute for cryptographic review.** Decisions about algorithms, parameters, and protocols still need qualified review.
- **Not a runtime monitor.** PlySec reads source and config files. It does not inspect live traffic, certificates in production, or HSM contents.

## The Vault (secondary, experimental)

PlySec also ships `plysec.Vault`, a small policy-driven wrapper that demonstrates crypto-agility for data at rest: application code calls `Vault.protect(data)` / `Vault.unprotect(token)` once, and the cipher layers and key versions live in `plysec.yaml`, so rotation does not require code changes. It composes standard AEAD primitives (AES-256-GCM and ChaCha20-Poly1305 via HKDF-SHA256) from the `cryptography` library — no custom math.

Be clear-eyed about scope: the Vault is a demonstration of the agility pattern, not a post-quantum key-exchange system and not a replacement for a vetted KMS/HSM-backed design. Evaluate it like any young security code before trusting it with production data.

```bash
plysec init          # writes a starter plysec.yaml
plysec keygen        # prints a master key for your env var
```

```python
from plysec import Vault

vault = Vault.from_yaml("plysec.yaml")
token = vault.protect(b"sensitive customer payload")
plaintext = vault.unprotect(token)
```

## Web demo

The repo includes an optional FastAPI demo backend (`api/index.py`) and a static browser scanner (`public/index.html`) for Vercel deployment. The web dependencies are an optional extra, not part of the CLI install:

```bash
pip install -e ".[web]"
uvicorn api.index:app --reload
```

## Contributing & security

- Contributions: see [CONTRIBUTING.md](CONTRIBUTING.md).
- Security reports: see [SECURITY.md](SECURITY.md).

## License

Apache-2.0 — see [LICENSE](LICENSE).
