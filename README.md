# CryptoShift

**Stop Hardcoding Math That Breaks. Audit Your Repo's Crypto-Agility in 10 Seconds.**

CryptoShift is an open-source **Zero-Trust CBOM Scanner, Post-Quantum Exposure Auditor, and Policy-Driven "Matryoshka" Crypto-Agility SDK**.

Modern breaches and cryptographic failures don't just come from `MD5` or `RSA-1024`. Following **November 2026 CIRG & Post-Quantum Crypto-Agility advisories**, deploying un-hybridized Post-Quantum primitives (`ML-KEM` / `Kyber` without classical `X25519`/`ECDH` fallback) creates a dangerous **PQC Single-Point-of-Failure**—while scattering raw cryptographic library imports across business logic creates crippling **Agility Debt**.

CryptoShift solves both in one workflow:
1. **Audit (`cryptoshift scan`)**: AST + multi-language scanner computes your **Crypto-Agility Score (0–100)**, estimates remediation engineering hours, and exports a **CycloneDX 1.6 CBOM JSON**.
2. **Abstract (`cryptoshift.Vault`)**: Write `Vault.protect(data)` and `Vault.unprotect(token)` once. Hot-swap nested AEAD layers (`AES-256-GCM` braided with `ChaCha20-Poly1305` via `HKDF-SHA256`) and rotate key versions declaratively in `cryptoshift.yaml`—zero business-logic rewrites.

---

## Quickstart

### 1. Install the CLI & SDK

```bash
pip install cryptoshift
```

*(For local development from source: `pip install -e ".[dev]"`)*

### 2. Audit a Repository

```bash
cryptoshift scan ./demo_vulnerable_app
```

Export a CycloneDX-compatible Cryptographic Bill of Materials (CBOM) and enforce CI gates:

```bash
cryptoshift scan ./demo_vulnerable_app --cbom cbom.json --fail-under 70
```

### 3. Replace Hardcoded Crypto with `cryptoshift.Vault`

Create a `cryptoshift.yaml` policy (`cryptoshift init`):

```yaml
version: 1
active_key_version: "v2"
layers:
  - "aes-256-gcm"
  - "chacha20-poly1305"
keys:
  v1: "env:CRYPTOSHIFT_MASTER_KEY_V1"
  v2: "env:CRYPTOSHIFT_MASTER_KEY_V2"
```

Use the SDK once in application code:

```python
from cryptoshift import Vault

vault = Vault.from_yaml("cryptoshift.yaml")
token = vault.protect(b"sensitive customer payload")
plaintext = vault.unprotect(token)
```

Need to rotate keys (`v2` → `v3`) or reverse/upgrade the cipher braid? Update `cryptoshift.yaml`—`Vault.unprotect()` automatically inspects the authenticated envelope header to peel legacy layers and key versions with zero downtime.

---

## What CryptoShift Detects

| Severity | Category | Examples |
|---|---|---|
| **CRITICAL** | Broken Primitives & Hardcoded Secrets | `MD5`, `SHA1`, `DES`, `3DES`, `RC4`, `RSA-1024`, hardcoded PEM private keys & literal AES/JWT secrets |
| **HIGH** | PQC Single-Point-of-Failure & Legacy Asymmetric | Standalone `ML-KEM` / `Kyber` without `X25519`/`ECDH` hybrid fallback (CIRG Nov 2026), `RSA-2048`, static `ECDSA` |
| **AGILITY_DEBT** | Scattered Crypto Coupling | Direct `hashlib`/`cryptography`/`node:crypto` imports spread across multiple business-logic files |

Supported languages & configs: **Python (AST + rules), TypeScript/JavaScript, Go, Java, Rust, YAML, JSON, and `.env`**.

---

## Web App & Interactive Scanner

CryptoShift also ships a FastAPI serverless backend (`api/index.py`) and dark-mode interactive browser scanner (`public/index.html`) ready for Vercel deployment:

- `POST /api/scan` — Instant browser-based Crypto-Agility Score + CycloneDX CBOM export
- `GET /api/samples` — Pre-loaded vulnerable microservices for instant testing
- `GET /api/health` — Service health & engine metadata

Run locally:

```bash
uvicorn api.index:app --reload
```

---

## License

Apache-2.0
