# AGENTS.md — CryptoShift Architecture & Developer Guide

This repository is a dual-purpose monorepo serving both:
1. **PyPI Python CLI & SDK (`cryptoshift`)** — `pyproject.toml` + `src/cryptoshift/`
2. **Vercel Full-Stack Web App & Live Scanner** — `api/index.py` (FastAPI) + `public/index.html` + `vercel.json`

## Repository Layout

```text
cryptoshift/
├── AGENTS.md                   # Architecture & engineering conventions for agents
├── README.md                   # Product overview, quickstart, and SDK docs
├── pyproject.toml              # PEP 621 package config (`pip install cryptoshift`)
├── requirements.txt            # Vercel Python runtime dependencies
├── vercel.json                 # Rewrites `/api/*` to FastAPI entrypoint `api/index.py`
├── cryptoshift.yaml            # Example declarative Vault policy (Matryoshka AEAD)
├── src/
│   └── cryptoshift/
│       ├── __init__.py         # Public exports (`Vault`, `CryptoScanner`, `generate_cbom`, etc.)
│       ├── models.py           # `Severity`, `Finding`, `ScanReport` dataclasses
│       ├── scanner.py          # Python AST + multi-language regex scanner & agility scorer
│       ├── cbom.py             # CycloneDX 1.6-compatible CBOM JSON generator
│       ├── vault.py            # Policy-driven Matryoshka AEAD SDK (`AES-256-GCM` + `ChaCha20-Poly1305`)
│       └── cli.py              # Typer + Rich CLI (`scan`, `init`, `keygen`, `version`)
├── api/
│   └── index.py                # FastAPI serverless backend (`/api/scan`, `/api/health`, `/api/samples`)
├── public/
│   └── index.html              # Dark-mode landing page & interactive browser scanner
├── demo_vulnerable_app/        # Realistic vulnerable fixtures for `cryptoshift scan`
│   ├── auth_service.py
│   ├── payment_worker.py
│   ├── token_gateway.ts
│   └── config.yaml
└── tests/
    ├── test_scanner.py
    ├── test_vault.py
    └── test_api.py
```

## Core Design Principles

1. **Zero Custom Cryptographic Math**:
   `src/cryptoshift/vault.py` strictly composes vetted `pyca/cryptography` AEAD primitives (`AESGCM`, `ChaCha20Poly1305`) with `HKDF-SHA256` per-layer key derivation and authenticated envelope headers (`aad` binds format version, key version, layer order, and optional caller AAD).
2. **Single Scanner Engine**:
   Both the CLI (`cryptoshift scan <path>`) and the FastAPI endpoint (`POST /api/scan`) execute the exact same scanning & scoring engine in `src/cryptoshift/scanner.py` (`scan_path` and `scan_snippet`).
3. **Crypto-Agility First**:
   - `CRITICAL`: Broken primitives (`MD5`, `SHA1`, `DES`, `3DES`, `RC4`, `RSA-1024`, hardcoded private keys/secrets).
   - `HIGH`: Un-hybridized PQC (`ML-KEM` / `Kyber` without classical `X25519`/`ECDH` hybrid fallback, per Nov 2026 CIRG/post-quantum agility advisories), `RSA-2048`, static `ECDSA`.
   - `AGILITY_DEBT`: Direct cryptographic imports scattered across multiple business-logic files instead of isolated behind a policy wrapper (`Vault`).
4. **Windows & Cross-Platform Safety**:
   Rich terminal output uses safe formatting without OS-dependent emoji assumptions, and scanner paths normalize cleanly across Windows and POSIX.

## Local Development & Verification

```bash
python -m venv .venv
# Windows: .venv\Scripts\Activate.ps1 | macOS/Linux: source .venv/bin/activate
pip install -e ".[dev]"
pytest -v
cryptoshift scan ./demo_vulnerable_app
```
