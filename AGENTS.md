# AGENTS.md â€” PlySec Architecture & Developer Guide

This repository is a dual-purpose monorepo serving both:
1. **PyPI Python CLI & SDK (`plysec`)** â€” `pyproject.toml` + `src/plysec/`
2. **Vercel Full-Stack Web App & Live Scanner** â€” `api/index.py` (FastAPI) + `public/index.html` + `vercel.json`

## Repository Layout

```text
plysec/
â”œâ”€â”€ AGENTS.md                   # Architecture & engineering conventions for agents
â”œâ”€â”€ README.md                   # Product overview, quickstart, and SDK docs
â”œâ”€â”€ pyproject.toml              # PEP 621 package config (`pip install plysec`)
â”œâ”€â”€ requirements.txt            # Vercel Python runtime dependencies
â”œâ”€â”€ vercel.json                 # Rewrites `/api/*` to FastAPI entrypoint `api/index.py`
â”œâ”€â”€ plysec.yaml            # Example declarative Vault policy (Matryoshka AEAD)
â”œâ”€â”€ src/
â”‚   â””â”€â”€ plysec/
â”‚       â”œâ”€â”€ __init__.py         # Public exports (`Vault`, `CryptoScanner`, `generate_cbom`, etc.)
â”‚       â”œâ”€â”€ models.py           # `Severity`, `Finding`, `ScanReport` dataclasses
â”‚       â”œâ”€â”€ scanner.py          # Python AST + multi-language regex scanner & agility scorer
â”‚       â”œâ”€â”€ cbom.py             # CycloneDX 1.6-compatible CBOM JSON generator
â”‚       â”œâ”€â”€ vault.py            # Policy-driven Matryoshka AEAD SDK (`AES-256-GCM` + `ChaCha20-Poly1305`)
â”‚       â””â”€â”€ cli.py              # Typer + Rich CLI (`scan`, `init`, `keygen`, `version`)
â”œâ”€â”€ api/
â”‚   â””â”€â”€ index.py                # FastAPI serverless backend (`/api/scan`, `/api/health`, `/api/samples`)
â”œâ”€â”€ public/
â”‚   â””â”€â”€ index.html              # Dark-mode landing page & interactive browser scanner
â”œâ”€â”€ demo_vulnerable_app/        # Realistic vulnerable fixtures for `plysec scan`
â”‚   â”œâ”€â”€ auth_service.py
â”‚   â”œâ”€â”€ payment_worker.py
â”‚   â”œâ”€â”€ token_gateway.ts
â”‚   â””â”€â”€ config.yaml
â””â”€â”€ tests/
    â”œâ”€â”€ test_scanner.py
    â”œâ”€â”€ test_vault.py
    â””â”€â”€ test_api.py
```

## Core Design Principles

1. **Zero Custom Cryptographic Math**:
   `src/plysec/vault.py` strictly composes vetted `pyca/cryptography` AEAD primitives (`AESGCM`, `ChaCha20Poly1305`) with `HKDF-SHA256` per-layer key derivation and authenticated envelope headers (`aad` binds format version, key version, layer order, and optional caller AAD).
2. **Single Scanner Engine**:
   Both the CLI (`plysec scan <path>`) and the FastAPI endpoint (`POST /api/scan`) execute the exact same scanning & scoring engine in `src/plysec/scanner.py` (`scan_path` and `scan_snippet`).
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
plysec scan ./demo_vulnerable_app
```
