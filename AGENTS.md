# AGENTS.md — PlySec Architecture & Developer Guide

This repository is a dual-purpose monorepo serving both:
1. **PyPI Python CLI & SDK (`plysec`)** — `pyproject.toml` + `src/plysec/`
2. **Vercel Full-Stack Web App & Live Scanner** — `api/index.py` (FastAPI) + `public/index.html` + `vercel.json`

## Repository Layout

```text
plysec/
├── AGENTS.md                   # Architecture & engineering conventions for agents
├── README.md                   # Product overview, quickstart, and SDK docs
├── action.yml                  # Reusable GitHub Action (`uses: bloriner/plysec@main`)
├── .pre-commit-hooks.yaml      # Pre-commit hook definition
├── pyproject.toml              # PEP 621 package config (`pip install plysec`)
├── requirements.txt            # Vercel Python runtime dependencies
├── vercel.json                 # Rewrites `/api/*` to FastAPI entrypoint `api/index.py`
├── plysec.yaml                 # Example declarative Vault policy (Matryoshka AEAD)
├── src/
│   └── plysec/
│       ├── __init__.py         # Public exports (`Vault`, `CryptoScanner`, `evaluate_hndl`, etc.)
│       ├── models.py           # `Severity`, `Finding`, `ScanReport` dataclasses
│       ├── scanner.py          # Python AST + multi-language + supply-chain scanner
│       ├── hndl.py             # Harvest-Now-Decrypt-Later (Mosca X + Y > Z) engine
│       ├── github_scan.py      # Zero-clone GitHub public repo scanner
│       ├── fixer.py            # Safe unified diff auto-fix generator
│       ├── simulate.py         # Algorithm break Blast-Radius simulator
│       ├── cbom.py             # CycloneDX 1.6-compatible CBOM JSON generator
│       ├── sarif.py            # SARIF 2.1.0 & Shields/SVG badge generator
│       ├── mcp_server.py       # Zero-dependency stdio MCP server (`plysec mcp`)
│       ├── vault.py            # Policy-driven Matryoshka AEAD SDK (`AES-256-GCM` + `ChaCha20-Poly1305`)
│       └── cli.py              # Typer + Rich CLI (`scan`, `simulate`, `fix`, `mcp`, `init`, `keygen`)
├── api/
│   └── index.py                # FastAPI serverless backend (`/api/scan`, `/api/scan-repo`, `/api/badge`, `/api/simulate`, `/api/health`)
├── public/
│   ├── index.html              # Dark-mode landing page & interactive scanner
│   └── og-card.svg             # OpenGraph social preview image
├── demo_vulnerable_app/        # Realistic vulnerable fixtures for `plysec scan`
└── tests/
    ├── test_scanner.py
    ├── test_vault.py
    ├── test_api.py
    ├── test_adversarial.py
    └── test_viral_features.py  # HNDL, GitHub zero-clone, fixer, supply-chain, MCP, badge SVG tests
```

## Core Design Principles

1. **Zero Custom Cryptographic Math**:
   `src/plysec/vault.py` strictly composes vetted `pyca/cryptography` AEAD primitives (`AESGCM`, `ChaCha20Poly1305`) with `HKDF-SHA256` per-layer key derivation and authenticated envelope headers (`aad` binds format version, key version, layer order, and optional caller AAD).
2. **Single Scanner Engine**:
   CLI (`plysec scan <path|gh:owner/repo>`), MCP (`plysec mcp`), and FastAPI (`/api/scan`, `/api/scan-repo`) all execute `src/plysec/scanner.py` (`scan_path`, `scan_files`, `scan_snippet`).
3. **SSRF-Safe Remote Scanning**:
   `src/plysec/github_scan.py` strictly validates `owner/repo` syntax and only connects to `https://api.github.com` and `https://raw.githubusercontent.com`.
4. **Windows & Cross-Platform Safety**:
   Rich terminal output uses safe formatting without OS-dependent emoji assumptions, and scanner paths normalize cleanly across Windows and POSIX.

## Local Development & Verification

```bash
python -m venv .venv
# Windows: .venv\Scripts\Activate.ps1 | macOS/Linux: source .venv/bin/activate
pip install -e ".[dev]"
ruff check src/ tests/ api/
pytest -v -W error
plysec scan ./src --fail-under 95
```
