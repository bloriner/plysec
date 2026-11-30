"""Vercel Serverless & Local FastAPI entrypoint for CryptoShift Live Audit."""

from __future__ import annotations

import sys
from pathlib import Path

from fastapi import FastAPI, HTTPException
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse
from pydantic import BaseModel, Field

ROOT_DIR = Path(__file__).resolve().parent.parent
SRC_DIR = ROOT_DIR / "src"
if str(SRC_DIR) not in sys.path:
    sys.path.insert(0, str(SRC_DIR))

from cryptoshift import __version__, generate_cbom, scan_snippet  # noqa: E402

app = FastAPI(
    title="CryptoShift Live Audit API",
    version=__version__,
    description="Zero-Trust CBOM & Post-Quantum Crypto-Agility Scanner API",
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_methods=["GET", "POST", "OPTIONS"],
    allow_headers=["*"],
)

SAMPLES: dict[str, dict[str, str]] = {
    "python": {
        "label": "Python Microservice (Standalone ML-KEM + RSA-2048 + MD5)",
        "filename": "auth_service.py",
        "code": (
            'import hashlib\n'
            'import oqs\n'
            'from cryptography.hazmat.primitives.asymmetric import rsa\n\n'
            'JWT_SECRET = "demo-hardcoded-jwt-secret-994812"\n\n'
            'def hash_session(session_id: str) -> str:\n'
            '    return hashlib.md5(session_id.encode()).hexdigest()\n\n'
            'def create_signing_key():\n'
            '    return rsa.generate_private_key(public_exponent=65537, key_size=2048)\n\n'
            'def establish_pqc_channel(peer_pk: bytes):\n'
            '    # CIRG Nov 2026 Risk: Un-hybridized ML-KEM-768 without X25519 fallback\n'
            '    kem = oqs.KeyEncapsulation("ML-KEM-768")\n'
            '    return kem.encap_secret(peer_pk)\n'
        ),
    },
    "typescript": {
        "label": "TypeScript Auth Gateway (3DES + MD5 + Standalone ML-KEM)",
        "filename": "token_gateway.ts",
        "code": (
            'import crypto from "node:crypto";\n'
            'import { ml_kem768 } from "@noble/post-quantum/ml-kem";\n\n'
            'const AES_KEY = "hardcoded-ts-aes-key-demo-only-0123";\n\n'
            'export function hashToken(token: string): string {\n'
            '  return crypto.createHash("md5").update(token).digest("hex");\n'
            '}\n\n'
            'export function legacyCipher(key: Buffer, iv: Buffer) {\n'
            '  return crypto.createCipheriv("des-ede3-cbc", key, iv);\n'
            '}\n\n'
            'export function pqcSession(pk: Uint8Array) {\n'
            '  return ml_kem768.encapsulate(pk);\n'
            '}\n'
        ),
    },
    "yaml": {
        "label": "Deployment Config YAML (TLS 1.0 + Un-hybridized KEM)",
        "filename": "config.yaml",
        "code": (
            'service: checkout-api\n'
            'tls_min_version: TLSv1.0\n'
            'key_exchange: ML-KEM-768\n'
            'JWT_SIGNING_SECRET: "demo-yaml-secret-do-not-deploy-1234"\n'
        ),
    },
}


class ScanRequest(BaseModel):
    """Payload for live browser snippet auditing."""

    code: str = Field(..., min_length=1, max_length=200_000, description="Source or config snippet.")
    filename: str = Field(default="auth_service.py", min_length=1, max_length=128)


@app.get("/api/health")
def health() -> dict[str, str]:
    """Health check endpoint."""
    return {
        "status": "ok",
        "version": __version__,
        "engine": "cryptoshift-ast-hybrid",
    }


@app.get("/api/samples")
def get_samples() -> dict[str, dict[str, str]]:
    """Return curated vulnerable samples for the interactive browser demo."""
    return SAMPLES


@app.post("/api/scan")
def run_scan(payload: ScanRequest) -> dict:
    """Audit submitted code/config snippet and return Agility Score + CycloneDX CBOM."""
    clean_name = Path(payload.filename).name or "snippet.py"
    if len(clean_name) > 100:
        raise HTTPException(status_code=400, detail="Filename too long.")

    report = scan_snippet(payload.code, filename=clean_name)
    cbom = generate_cbom(report, tool_version=__version__)

    return {
        "score": report.agility_score,
        "grade": report.grade,
        "target": report.target,
        "scanned_files": report.scanned_files,
        "counts_by_severity": report.counts_by_severity,
        "estimated_remediation_hours": report.estimated_remediation_hours,
        "estimated_remediation_cost_usd": report.estimated_remediation_cost_usd,
        "findings": [f.to_dict() for f in report.findings],
        "cbom": cbom,
    }


@app.get("/")
def serve_landing() -> FileResponse:
    """Serve static landing page when running FastAPI locally via uvicorn."""
    index_path = ROOT_DIR / "public" / "index.html"
    if not index_path.is_file():
        raise HTTPException(status_code=404, detail="public/index.html not found.")
    return FileResponse(index_path)
