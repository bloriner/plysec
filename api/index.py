"""Vercel Serverless & Local FastAPI entrypoint for PlySec Live Audit â€” hardened v0.2.0."""

from __future__ import annotations

import sys
import time
from collections import defaultdict
from pathlib import Path

from fastapi import FastAPI, Request
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse, JSONResponse
from pydantic import BaseModel, Field

ROOT_DIR = Path(__file__).resolve().parent.parent
SRC_DIR = ROOT_DIR / "src"
if str(SRC_DIR) not in sys.path:
    sys.path.insert(0, str(SRC_DIR))

from plysec import __version__, generate_cbom, generate_sarif, scan_snippet, shield_badge_md  # noqa: E402
from plysec.simulate import simulate_break  # noqa: E402

# ---------------------------------------------------------------------------
# App & security headers middleware
# ---------------------------------------------------------------------------

app = FastAPI(
    title="PlySec Live Audit API",
    version=__version__,
    description="Zero-Trust CBOM & Post-Quantum Crypto-Agility Scanner API",
    # Strip internal detail from auto-generated error responses
    openapi_url="/api/openapi.json",
    docs_url=None,
    redoc_url=None,
)

# CORS â€” allow production, preview deployments, and local dev only
app.add_middleware(
    CORSMiddleware,
    allow_origin_regex=r"https://plysec.*\.vercel\.app|http://localhost(:\d+)?|http://127\.0\.0\.1(:\d+)?",
    allow_methods=["GET", "POST", "OPTIONS"],
    allow_headers=["Content-Type", "Accept"],
    max_age=600,
)


@app.middleware("http")
async def add_security_headers(request: Request, call_next):
    response = await call_next(request)
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["X-Frame-Options"] = "DENY"
    response.headers["Referrer-Policy"] = "strict-origin-when-cross-origin"
    response.headers["Strict-Transport-Security"] = "max-age=63072000; includeSubDomains; preload"
    return response


# ---------------------------------------------------------------------------
# Rate limiting â€” sliding window, per IP, in-process (burst protection)
# ---------------------------------------------------------------------------

_RATE_LIMIT = 15          # max requests per window
_RATE_WINDOW = 60.0       # seconds
_rate_buckets: dict[str, list[float]] = defaultdict(list)


def _get_client_ip(request: Request) -> str:
    xff = request.headers.get("x-forwarded-for", "")
    if xff:
        return xff.split(",")[0].strip()
    if request.client:
        return request.client.host
    return "testclient"


def _check_rate_limit(request: Request) -> JSONResponse | None:
    ip = _get_client_ip(request)
    now = time.monotonic()
    bucket = _rate_buckets[ip]
    # Prune expired timestamps
    _rate_buckets[ip] = [t for t in bucket if now - t < _RATE_WINDOW]
    if len(_rate_buckets[ip]) >= _RATE_LIMIT:
        return JSONResponse(
            {"error": "Rate limit exceeded. Maximum 15 requests per minute per IP."},
            status_code=429,
            headers={"Retry-After": "60"},
        )
    _rate_buckets[ip].append(now)
    return None


# ---------------------------------------------------------------------------
# Generic exception handler â€” no stack traces in responses
# ---------------------------------------------------------------------------

@app.exception_handler(Exception)
async def generic_exception_handler(request: Request, exc: Exception):
    return JSONResponse({"error": "Internal server error."}, status_code=500)


# ---------------------------------------------------------------------------
# Request/response models â€” strict payload caps
# ---------------------------------------------------------------------------

_MAX_CODE = 50 * 1024  # 50 KB hard cap


class ScanRequest(BaseModel):
    """Payload for live browser snippet auditing."""
    code: str = Field(..., min_length=1, max_length=_MAX_CODE, description="Source or config snippet (max 50 KB).")
    filename: str = Field(default="auth_service.py", min_length=1, max_length=128)


class SimulateRequest(BaseModel):
    """Payload for blast-radius simulation."""
    code: str = Field(..., min_length=1, max_length=_MAX_CODE, description="Source or config snippet (max 50 KB).")
    filename: str = Field(default="snippet.py", min_length=1, max_length=128)
    break_algo: str = Field(..., min_length=1, max_length=64, description="Algorithm name, e.g. 'ML-KEM', 'RSA-2048'.")


# ---------------------------------------------------------------------------
# Curated samples
# ---------------------------------------------------------------------------

SAMPLES: dict[str, dict[str, str]] = {
    "pqc_exposure": {
        "label": "Post-Quantum ML-KEM Exposure",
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
    "legacy_banking": {
        "label": "Legacy Banking RSA/MD5",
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
    "clean_vault": {
        "label": "Clean Agile Vault Code",
        "filename": "payments.py",
        "code": (
            'from plysec import Vault\n\n'
            '# All crypto isolated behind policy-driven Vault abstraction\n'
            'vault = Vault(policy_path="plysec.yaml")\n\n'
            'def encrypt_card(card_number: str) -> str:\n'
            '    token = vault.protect(card_number.encode())\n'
            '    return token\n\n'
            'def decrypt_card(token: str) -> str:\n'
            '    return vault.unprotect(token).decode()\n'
        ),
    },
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
            '    kem = oqs.KeyEncapsulation("ML-KEM-768")\n'
            '    return kem.encap_secret(peer_pk)\n'
        ),
    },
}


# ---------------------------------------------------------------------------
# Endpoints
# ---------------------------------------------------------------------------

@app.get("/api/health")
def health() -> dict[str, str]:
    """Health check endpoint."""
    return {
        "status": "ok",
        "version": __version__,
        "engine": "plysec-ast-hybrid",
    }


@app.get("/api/samples")
def get_samples() -> dict[str, dict[str, str]]:
    """Return curated vulnerable samples for the interactive browser demo."""
    return SAMPLES


@app.post("/api/scan")
async def run_scan(request: Request, payload: ScanRequest) -> dict:
    """Audit submitted code/config snippet and return Agility Score + CycloneDX CBOM."""
    rate_resp = _check_rate_limit(request)
    if rate_resp is not None:
        return rate_resp

    # Never log submitted code snippets
    clean_name = Path(payload.filename).name or "snippet.py"

    report = scan_snippet(payload.code, filename=clean_name)
    cbom = generate_cbom(report, tool_version=__version__)
    badge_md = shield_badge_md(report.agility_score)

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
        "badge_md": badge_md,
    }


@app.post("/api/simulate")
async def run_simulate(request: Request, payload: SimulateRequest) -> dict:
    """Simulate blast radius if a specific algorithm breaks today."""
    rate_resp = _check_rate_limit(request)
    if rate_resp is not None:
        return rate_resp

    clean_name = Path(payload.filename).name or "snippet.py"
    report = scan_snippet(payload.code, filename=clean_name)
    return simulate_break(report, payload.break_algo)


@app.get("/")
def serve_landing() -> FileResponse:
    """Serve static landing page when running FastAPI locally via uvicorn."""
    index_path = ROOT_DIR / "public" / "index.html"
    if not index_path.is_file():
        from fastapi import HTTPException
        raise HTTPException(status_code=404, detail="public/index.html not found.")
    return FileResponse(index_path)


# ---------------------------------------------------------------------------
# Vercel native handler (bypasses ASGI routing quirks in serverless runtime)
# ---------------------------------------------------------------------------

import json as _json
from http.server import BaseHTTPRequestHandler as _BaseHandler
from urllib.parse import urlparse as _urlparse


class handler(_BaseHandler):
    def _send_json(self, payload, status=200):
        body = _json.dumps(payload).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _read_json(self):
        length = int(self.headers.get("Content-Length") or 0)
        if length <= 0 or length > 200_000:
            return {}
        return _json.loads(self.rfile.read(length).decode("utf-8"))

    def do_GET(self):
        path = _urlparse(self.path).path
        if path.endswith("/health"):
            self._send_json({"status": "ok", "version": __version__, "engine": "plysec-ast-hybrid"})
        elif path.endswith("/samples"):
            self._send_json(SAMPLES)
        else:
            self._send_json({"error": "Not found."}, status=404)

    def do_POST(self):
        path = _urlparse(self.path).path
        try:
            payload = self._read_json()
            code = str(payload.get("code") or "")
            filename = Path(str(payload.get("filename") or "snippet.py")).name or "snippet.py"
            if not code or len(code) > _MAX_CODE:
                self._send_json({"error": "Code snippet missing or too large."}, status=422)
                return
            report = scan_snippet(code, filename=filename)
            if path.endswith("/simulate"):
                self._send_json(simulate_break(report, str(payload.get("break_algo") or "")))
                return
            self._send_json({
                "score": report.agility_score,
                "grade": report.grade,
                "target": report.target,
                "scanned_files": report.scanned_files,
                "counts_by_severity": report.counts_by_severity,
                "estimated_remediation_hours": report.estimated_remediation_hours,
                "estimated_remediation_cost_usd": report.estimated_remediation_cost_usd,
                "findings": [f.to_dict() for f in report.findings],
                "cbom": generate_cbom(report, tool_version=__version__),
                "badge_md": shield_badge_md(report.agility_score),
            })
        except Exception:
            self._send_json({"error": "Internal server error."}, status=500)

    def log_message(self, *args):
        pass
