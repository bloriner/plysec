"""Vercel serverless entrypoint + FastAPI ASGI app for PlySec Live Audit — v0.3.0."""

from __future__ import annotations

import sys
from pathlib import Path

from fastapi import FastAPI, Query, Request
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse, JSONResponse, Response
from pydantic import BaseModel, Field

ROOT_DIR = Path(__file__).resolve().parent.parent
SRC_DIR = ROOT_DIR / "src"
if str(SRC_DIR) not in sys.path:
    sys.path.insert(0, str(SRC_DIR))

from plysec import GitHubScanError, __version__, generate_badge_svg, scan_github_repo  # noqa: E402
from plysec.github_scan import get_cached_repo_score  # noqa: E402
from plysec.web_handlers import (  # noqa: E402
    MAX_CODE_BYTES,
    VercelJSONHandler,
    check_ip_rate_limit,
    execute_simulate_break,
    execute_snippet_scan,
    rate_buckets,
)

# Re-export rate_buckets under legacy test name _rate_buckets
_rate_buckets = rate_buckets

app = FastAPI(
    title="PlySec Live Audit API",
    version=__version__,
    description="Zero-Trust CBOM, HNDL Quantum Risk & Post-Quantum Crypto-Agility Scanner API",
    openapi_url="/api/openapi.json",
    docs_url=None,
    redoc_url=None,
)

app.add_middleware(
    CORSMiddleware,
    allow_origin_regex=(
        r"https://(?:www\.)?plysec\.dev|"
        r"https://plysec.*\.vercel\.app|"
        r"http://localhost(?::\d+)?|"
        r"http://127\.0\.0\.1(?::\d+)?"
    ),
    allow_methods=["GET", "POST", "OPTIONS"],
    allow_headers=["Content-Type", "Accept"],
    max_age=600,
)


@app.middleware("http")
async def add_security_headers(request: Request, call_next):
    response = await call_next(request)
    response.headers["X-Content-Type-Options"] = "nosniff"
    if request.url.path != "/api/badge":
        response.headers["X-Frame-Options"] = "DENY"
    response.headers["Referrer-Policy"] = "strict-origin-when-cross-origin"
    response.headers["Strict-Transport-Security"] = "max-age=63072000; includeSubDomains; preload"
    return response


def _get_client_ip(request: Request) -> str:
    xff = request.headers.get("x-forwarded-for", "")
    if xff:
        return xff.split(",")[0].strip()
    if request.client:
        return request.client.host
    return "testclient"


def _check_rate_limit(request: Request) -> JSONResponse | None:
    if not check_ip_rate_limit(_get_client_ip(request)):
        return JSONResponse(
            {"error": "Rate limit exceeded. Maximum 15 requests per minute per IP."},
            status_code=429,
            headers={"Retry-After": "60"},
        )
    return None


@app.exception_handler(Exception)
async def generic_exception_handler(request: Request, exc: Exception):
    return JSONResponse({"error": "Internal server error."}, status_code=500)


class ScanRequest(BaseModel):
    """Payload for live browser snippet auditing."""

    code: str = Field(..., min_length=1, max_length=MAX_CODE_BYTES)
    filename: str = Field(default="auth_service.py", min_length=1, max_length=128)
    quantum_horizon_years: float = Field(default=4.0, ge=0.5, le=30.0)


class SimulateRequest(BaseModel):
    """Payload for blast-radius simulation."""

    code: str = Field(..., min_length=1, max_length=MAX_CODE_BYTES)
    filename: str = Field(default="snippet.py", min_length=1, max_length=128)
    break_algo: str = Field(..., min_length=1, max_length=64)


class RepoScanRequest(BaseModel):
    """Payload for zero-clone GitHub repository scanning."""

    repo: str = Field(..., min_length=3, max_length=200)
    quantum_horizon_years: float = Field(default=4.0, ge=0.5, le=30.0)


SAMPLES: dict[str, dict[str, str]] = {
    "pqc_exposure": {
        "label": "Post-Quantum ML-KEM + HNDL Risk",
        "filename": "patient_vault_auth.py",
        "code": (
            "import hashlib\n"
            "import oqs\n"
            "from cryptography.hazmat.primitives.asymmetric import rsa\n\n"
            'PATIENT_ARCHIVE_SECRET = "demo-hardcoded-hipaa-key-994812"\n\n'  # plysec:ignore
            "def hash_session(session_id: str) -> str:\n"
            "    return hashlib.md5(session_id.encode()).hexdigest()\n\n"
            "def create_archive_key():\n"
            "    return rsa.generate_private_key(public_exponent=65537, key_size=2048)\n\n"
            "def establish_pqc_channel(peer_pk: bytes):\n"
            '    kem = oqs.KeyEncapsulation("ML-KEM-768")\n'
            "    return kem.encap_secret(peer_pk)\n"
        ),
    },
    "legacy_banking": {
        "label": "Legacy Banking RSA/MD5",
        "filename": "token_gateway.ts",
        "code": (
            'import crypto from "node:crypto";\n'
            'import { ml_kem768 } from "@noble/post-quantum/ml-kem";\n\n'
            'const AES_KEY = "hardcoded-ts-aes-key-demo-only-0123";\n\n'  # plysec:ignore
            "export function hashToken(token: string): string {\n"
            '  return crypto.createHash("md5").update(token).digest("hex");\n'
            "}\n\n"
            "export function legacyCipher(key: Buffer, iv: Buffer) {\n"
            '  return crypto.createCipheriv("des-ede3-cbc", key, iv);\n'
            "}\n\n"
            "export function pqcSession(pk: Uint8Array) {\n"
            "  return ml_kem768.encapsulate(pk);\n"
            "}\n"
        ),
    },
    "clean_vault": {
        "label": "Clean Agile Vault Code",
        "filename": "payments.py",
        "code": (
            "from plysec import Vault\n\n"
            'vault = Vault.from_yaml("plysec.yaml")\n\n'
            "def encrypt_card(card_number: str) -> str:\n"
            "    return vault.protect(card_number.encode())\n\n"
            "def decrypt_card(token: str) -> str:\n"
            "    return vault.unprotect(token).decode()\n"
        ),
    },
    "python": {
        "label": "Python Microservice (Standalone ML-KEM + RSA-2048 + MD5)",
        "filename": "auth_service.py",
        "code": (
            "import hashlib\n"
            "import oqs\n"
            "from cryptography.hazmat.primitives.asymmetric import rsa\n\n"
            'JWT_SECRET = "demo-hardcoded-jwt-secret-994812"\n\n'  # plysec:ignore
            "def hash_session(session_id: str) -> str:\n"
            "    return hashlib.md5(session_id.encode()).hexdigest()\n\n"
            "def create_signing_key():\n"
            "    return rsa.generate_private_key(public_exponent=65537, key_size=2048)\n\n"
            "def establish_pqc_channel(peer_pk: bytes):\n"
            '    kem = oqs.KeyEncapsulation("ML-KEM-768")\n'
            "    return kem.encap_secret(peer_pk)\n"
        ),
    },
}


@app.get("/api/health")
def health() -> dict[str, str]:
    """Health check endpoint."""
    return {"status": "ok", "version": __version__, "engine": "plysec-ast-hybrid"}


@app.get("/api/samples")
def get_samples() -> dict[str, dict[str, str]]:
    """Return curated samples for the interactive browser demo."""
    return SAMPLES


@app.post("/api/scan")
async def run_scan(request: Request, payload: ScanRequest) -> dict:
    """Audit submitted code/config snippet and return Score + HNDL + Auto-Fix + CycloneDX CBOM."""
    rate_resp = _check_rate_limit(request)
    if rate_resp is not None:
        return rate_resp
    return execute_snippet_scan(
        payload.code,
        filename=payload.filename,
        quantum_horizon_years=payload.quantum_horizon_years,
    )


@app.post("/api/scan-repo")
async def run_repo_scan(request: Request, payload: RepoScanRequest):
    """Zero-clone live audit of any public GitHub repository."""
    rate_resp = _check_rate_limit(request)
    if rate_resp is not None:
        return rate_resp
    try:
        return await scan_github_repo(payload.repo, quantum_horizon_years=payload.quantum_horizon_years)
    except GitHubScanError as exc:
        return JSONResponse({"error": str(exc)}, status_code=exc.status_code)


@app.post("/api/simulate")
async def run_simulate(request: Request, payload: SimulateRequest) -> dict:
    """Simulate blast radius if a specific algorithm breaks today."""
    rate_resp = _check_rate_limit(request)
    if rate_resp is not None:
        return rate_resp
    return execute_simulate_break(payload.code, filename=payload.filename, break_algo=payload.break_algo)


@app.get("/api/badge")
async def get_badge(
    repo: str | None = Query(default=None, max_length=160),
    score: int | None = Query(default=None, ge=0, le=100),
) -> Response:
    """Return a Shields-style SVG Crypto-Agility badge for GitHub READMEs."""
    badge_score = score
    if repo:
        _, badge_score = await get_cached_repo_score(repo)
    return Response(
        content=generate_badge_svg(badge_score),
        media_type="image/svg+xml",
        headers={"Cache-Control": "public, max-age=300, s-maxage=3600"},
    )


@app.get("/")
def serve_landing() -> FileResponse:
    """Serve static landing page when running FastAPI locally via uvicorn."""
    index_path = ROOT_DIR / "public" / "index.html"
    if not index_path.is_file():
        from fastapi import HTTPException

        raise HTTPException(status_code=404, detail="public/index.html not found.")
    return FileResponse(index_path)


class handler(VercelJSONHandler):
    """Vercel native Python handler fallback for `/api/index` or `/api/health`."""

    def do_GET(self):
        if self.path.endswith("/samples"):
            self.send_json(SAMPLES)
        elif self.path.endswith("/badge"):
            self.handle_badge_get()
        else:
            self.handle_health_get()

    def do_POST(self):
        if self.path.endswith("/simulate"):
            self.handle_simulate_post()
        elif self.path.endswith("/scan-repo"):
            self.handle_scan_repo_post()
        else:
            self.handle_scan_post()
