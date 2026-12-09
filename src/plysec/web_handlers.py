"""Shared web request execution helpers for FastAPI and Vercel serverless handlers."""

from __future__ import annotations

import asyncio
import json
import time
from collections import defaultdict
from http.server import BaseHTTPRequestHandler
from pathlib import Path
from typing import Any
from urllib.parse import parse_qs, urlparse

from . import __version__
from .cbom import generate_cbom
from .fixer import generate_patch_for_files
from .github_scan import GitHubScanError, get_cached_repo_score, scan_github_repo
from .hndl import evaluate_hndl
from .sarif import generate_badge_svg, shield_badge_md
from .scanner import scan_snippet
from .simulate import simulate_break

MAX_CODE_BYTES = 50 * 1024
RATE_LIMIT = 15
RATE_WINDOW = 60.0
rate_buckets: dict[str, list[float]] = defaultdict(list)


def check_ip_rate_limit(client_ip: str) -> bool:
    """Return True if client_ip is allowed; False if rate limit exceeded."""
    now = time.monotonic()
    bucket = rate_buckets[client_ip]
    rate_buckets[client_ip] = [t for t in bucket if now - t < RATE_WINDOW]
    if len(rate_buckets[client_ip]) >= RATE_LIMIT:
        return False
    rate_buckets[client_ip].append(now)
    return True


def execute_snippet_scan(
    code: str,
    *,
    filename: str = "snippet.py",
    quantum_horizon_years: float = 4.0,
) -> dict[str, Any]:
    """Run full snippet scan + HNDL Mosca + auto-fix patch + CycloneDX CBOM + badge."""
    clean_name = Path(filename).name or "snippet.py"
    report = scan_snippet(code, filename=clean_name)
    hndl = evaluate_hndl(
        report,
        quantum_horizon_years=quantum_horizon_years,
        source_map={clean_name: code},
    )
    patch = generate_patch_for_files({clean_name: code}, report.findings)
    patch.pop("updated_files", None)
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
        "hndl": hndl,
        "auto_fix": patch,
        "cbom": cbom,
        "badge_md": badge_md,
    }


def execute_simulate_break(code: str, *, filename: str, break_algo: str) -> dict[str, Any]:
    """Run snippet scan and return blast radius for `break_algo`."""
    clean_name = Path(filename).name or "snippet.py"
    report = scan_snippet(code, filename=clean_name)
    return simulate_break(report, break_algo)


class VercelJSONHandler(BaseHTTPRequestHandler):
    """Base HTTP handler for individual Vercel Python serverless endpoints."""

    def _client_ip(self) -> str:
        xff = self.headers.get("x-forwarded-for", "")
        if xff:
            return xff.split(",")[0].strip()
        if self.client_address:
            return str(self.client_address[0])
        return "vercel"

    def _guard_rate_limit(self) -> bool:
        if not check_ip_rate_limit(self._client_ip()):
            self.send_json(
                {"error": "Rate limit exceeded. Maximum 15 requests per minute per IP."},
                status=429,
                extra_headers={"Retry-After": "60"},
            )
            return False
        return True

    def read_json(self) -> dict[str, Any]:
        length = int(self.headers.get("Content-Length") or 0)
        if length <= 0 or length > 200_000:
            return {}
        data = json.loads(self.rfile.read(length).decode("utf-8"))
        return data if isinstance(data, dict) else {}

    def query_params(self) -> dict[str, str]:
        parsed = urlparse(self.path)
        raw = parse_qs(parsed.query)
        return {k: v[0] for k, v in raw.items() if v}

    def send_json(
        self,
        payload: dict[str, Any],
        status: int = 200,
        extra_headers: dict[str, str] | None = None,
    ) -> None:
        body = json.dumps(payload).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("X-Frame-Options", "DENY")
        self.send_header("Referrer-Policy", "strict-origin-when-cross-origin")
        if extra_headers:
            for k, v in extra_headers.items():
                self.send_header(k, v)
        self.end_headers()
        self.wfile.write(body)

    def send_svg(self, svg: str) -> None:
        body = svg.encode("utf-8")
        self.send_response(200)
        self.send_header("Content-Type", "image/svg+xml")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "public, max-age=300, s-maxage=3600")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.end_headers()
        self.wfile.write(body)

    def handle_scan_post(self) -> None:
        if not self._guard_rate_limit():
            return
        try:
            payload = self.read_json()
            code = str(payload.get("code") or "")
            filename = str(payload.get("filename") or "snippet.py")
            horizon = float(payload.get("quantum_horizon_years", 4.0))
            if not code or len(code) > MAX_CODE_BYTES:
                self.send_json({"error": "Code snippet missing or exceeds 50 KB limit."}, status=422)
                return
            self.send_json(execute_snippet_scan(code, filename=filename, quantum_horizon_years=horizon))
        except Exception:
            self.send_json({"error": "Internal server error."}, status=500)

    def handle_simulate_post(self) -> None:
        if not self._guard_rate_limit():
            return
        try:
            payload = self.read_json()
            code = str(payload.get("code") or "")
            filename = str(payload.get("filename") or "snippet.py")
            break_algo = str(payload.get("break_algo") or "").strip()
            if not code or len(code) > MAX_CODE_BYTES or not break_algo:
                self.send_json({"error": "Invalid simulation payload."}, status=422)
                return
            self.send_json(execute_simulate_break(code, filename=filename, break_algo=break_algo))
        except Exception:
            self.send_json({"error": "Internal server error."}, status=500)

    def handle_scan_repo_post(self) -> None:
        if not self._guard_rate_limit():
            return
        try:
            payload = self.read_json()
            repo = str(payload.get("repo") or "").strip()
            horizon = float(payload.get("quantum_horizon_years", 4.0))
            if len(repo) < 3 or len(repo) > 200:
                self.send_json({"error": "Invalid repository slug or URL."}, status=422)
                return
            result = asyncio.run(scan_github_repo(repo, quantum_horizon_years=horizon))
            self.send_json(result)
        except GitHubScanError as exc:
            self.send_json({"error": str(exc)}, status=exc.status_code)
        except Exception:
            self.send_json({"error": "Internal server error."}, status=500)

    def handle_badge_get(self) -> None:
        params = self.query_params()
        repo = params.get("repo")
        score_raw = params.get("score")
        badge_score: int | None = None
        if score_raw is not None and score_raw.isdigit():
            val = int(score_raw)
            if 0 <= val <= 100:
                badge_score = val
        if repo:
            try:
                _, badge_score = asyncio.run(get_cached_repo_score(repo))
            except Exception:
                badge_score = None
        self.send_svg(generate_badge_svg(badge_score))

    def handle_health_get(self) -> None:
        self.send_json({"status": "ok", "version": __version__, "engine": "plysec-ast-hybrid"})

    def log_message(self, *args: Any) -> None:
        pass
