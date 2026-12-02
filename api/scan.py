"""Vercel function: POST /api/scan — live snippet audit."""
import json
import sys
from http.server import BaseHTTPRequestHandler
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "src"))

from plysec import __version__, generate_cbom, scan_snippet, shield_badge_md  # noqa: E402

_MAX_CODE = 50 * 1024


class handler(BaseHTTPRequestHandler):
    def do_POST(self):
        try:
            length = int(self.headers.get("Content-Length") or 0)
            payload = json.loads(self.rfile.read(length).decode("utf-8")) if 0 < length <= 200_000 else {}
            code = str(payload.get("code") or "")
            filename = Path(str(payload.get("filename") or "snippet.py")).name or "snippet.py"
            if not code or len(code) > _MAX_CODE:
                self._send({"error": "Code snippet missing or too large."}, 422)
                return
            report = scan_snippet(code, filename=filename)
            self._send({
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
            self._send({"error": "Internal server error."}, 500)

    def _send(self, payload, status=200):
        body = json.dumps(payload).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *args):
        pass
