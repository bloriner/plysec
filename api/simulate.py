"""Vercel function: POST /api/simulate — blast-radius simulation."""
import json
import sys
from http.server import BaseHTTPRequestHandler
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "src"))

from plysec import scan_snippet  # noqa: E402
from plysec.simulate import simulate_break  # noqa: E402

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
            self._send(simulate_break(report, str(payload.get("break_algo") or "")))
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
