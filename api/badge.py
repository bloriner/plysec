"""Vercel function: GET /api/badge — dynamic SVG Crypto-Agility badge."""

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "src"))

from plysec.web_handlers import VercelJSONHandler  # noqa: E402


class handler(VercelJSONHandler):
    def do_GET(self):
        self.handle_badge_get()
