"""Vercel function: POST /api/scan-repo — zero-clone GitHub repository scanner."""

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "src"))

from plysec.web_handlers import VercelJSONHandler  # noqa: E402


class handler(VercelJSONHandler):
    def do_POST(self):
        self.handle_scan_repo_post()
