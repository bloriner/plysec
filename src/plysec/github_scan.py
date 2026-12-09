"""Zero-Clone GitHub Repository Scanner.

Safely fetches public GitHub repository trees and crypto-relevant files in memory
using strict GitHub URL/slug validation (no arbitrary URL fetching / zero SSRF).
"""

from __future__ import annotations

import asyncio
import os
import re
import time
from pathlib import Path
from typing import Any

import httpx

from .cbom import generate_cbom
from .hndl import evaluate_hndl
from .models import ScanReport
from .sarif import shield_badge_md
from .scanner import IGNORED_DIRS, CryptoScanner, _is_manifest_file, _should_scan_file

_OWNER_REPO_RE = re.compile(r"^([A-Za-z0-9_.-]{1,64})/([A-Za-z0-9_.-]{1,100})$")
_GITHUB_URL_RE = re.compile(
    r"^https?://(?:www\.)?github\.com/([A-Za-z0-9_.-]{1,64})/([A-Za-z0-9_.-]{1,100})(?:\.git|/.*)?$",
    re.IGNORECASE,
)

_HIGH_SIGNAL_PATH_RE = re.compile(
    r"(auth|crypt|cipher|sec|key|token|vault|tls|ssl|jwt|cert|hash|sign|login|oauth|kms|pqc|kem)",
    re.IGNORECASE,
)
_LOW_SIGNAL_PATH_RE = re.compile(
    r"(^|/)(tests?|__tests__|spec|fixtures?|mocks?|examples?|demos?|demo_vulnerable_app|docs?)(/|$)",
    re.IGNORECASE,
)

_MAX_GH_FILES = 30
_MAX_GH_FILE_BYTES = 262_144  # 256 KB per remote file
_CACHE_TTL_SECONDS = 300.0
_MAX_CACHE_ENTRIES = 128

_BADGE_CACHE: dict[str, tuple[float, int, str]] = {}


class GitHubScanError(Exception):
    """Raised when a GitHub repository cannot be validated or fetched."""

    def __init__(self, message: str, status_code: int = 400) -> None:
        super().__init__(message)
        self.status_code = status_code


def parse_github_repo(target: str) -> str:
    """Normalize `gh:owner/repo`, `owner/repo`, or `https://github.com/owner/repo` -> `owner/repo`."""
    raw = target.strip()
    if raw.lower().startswith("gh:"):
        raw = raw[3:].strip()

    url_match = _GITHUB_URL_RE.match(raw)
    if url_match:
        owner, repo = url_match.group(1), url_match.group(2)
    else:
        slug_match = _OWNER_REPO_RE.match(raw.strip("/"))
        if not slug_match:
            raise GitHubScanError(
                "Invalid GitHub repository reference. Use 'owner/repo' or 'https://github.com/owner/repo'.",
                status_code=400,
            )
        owner, repo = slug_match.group(1), slug_match.group(2)

    if repo.endswith(".git"):
        repo = repo[:-4]
    if ".." in owner or ".." in repo:
        raise GitHubScanError("Invalid repository path segments.", status_code=400)
    return f"{owner}/{repo}"


def is_github_target(target: str) -> bool:
    """Return True if CLI target string looks like a GitHub slug or URL."""
    stripped = target.strip()
    return stripped.lower().startswith("gh:") or bool(_GITHUB_URL_RE.match(stripped))


def _file_priority(path: str) -> tuple[int, int, str]:
    """Lower tuple sorts first: manifests & security modules ahead of tests/examples."""
    lower = path.lower()
    is_low = 1 if _LOW_SIGNAL_PATH_RE.search(lower) else 0
    if _is_manifest_file(lower):
        return (is_low, 0, lower)
    if _HIGH_SIGNAL_PATH_RE.search(lower):
        return (is_low, 1, lower)
    if lower.startswith(("src/", "app/", "api/", "lib/", "pkg/", "cmd/", "internal/")):
        return (is_low, 2, lower)
    return (is_low, 3, lower)


def _gh_headers() -> dict[str, str]:
    headers = {
        "Accept": "application/vnd.github+json",
        "User-Agent": "plysec-scanner/0.3",
    }
    token = os.environ.get("GITHUB_TOKEN", "").strip()
    if token:
        headers["Authorization"] = f"Bearer {token}"
    return headers


async def scan_github_repo(
    repo_input: str,
    *,
    max_files: int = _MAX_GH_FILES,
    quantum_horizon_years: float = 4.0,
    transport: httpx.AsyncBaseTransport | None = None,
) -> dict[str, Any]:
    """Fetch public GitHub repository files in memory and run full PlySec audit."""
    slug = parse_github_repo(repo_input)
    api_base = "https://api.github.com"
    raw_base = "https://raw.githubusercontent.com"

    client_kwargs: dict[str, Any] = {
        "timeout": httpx.Timeout(8.0, connect=4.0),
        "headers": _gh_headers(),
        "follow_redirects": True,
    }
    if transport is not None:
        client_kwargs["transport"] = transport

    async with httpx.AsyncClient(**client_kwargs) as client:
        meta_resp = await client.get(f"{api_base}/repos/{slug}")
        if meta_resp.status_code == 404:
            raise GitHubScanError(f"Repository '{slug}' not found or is private.", status_code=404)
        if meta_resp.status_code in (403, 429):
            raise GitHubScanError("GitHub API rate limit reached. Try again later.", status_code=429)
        if meta_resp.status_code >= 400:
            raise GitHubScanError(f"GitHub API error ({meta_resp.status_code}).", status_code=502)

        meta = meta_resp.json()
        default_branch = str(meta.get("default_branch") or "main")

        # Resolve immutable commit SHA when available so raw.githubusercontent.com never serves stale CDN files
        raw_ref = default_branch
        ref_resp = await client.get(f"{api_base}/repos/{slug}/git/ref/heads/{default_branch}")
        if ref_resp.status_code == 200:
            commit_sha = str(ref_resp.json().get("object", {}).get("sha") or "")
            if commit_sha:
                raw_ref = commit_sha

        tree_resp = await client.get(f"{api_base}/repos/{slug}/git/trees/{raw_ref}?recursive=1")
        if tree_resp.status_code in (403, 429):
            raise GitHubScanError("GitHub API rate limit reached. Try again later.", status_code=429)
        if tree_resp.status_code >= 400:
            raise GitHubScanError("Unable to read repository file tree.", status_code=502)

        tree_entries = tree_resp.json().get("tree", [])
        candidates: list[str] = []
        for entry in tree_entries:
            if entry.get("type") != "blob":
                continue
            rel_path = str(entry.get("path") or "")
            size = int(entry.get("size") or 0)
            if not rel_path or size <= 0 or size > _MAX_GH_FILE_BYTES:
                continue
            p = Path(rel_path)
            if any(part in IGNORED_DIRS or part.endswith(".egg-info") for part in p.parts):
                continue
            if _should_scan_file(p):
                candidates.append(rel_path)

        prod_candidates = [c for c in candidates if not _LOW_SIGNAL_PATH_RE.search(c.lower())]
        filtered_candidates = prod_candidates or candidates
        filtered_candidates.sort(key=_file_priority)
        selected = filtered_candidates[:max_files]

        sem = asyncio.Semaphore(8)

        async def _fetch_file(rel: str) -> tuple[str, str | None]:
            async with sem:
                try:
                    r = await client.get(f"{raw_base}/{slug}/{raw_ref}/{rel}")
                    if r.status_code == 200 and "\x00" not in r.text[:2048]:
                        return rel, r.text
                except httpx.HTTPError:
                    return rel, None
                return rel, None

        fetched = await asyncio.gather(*(_fetch_file(p) for p in selected))
        files_map = {rel: text for rel, text in fetched if text is not None}

    scanner = CryptoScanner()
    report: ScanReport = scanner.scan_files(files_map, target=f"github:{slug}")
    hndl = evaluate_hndl(report, quantum_horizon_years=quantum_horizon_years, source_map=files_map)
    cbom = generate_cbom(report)
    badge_md = shield_badge_md(report.agility_score, repo=slug)

    # Update short-lived badge cache
    if len(_BADGE_CACHE) >= _MAX_CACHE_ENTRIES:
        _BADGE_CACHE.clear()
    _BADGE_CACHE[slug.lower()] = (time.monotonic(), report.agility_score, report.grade)

    return {
        "repo": slug,
        "branch": default_branch,
        "stars": int(meta.get("stargazers_count") or 0),
        "language": meta.get("language") or "Multi",
        "description": meta.get("description") or "",
        "total_scannable_files": len(filtered_candidates),
        "scanned_files": report.scanned_files,
        "score": report.agility_score,
        "grade": report.grade,
        "target": report.target,
        "counts_by_severity": report.counts_by_severity,
        "estimated_remediation_hours": report.estimated_remediation_hours,
        "estimated_remediation_cost_usd": report.estimated_remediation_cost_usd,
        "findings": [f.to_dict() for f in report.findings],
        "hndl": hndl,
        "cbom": cbom,
        "badge_md": badge_md,
        "badge_svg_url": f"https://www.plysec.dev/api/badge?repo={slug}",
        "permalink": f"https://www.plysec.dev/?repo={slug}",
    }


async def get_cached_repo_score(
    repo_input: str,
    *,
    transport: httpx.AsyncBaseTransport | None = None,
) -> tuple[str, int | None]:
    """Return cached or freshly computed agility score for a public GitHub repo."""
    slug = parse_github_repo(repo_input)
    cached = _BADGE_CACHE.get(slug.lower())
    now = time.monotonic()
    if cached and (now - cached[0]) < _CACHE_TTL_SECONDS:
        return slug, cached[1]
    try:
        result = await scan_github_repo(slug, max_files=20, transport=transport)
        return slug, int(result["score"])
    except GitHubScanError:
        return slug, None


def scan_github_repo_sync(
    repo_input: str,
    *,
    max_files: int = _MAX_GH_FILES,
    quantum_horizon_years: float = 4.0,
) -> dict[str, Any]:
    """Synchronous wrapper for CLI usage."""
    return asyncio.run(
        scan_github_repo(
            repo_input,
            max_files=max_files,
            quantum_horizon_years=quantum_horizon_years,
        )
    )
