"""Safe Auto-Fix Unified Diff Generator.

Generates deterministic, non-destructive unified diffs for mechanical security upgrades
(deprecated TLS versions, broken MD5/SHA-1 hash calls) and emits structured Vault
migration guidance for complex asymmetric or symmetric refactorings.
"""

from __future__ import annotations

import difflib
import re
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from .models import Finding

_TLS_WEAK_RE = re.compile(r"(TLSv1\.0|TLSv1\.1|SSLv3)", re.IGNORECASE)
_PY_MD5_RE = re.compile(r"\bhashlib\.md5\(")
_PY_SHA1_RE = re.compile(r"\bhashlib\.sha1\(")
_JS_MD5_RE = re.compile(r"""createHash\(\s*['"]md5['"]\s*\)""", re.IGNORECASE)
_JS_SHA1_RE = re.compile(r"""createHash\(\s*['"]sha-?1['"]\s*\)""", re.IGNORECASE)


@dataclass(slots=True)
class PatchChange:
    """Single mechanical line replacement or migration note."""

    file_path: str
    line: int
    rule_id: str
    action: str
    before: str
    after: str


def _rewrite_line(line: str, rule_id: str) -> tuple[str, str | None]:
    """Return `(updated_line, action_description)` if line can be safely auto-patched."""
    if rule_id == "CS-CRIT-007" and _TLS_WEAK_RE.search(line):
        updated = _TLS_WEAK_RE.sub("TLSv1.3", line)
        if updated != line:
            return updated, "Upgrade weak TLS/SSL protocol to TLSv1.3"

    if rule_id == "CS-CRIT-001":
        if _PY_MD5_RE.search(line):
            return _PY_MD5_RE.sub("hashlib.sha256(", line), "Replace MD5 with SHA-256"
        if _JS_MD5_RE.search(line):
            return _JS_MD5_RE.sub('createHash("sha256")', line), "Replace MD5 with SHA-256"

    if rule_id == "CS-CRIT-002":
        if _PY_SHA1_RE.search(line):
            return _PY_SHA1_RE.sub("hashlib.sha256(", line), "Replace SHA-1 with SHA-256"
        if _JS_SHA1_RE.search(line):
            return _JS_SHA1_RE.sub('createHash("sha256")', line), "Replace SHA-1 with SHA-256"

    return line, None


def generate_patch_for_files(
    files_map: dict[str, str],
    findings: list[Finding],
) -> dict[str, Any]:
    """Compute a unified git diff and per-file change list without mutating disk."""
    findings_by_file: dict[str, list[Finding]] = {}
    for f in findings:
        findings_by_file.setdefault(f.file_path, []).append(f)

    changes: list[PatchChange] = []
    manual_migrations: list[dict[str, Any]] = []
    updated_files: dict[str, str] = {}
    diff_chunks: list[str] = []

    for rel_path, original_text in sorted(files_map.items()):
        file_findings = findings_by_file.get(rel_path, [])
        if not file_findings:
            continue

        lines = original_text.splitlines(keepends=True)
        modified = list(lines)
        file_changed = False

        for f in file_findings:
            idx = f.line - 1
            if 0 <= idx < len(modified):
                new_line, action = _rewrite_line(modified[idx], f.rule_id)
                if action and new_line != modified[idx]:
                    changes.append(
                        PatchChange(
                            file_path=rel_path,
                            line=f.line,
                            rule_id=f.rule_id,
                            action=action,
                            before=modified[idx].rstrip("\r\n"),
                            after=new_line.rstrip("\r\n"),
                        )
                    )
                    modified[idx] = new_line
                    file_changed = True
                else:
                    manual_migrations.append(
                        {
                            "file_path": rel_path,
                            "line": f.line,
                            "rule_id": f.rule_id,
                            "primitive": f.primitive,
                            "guidance": f.remediation,
                        }
                    )

        if file_changed:
            new_text = "".join(modified)
            updated_files[rel_path] = new_text
            diff = "".join(
                difflib.unified_diff(
                    lines,
                    modified,
                    fromfile=f"a/{rel_path}",
                    tofile=f"b/{rel_path}",
                )
            )
            if diff:
                diff_chunks.append(diff)

    return {
        "auto_fixable_count": len(changes),
        "manual_migration_count": len(manual_migrations),
        "files_modified": sorted(updated_files.keys()),
        "changes": [
            {
                "file_path": c.file_path,
                "line": c.line,
                "rule_id": c.rule_id,
                "action": c.action,
                "before": c.before,
                "after": c.after,
            }
            for c in changes
        ],
        "manual_migrations": manual_migrations,
        "unified_diff": "\n".join(diff_chunks),
        "updated_files": updated_files,
    }


def generate_patch_for_path(target_path: str | Path, *, apply: bool = False) -> dict[str, Any]:
    """Generate (and optionally apply) safe mechanical fixes for a local file or directory."""
    from .scanner import CryptoScanner, _iter_repo_files

    root = Path(target_path).resolve()
    if not root.exists():
        raise FileNotFoundError(f"Fix target does not exist: {target_path}")

    base_dir = root.parent if root.is_file() else root
    files_map: dict[str, str] = {}
    path_lookup: dict[str, Path] = {}

    for item in _iter_repo_files(root):
        try:
            text = item.read_text(encoding="utf-8", errors="ignore")
        except OSError:
            continue
        rel = item.relative_to(base_dir).as_posix()
        files_map[rel] = text
        path_lookup[rel] = item

    report = CryptoScanner().scan_files(files_map, target=str(target_path), snippet_mode=root.is_file())
    patch_result = generate_patch_for_files(files_map, report.findings)

    if apply:
        for rel_path, new_text in patch_result["updated_files"].items():
            path_lookup[rel_path].write_text(new_text, encoding="utf-8")

    patch_result.pop("updated_files", None)
    patch_result["applied"] = apply
    return patch_result
