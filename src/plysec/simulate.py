"""Blast-Radius Simulator — answers: 'If algorithm X breaks today, what is exposed?'"""

from __future__ import annotations

from .models import ScanReport

# Maps short CLI/UI algo names to primitive substrings to match in findings
ALGO_PATTERNS: dict[str, list[str]] = {
    "ML-KEM": ["ML-KEM", "KYBER"],
    "KYBER": ["ML-KEM", "KYBER"],
    "RSA-2048": ["RSA-2048"],
    "RSA-1024": ["RSA-1024"],
    "RSA": ["RSA-1024", "RSA-2048"],
    "ECDSA": ["ECDSA"],
    "MD5": ["MD5"],
    "SHA-1": ["SHA-1"],
    "SHA1": ["SHA-1"],
    "MD5/SHA-1": ["MD5", "SHA-1"],
    "3DES": ["3DES", "DES"],
    "DES": ["3DES", "DES"],
    "RC4": ["RC4"],
}


def simulate_break(report: ScanReport, algo: str) -> dict:
    """
    Given a completed ScanReport, simulate the blast radius if `algo` breaks today.

    Returns a dict with affected files, lines, blast-radius percentage, and risk level.
    """
    algo_key = algo.strip().upper()
    patterns = ALGO_PATTERNS.get(algo_key, [algo_key])

    affected = [
        f for f in report.findings
        if any(p in f.primitive.upper() for p in patterns)
    ]

    affected_files: list[str] = sorted({f.file_path for f in affected})
    affected_lines = [{"file": f.file_path, "line": f.line, "primitive": f.primitive} for f in affected]

    total_files = max(report.scanned_files, 1)
    blast_pct = round(len(affected_files) / total_files * 100, 1)

    total_findings = len(report.findings) or 1
    finding_pct = round(len(affected) / total_findings * 100, 1)

    if blast_pct >= 50:
        risk_level = "CRITICAL"
    elif blast_pct >= 20:
        risk_level = "HIGH"
    elif blast_pct > 0:
        risk_level = "MEDIUM"
    else:
        risk_level = "NONE"

    return {
        "algo": algo,
        "matched_patterns": patterns,
        "affected_files": affected_files,
        "affected_lines": affected_lines,
        "affected_file_count": len(affected_files),
        "affected_finding_count": len(affected),
        "total_files": total_files,
        "blast_radius_pct": blast_pct,
        "finding_impact_pct": finding_pct,
        "risk_level": risk_level,
        "summary": (
            f"If {algo} breaks today, {len(affected_files)} of {total_files} file(s) "
            f"({blast_pct}%) in this codebase are directly exposed."
            if affected_files
            else f"No findings for '{algo}' in this scan — no direct blast radius."
        ),
    }
