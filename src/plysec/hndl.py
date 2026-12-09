"""HNDL ('Harvest Now, Decrypt Later') Mosca Risk Engine.

Evaluates Mosca's Inequality (X + Y > Z) for each cryptographic finding:
- X: Data confidentiality shelf-life (years), inferred from surrounding context.
- Y: Estimated cryptographic migration time (years).
- Z: Cryptanalytic / Quantum horizon (years; 0 for classically broken primitives).
"""

from __future__ import annotations

import re
from typing import Any

from .models import Finding, ScanReport, Severity

_SHELF_LIFE_TIERS: tuple[tuple[str, float, re.Pattern[str]], ...] = (
    (
        "Long-Term Sensitive / Regulated (25y)",
        25.0,
        re.compile(
            r"(medical|patient|hipaa|health|biometric|dna|ssn|passport|tax|"
            r"classified|archive|backup|cold_storage|root_ca|seed_phrase|mnemonic)",
            re.IGNORECASE,
        ),
    ),
    (
        "Financial / PII / Persistent Secret (10y)",
        10.0,
        re.compile(
            r"(pii|customer|kyc|pci|card|pan|cvv|bank|ledger|payment|"
            r"checkout|salary|contract|database|vault|master_key|private_key|secret)",
            re.IGNORECASE,
        ),
    ),
    (
        "Identity / Auth / Transport (3y)",
        3.0,
        re.compile(
            r"(auth|oauth|refresh|api_key|webhook|jwt|signing|cert|tls|ssl|token)",
            re.IGNORECASE,
        ),
    ),
    (
        "Ephemeral / Short-Lived (0.25y)",
        0.25,
        re.compile(
            r"(session|cookie|csrf|nonce|ephemeral|cache|temp|etag|checksum|digest)",
            re.IGNORECASE,
        ),
    ),
)

_VERDICT_PRIORITY = {
    "IMMEDIATE_BREACH": 0,
    "HNDL_CRITICAL": 1,
    "HNDL_HIGH": 2,
    "HNDL_LOW": 3,
}


def _classify_context(finding: Finding, extra_context: str = "") -> tuple[str, float]:
    """Infer data confidentiality shelf-life from finding location, snippet, and context."""
    haystack = f"{finding.file_path} {finding.snippet} {finding.primitive} {extra_context}"
    for label, years, pattern in _SHELF_LIFE_TIERS:
        if pattern.search(haystack):
            return label, years
    return "General Application Data (5y)", 5.0


def _horizon_for_finding(finding: Finding, quantum_horizon_years: float) -> float:
    """Return remaining cryptanalytic horizon Z (years) for the finding's primitive."""
    if finding.severity == Severity.CRITICAL or finding.rule_id.startswith("CS-PKG-001"):
        return 0.0
    if finding.category == "PQC_SINGLE_POINT_OF_FAILURE":
        return min(quantum_horizon_years, 2.0)
    return quantum_horizon_years


def evaluate_hndl(
    report: ScanReport,
    *,
    quantum_horizon_years: float = 4.0,
    source_map: dict[str, str] | None = None,
) -> dict[str, Any]:
    """Evaluate Mosca's Inequality (X + Y > Z) across all findings in a ScanReport."""
    if not report.findings:
        return {
            "quantum_horizon_years": quantum_horizon_years,
            "estimated_migration_years": 0.0,
            "immediate_breach_count": 0,
            "hndl_exposed_count": 0,
            "max_shelf_life_years": 0.0,
            "mosca_status": "SAFE",
            "headline": "No cryptographic exposures or Harvest-Now-Decrypt-Later risks detected.",
            "prioritized_findings": [],
        }

    # Estimate migration lead time Y from total remediation hours (at least 3 months if findings exist)
    repo_migration_years = min(3.0, max(0.25, round(report.estimated_remediation_hours / 160.0 + 0.25, 2)))

    evaluated: list[dict[str, Any]] = []
    immediate_count = 0
    hndl_exposed_count = 0
    max_shelf_life = 0.0

    for finding in report.findings:
        extra_context = ""
        if source_map and finding.file_path in source_map:
            lines = source_map[finding.file_path].splitlines()
            start = max(0, finding.line - 6)
            end = min(len(lines), finding.line + 5)
            extra_context = " ".join(lines[start:end])

        data_class, x_years = _classify_context(finding, extra_context)
        y_years = repo_migration_years
        z_years = _horizon_for_finding(finding, quantum_horizon_years)
        margin = round((x_years + y_years) - z_years, 2)

        if z_years <= 0.0:
            verdict = "IMMEDIATE_BREACH"
            immediate_count += 1
            hndl_exposed_count += 1
        elif margin > 0 and x_years >= 10.0:
            verdict = "HNDL_CRITICAL"
            hndl_exposed_count += 1
        elif margin > 0:
            verdict = "HNDL_HIGH"
            hndl_exposed_count += 1
        else:
            verdict = "HNDL_LOW"

        max_shelf_life = max(max_shelf_life, x_years)
        evaluated.append(
            {
                "rule_id": finding.rule_id,
                "file_path": finding.file_path,
                "line": finding.line,
                "primitive": finding.primitive,
                "severity": finding.severity.value,
                "data_classification": data_class,
                "shelf_life_years": x_years,
                "migration_years": y_years,
                "horizon_years": z_years,
                "mosca_margin_years": margin,
                "verdict": verdict,
            }
        )

    evaluated.sort(
        key=lambda item: (
            _VERDICT_PRIORITY[item["verdict"]],
            -item["mosca_margin_years"],
            item["file_path"],
            item["line"],
        )
    )

    if immediate_count > 0:
        mosca_status = "EXPOSED_NOW"
        headline = (
            f"{immediate_count} classically broken primitive(s) exposed TODAY (Z=0y) and "
            f"{hndl_exposed_count} total path(s) violate Mosca's Inequality (X+Y > Z)."
        )
    elif hndl_exposed_count > 0:
        mosca_status = "MOSCA_BREACH"
        headline = (
            f"{hndl_exposed_count} cryptographic path(s) fail Mosca's Inequality (X+{repo_migration_years}y > "
            f"{quantum_horizon_years}y) — susceptible to Harvest-Now-Decrypt-Later."
        )
    else:
        mosca_status = "SAFE"
        headline = "Data shelf-life fits within quantum/cryptanalytic horizon (X+Y <= Z)."

    return {
        "quantum_horizon_years": quantum_horizon_years,
        "estimated_migration_years": repo_migration_years,
        "immediate_breach_count": immediate_count,
        "hndl_exposed_count": hndl_exposed_count,
        "max_shelf_life_years": max_shelf_life,
        "mosca_status": mosca_status,
        "headline": headline,
        "prioritized_findings": evaluated,
    }
