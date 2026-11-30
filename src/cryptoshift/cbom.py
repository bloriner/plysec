"""CycloneDX 1.6-compatible Cryptographic Bill of Materials (CBOM) generator."""

from __future__ import annotations

import uuid
from datetime import datetime, timezone
from typing import Any

from .models import Finding, ScanReport, Severity

_SEVERITY_TO_CDX = {
    Severity.CRITICAL: "critical",
    Severity.HIGH: "high",
    Severity.AGILITY_DEBT: "medium",
}


def _infer_asset_type(finding: Finding) -> str:
    if finding.category == "HARDCODED_SECRET":
        return "related-crypto-material"
    return "algorithm"


def generate_cbom(report: ScanReport, tool_version: str = "0.1.0") -> dict[str, Any]:
    """Build a CycloneDX 1.6-compatible CBOM JSON document from a ScanReport."""
    timestamp = datetime.now(timezone.utc).isoformat()
    components: list[dict[str, Any]] = []
    vulnerabilities: list[dict[str, Any]] = []

    grouped: dict[tuple[str, str], list[Finding]] = {}
    for finding in report.findings:
        key = (finding.primitive, finding.category)
        grouped.setdefault(key, []).append(finding)

    for idx, ((primitive, category), group_findings) in enumerate(grouped.items(), start=1):
        bom_ref = f"crypto-asset-{idx}"
        sample = group_findings[0]
        asset_type = _infer_asset_type(sample)

        occurrences = [
            {
                "location": f.file_path,
                "line": f.line,
                "offset": f.column,
                "additionalContext": f.snippet[:160],
            }
            for f in group_findings
        ]

        crypto_props: dict[str, Any] = {
            "assetType": asset_type,
        }
        if asset_type == "algorithm":
            crypto_props["algorithmProperties"] = {
                "primitive": primitive,
                "executionEnvironment": "software-plain-ram",
                "cryptoFunctions": ["digest", "encapsulate", "encrypt", "sign"],
            }
        else:
            crypto_props["relatedCryptoMaterialProperties"] = {
                "type": "private-key",
                "state": "compromised",
            }

        components.append(
            {
                "bom-ref": bom_ref,
                "type": "cryptographic-asset",
                "name": primitive,
                "version": category,
                "evidence": {
                    "occurrences": occurrences,
                },
                "cryptoProperties": crypto_props,
            }
        )

        if sample.severity in (Severity.CRITICAL, Severity.HIGH, Severity.AGILITY_DEBT):
            vulnerabilities.append(
                {
                    "id": sample.rule_id,
                    "source": {
                        "name": "CryptoShift Post-Quantum & Agility Policy Engine",
                        "reference": sample.reference,
                    },
                    "ratings": [
                        {
                            "severity": _SEVERITY_TO_CDX[sample.severity],
                            "method": "other",
                        }
                    ],
                    "description": sample.title,
                    "recommendation": sample.remediation,
                    "affects": [{"ref": bom_ref}],
                }
            )

    return {
        "bomFormat": "CycloneDX",
        "specVersion": "1.6",
        "serialNumber": f"urn:uuid:{uuid.uuid4()}",
        "version": 1,
        "metadata": {
            "timestamp": timestamp,
            "tools": {
                "components": [
                    {
                        "type": "application",
                        "name": "cryptoshift",
                        "version": tool_version,
                    }
                ]
            },
            "component": {
                "type": "application",
                "name": report.target,
            },
            "properties": [
                {"name": "cryptoshift:agilityScore", "value": str(report.agility_score)},
                {"name": "cryptoshift:grade", "value": report.grade},
                {"name": "cryptoshift:scannedFiles", "value": str(report.scanned_files)},
                {
                    "name": "cryptoshift:estimatedRemediationHours",
                    "value": str(report.estimated_remediation_hours),
                },
                {
                    "name": "cryptoshift:estimatedRemediationCostUsd",
                    "value": str(report.estimated_remediation_cost_usd),
                },
            ],
        },
        "components": components,
        "vulnerabilities": vulnerabilities,
    }
