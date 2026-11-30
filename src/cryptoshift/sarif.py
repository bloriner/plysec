"""SARIF 2.1.0 exporter for GitHub Code Scanning integration."""

from __future__ import annotations

from .models import Finding, ScanReport, Severity

_SEVERITY_TO_SARIF = {
    Severity.CRITICAL: "error",
    Severity.HIGH: "warning",
    Severity.AGILITY_DEBT: "note",
}

_RULE_HELP: dict[str, str] = {
    "CS-CRIT-001": "Replace MD5 with SHA-256 or HMAC-SHA256 behind a policy abstraction.",
    "CS-CRIT-002": "Replace SHA-1 with SHA-256 or SHA-3 behind a policy abstraction.",
    "CS-CRIT-003": "Replace broken/unauthenticated ciphers with braided AES-256-GCM + ChaCha20-Poly1305.",
    "CS-CRIT-004": "Eliminate RSA-1024 immediately; migrate to hybrid X25519 + ML-KEM-768.",
    "CS-CRIT-005": "Revoke key immediately; move secrets to KMS/env injection.",
    "CS-CRIT-006": "Load keys via env: references in cryptoshift.yaml and rotate compromised versions.",
    "CS-CRIT-007": "Enforce TLS 1.3 minimum; migrate cipher config to cryptoshift.yaml braided AEAD.",
    "CS-HIGH-001": "Never deploy standalone ML-KEM/Kyber. Compose hybrid X25519 + ML-KEM-768.",
    "CS-HIGH-002": "Replace hardcoded RSA-2048 with policy-driven rotation and hybrid PQC path.",
    "CS-HIGH-003": "Abstract signing/key generation behind a versioned policy layer.",
    "CS-DEBT-001": "Consolidate direct crypto imports behind cryptoshift.Vault policy wrapper.",
}


def _make_rule(rule_id: str, finding: Finding) -> dict:
    return {
        "id": rule_id,
        "name": rule_id.replace("-", ""),
        "shortDescription": {"text": finding.title},
        "fullDescription": {"text": f"{finding.title} — {_RULE_HELP.get(rule_id, finding.remediation)}"},
        "defaultConfiguration": {"level": _SEVERITY_TO_SARIF[finding.severity]},
        "helpUri": f"https://cryptoshift.vercel.app#{rule_id.lower()}",
        "properties": {
            "tags": ["security", "cryptography", "post-quantum"],
            "severity": finding.severity.value,
            "precision": "high",
        },
    }


def generate_sarif(report: ScanReport, tool_version: str = "0.1.0") -> dict:
    """Generate a SARIF 2.1.0 document for direct upload to GitHub Code Scanning."""
    # Collect unique rules from findings
    rules_by_id: dict[str, dict] = {}
    for finding in report.findings:
        if finding.rule_id not in rules_by_id:
            rules_by_id[finding.rule_id] = _make_rule(finding.rule_id, finding)

    results: list[dict] = []
    for finding in report.findings:
        result: dict = {
            "ruleId": finding.rule_id,
            "level": _SEVERITY_TO_SARIF[finding.severity],
            "message": {
                "text": f"{finding.title}: {finding.remediation}",
            },
            "locations": [
                {
                    "physicalLocation": {
                        "artifactLocation": {
                            "uri": finding.file_path.replace("\\", "/"),
                            "uriBaseId": "%SRCROOT%",
                        },
                        "region": {
                            "startLine": max(1, finding.line),
                            "startColumn": max(1, finding.column),
                        },
                    },
                    "logicalLocations": [
                        {
                            "name": finding.primitive,
                            "kind": "function",
                        }
                    ],
                }
            ],
            "partialFingerprints": {
                "primaryLocationLineHash": f"{finding.file_path}:{finding.line}:{finding.rule_id}",
            },
            "properties": {
                "severity": finding.severity.value,
                "primitive": finding.primitive,
                "reference": finding.reference,
                "remediationHours": finding.remediation_hours,
            },
        }
        results.append(result)

    return {
        "$schema": "https://raw.githubusercontent.com/oasis-tcs/sarif-spec/master/Schemata/sarif-schema-2.1.0.json",
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "cryptoshift",
                        "version": tool_version,
                        "informationUri": "https://cryptoshift.vercel.app",
                        "rules": list(rules_by_id.values()),
                        "properties": {
                            "tags": ["security", "cryptography", "post-quantum", "cbom"],
                        },
                    }
                },
                "results": results,
                "automationDetails": {
                    "description": {"text": "CryptoShift Zero-Trust CBOM & Post-Quantum Scan"},
                    "id": f"cryptoshift/{report.target}",
                },
                "properties": {
                    "cryptoAgilityScore": report.agility_score,
                    "grade": report.grade,
                    "scannedFiles": report.scanned_files,
                },
            }
        ],
    }


def shield_badge_md(score: int) -> str:
    """Generate a Markdown shield badge for the README."""
    color = "brightgreen" if score >= 85 else "yellow" if score >= 60 else "red"
    label = "Crypto--Agility%20Score"
    message = f"{score}%2F100"
    url = f"https://img.shields.io/badge/{label}-{message}-{color}"
    return f"[![Crypto-Agility Score]({url})](https://cryptoshift.vercel.app)"
