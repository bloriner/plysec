"""SARIF 2.1.0 exporter and badge generators for GitHub integration."""

from __future__ import annotations

import html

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
    "CS-CRIT-006": "Load keys via env: references in plysec.yaml and rotate compromised versions.",
    "CS-CRIT-007": "Enforce TLS 1.3 minimum; migrate cipher config to plysec.yaml braided AEAD.",
    "CS-HIGH-001": "Never deploy standalone ML-KEM/Kyber. Compose hybrid X25519 + ML-KEM-768.",
    "CS-HIGH-002": "Replace hardcoded RSA-2048 with policy-driven rotation and hybrid PQC path.",
    "CS-HIGH-003": "Abstract signing/key generation behind a versioned policy layer.",
    "CS-DEBT-001": "Consolidate direct crypto imports behind plysec.Vault policy wrapper.",
    "CS-PKG-001": "Remove abandoned/broken cryptographic dependency and migrate to vetted AEAD/PQC libraries.",
    "CS-PKG-002": "Audit vulnerable or classical-only crypto dependency and plan hybrid PQC abstraction.",
}


def _make_rule(rule_id: str, finding: Finding) -> dict:
    return {
        "id": rule_id,
        "name": rule_id.replace("-", ""),
        "shortDescription": {"text": finding.title},
        "fullDescription": {"text": f"{finding.title} — {_RULE_HELP.get(rule_id, finding.remediation)}"},
        "defaultConfiguration": {"level": _SEVERITY_TO_SARIF[finding.severity]},
        "helpUri": f"https://www.plysec.dev#{rule_id.lower()}",
        "properties": {
            "tags": ["security", "cryptography", "post-quantum"],
            "severity": finding.severity.value,
            "precision": "high",
        },
    }


def generate_sarif(report: ScanReport, tool_version: str = "0.3.0") -> dict:
    """Generate a SARIF 2.1.0 document for direct upload to GitHub Code Scanning."""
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
                        "name": "plysec",
                        "version": tool_version,
                        "informationUri": "https://www.plysec.dev",
                        "rules": list(rules_by_id.values()),
                        "properties": {
                            "tags": ["security", "cryptography", "post-quantum", "cbom"],
                        },
                    }
                },
                "results": results,
                "automationDetails": {
                    "description": {"text": "PlySec Zero-Trust CBOM & Post-Quantum Scan"},
                    "id": f"plysec/{report.target}",
                },
                "properties": {
                    "cryptoAgilityScore": report.agility_score,
                    "grade": report.grade,
                    "scannedFiles": report.scanned_files,
                },
            }
        ],
    }


def shield_badge_md(score: int, repo: str | None = None) -> str:
    """Generate a Markdown shield badge for a repository README."""
    if repo:
        safe_repo = repo.strip()
        badge_url = f"https://www.plysec.dev/api/badge?repo={safe_repo}"
        target_url = f"https://www.plysec.dev/?repo={safe_repo}"
        return f"[![Crypto-Agility Score]({badge_url})]({target_url})"

    color = "brightgreen" if score >= 85 else "yellow" if score >= 60 else "red"
    label = "Crypto--Agility%20Score"
    message = f"{score}%2F100"
    url = f"https://img.shields.io/badge/{label}-{message}-{color}"
    return f"[![Crypto-Agility Score]({url})](https://www.plysec.dev)"


def generate_badge_svg(score: int | None, label: str = "Crypto-Agility") -> str:
    """Render a crisp Shields-style flat SVG badge with zero external calls."""
    if score is None:
        right_text = "unavailable"
        right_color = "#6b7280"
    else:
        right_text = f"{score}/100"
        if score >= 85:
            right_color = "#10b981"
        elif score >= 60:
            right_color = "#f59e0b"
        else:
            right_color = "#dc2626"

    safe_label = html.escape(label)
    safe_value = html.escape(right_text)
    left_w = max(86, len(label) * 7 + 18)
    right_w = max(56, len(right_text) * 7 + 16)
    total_w = left_w + right_w
    left_cx = left_w / 2
    right_cx = left_w + right_w / 2

    return (
        f'<svg xmlns="http://www.w3.org/2000/svg" width="{total_w}" height="20" role="img" '
        f'aria-label="{safe_label}: {safe_value}">'
        f"<title>{safe_label}: {safe_value}</title>"
        f'<clipPath id="r"><rect width="{total_w}" height="20" rx="3" fill="#fff"/></clipPath>'
        f'<g clip-path="url(#r)">'
        f'<rect width="{left_w}" height="20" fill="#181b24"/>'
        f'<rect x="{left_w}" width="{right_w}" height="20" fill="{right_color}"/>'
        f"</g>"
        f'<g fill="#fff" text-anchor="middle" '
        f'font-family="Verdana,Geneva,DejaVu Sans,sans-serif" font-size="11">'
        f'<text x="{left_cx:.1f}" y="14">{safe_label}</text>'
        f'<text x="{right_cx:.1f}" y="14" font-weight="bold">{safe_value}</text>'
        f"</g></svg>"
    )
