"""Core data models for CryptoShift scans, findings, and reports."""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
from enum import Enum
from typing import Any


class Severity(str, Enum):
    """Finding severity aligned with crypto-agility & post-quantum risk."""

    CRITICAL = "CRITICAL"
    HIGH = "HIGH"
    AGILITY_DEBT = "AGILITY_DEBT"


@dataclass(slots=True)
class Finding:
    """Single cryptographic risk or agility debt finding."""

    rule_id: str
    title: str
    severity: Severity
    category: str
    primitive: str
    file_path: str
    line: int
    column: int
    snippet: str
    remediation: str
    remediation_hours: float
    reference: str

    def to_dict(self) -> dict[str, Any]:
        """Serialize finding into a JSON-compatible dictionary."""
        data = asdict(self)
        data["severity"] = self.severity.value
        return data


@dataclass(slots=True)
class ScanReport:
    """Aggregated audit report for a repository or code snippet."""

    target: str
    scanned_files: int
    findings: list[Finding] = field(default_factory=list)
    agility_score: int = 100
    grade: str = "A"
    estimated_remediation_hours: float = 0.0
    estimated_remediation_cost_usd: int = 0
    counts_by_severity: dict[str, int] = field(default_factory=dict)
    crypto_import_files: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        """Serialize report into a JSON-compatible dictionary."""
        return {
            "target": self.target,
            "scanned_files": self.scanned_files,
            "agility_score": self.agility_score,
            "grade": self.grade,
            "estimated_remediation_hours": self.estimated_remediation_hours,
            "estimated_remediation_cost_usd": self.estimated_remediation_cost_usd,
            "counts_by_severity": self.counts_by_severity,
            "crypto_import_files": self.crypto_import_files,
            "findings": [f.to_dict() for f in self.findings],
        }
