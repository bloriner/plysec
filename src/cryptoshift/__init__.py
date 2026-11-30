"""CryptoShift: Zero-Trust CBOM Scanner & Policy-Driven Matryoshka AEAD Vault."""

from .cbom import generate_cbom
from .models import Finding, ScanReport, Severity
from .sarif import generate_sarif, shield_badge_md
from .scanner import CryptoScanner, scan_path, scan_snippet
from .simulate import simulate_break
from .vault import Vault, VaultConfigError, VaultError, VaultPolicy, VaultTamperError

__version__ = "0.2.0"

__all__ = [
    "__version__",
    "CryptoScanner",
    "Finding",
    "ScanReport",
    "Severity",
    "Vault",
    "VaultConfigError",
    "VaultError",
    "VaultPolicy",
    "VaultTamperError",
    "generate_cbom",
    "generate_sarif",
    "scan_path",
    "scan_snippet",
    "shield_badge_md",
    "simulate_break",
]
