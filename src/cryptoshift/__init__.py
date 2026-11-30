"""CryptoShift: Zero-Trust CBOM Scanner & Policy-Driven Matryoshka AEAD Vault."""

from .cbom import generate_cbom
from .models import Finding, ScanReport, Severity
from .scanner import CryptoScanner, scan_path, scan_snippet
from .vault import Vault, VaultConfigError, VaultError, VaultPolicy, VaultTamperError

__version__ = "0.1.0"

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
    "scan_path",
    "scan_snippet",
]
