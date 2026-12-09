"""PlySec: Zero-Trust CBOM Scanner, HNDL Risk Engine & Matryoshka AEAD Vault."""

from .cbom import generate_cbom
from .fixer import generate_patch_for_files, generate_patch_for_path
from .github_scan import GitHubScanError, scan_github_repo, scan_github_repo_sync
from .hndl import evaluate_hndl
from .models import Finding, ScanReport, Severity
from .sarif import generate_badge_svg, generate_sarif, shield_badge_md
from .scanner import CryptoScanner, scan_files, scan_path, scan_snippet
from .simulate import simulate_break
from .vault import Vault, VaultConfigError, VaultError, VaultPolicy, VaultTamperError

__version__ = "0.3.0"

__all__ = [
    "__version__",
    "CryptoScanner",
    "Finding",
    "GitHubScanError",
    "ScanReport",
    "Severity",
    "Vault",
    "VaultConfigError",
    "VaultError",
    "VaultPolicy",
    "VaultTamperError",
    "evaluate_hndl",
    "generate_badge_svg",
    "generate_cbom",
    "generate_patch_for_files",
    "generate_patch_for_path",
    "generate_sarif",
    "scan_files",
    "scan_github_repo",
    "scan_github_repo_sync",
    "scan_path",
    "scan_snippet",
    "shield_badge_md",
    "simulate_break",
]
