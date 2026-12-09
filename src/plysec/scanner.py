"""Zero-Trust CBOM & Post-Quantum Crypto-Agility Scanner.

Combines Python AST inspection with multi-language & configuration rule matching
to detect broken primitives, un-hybridized PQC calls (CIRG Nov 2026 advisories),
legacy asymmetric locks, and scattered cryptographic agility debt.
"""

from __future__ import annotations

import ast
import re
from dataclasses import dataclass
from pathlib import Path
from typing import Iterable

from .models import Finding, ScanReport, Severity

IGNORED_DIRS = {
    ".git",
    ".venv",
    "venv",
    "env",
    "node_modules",
    "__pycache__",
    ".pytest_cache",
    ".mypy_cache",
    ".ruff_cache",
    "dist",
    "build",
    ".vercel",
    ".tox",
    ".next",
    "target",
}

SUPPORTED_EXTENSIONS = {
    ".py",
    ".js",
    ".jsx",
    ".ts",
    ".tsx",
    ".mjs",
    ".cjs",
    ".go",
    ".java",
    ".rs",
    ".yaml",
    ".yml",
    ".json",
    ".env",
    ".toml",
    ".mod",
}

MANIFEST_FILENAMES = {
    "package.json",
    "pyproject.toml",
    "go.mod",
    "cargo.toml",
}

MAX_FILE_BYTES = 1_048_576  # 1 MB safety guard
HOURLY_ENGINEERING_RATE_USD = 175

_HYBRID_PQC_MARKER = re.compile(
    r"(x25519|ecdh|x25519mlkem|hybrid[_-]?kem|xwing|secp256r1mlkem|p256mlkem)",
    re.IGNORECASE,
)

_PEM_PRIVATE_KEY_RE = re.compile(
    r"-----BEGIN\s+(?:RSA\s+|EC\s+|DSA\s+|OPENSSH\s+|ENCRYPTED\s+)?PRIVATE\s+KEY-----"
)

_HARDCODED_SECRET_RE = re.compile(
    r"""(?i)\b[A-Z0-9_]*(?:PRIVATE_KEY|AES_KEY|HMAC_SECRET|JWT_SIGNING_SECRET|JWT_SECRET|MASTER_KEY|ENCRYPTION_KEY)\b\s*[:=]\s*["'](?![\s$]*\{)(?!env:)([A-Za-z0-9+/=_\-!@#$%^&*]{12,})["']"""
)


def _strip_comments(content: str) -> str:
    """Remove single-line and block comments before checking hybrid PQC usage."""
    no_block = re.sub(r"/\*.*?\*/", "", content, flags=re.DOTALL)
    return re.sub(r"(?:^|\s)(?:#|//).*$", "", no_block, flags=re.MULTILINE)

_DIRECT_CRYPTO_IMPORT_PYTHON = (
    "hashlib",
    "hmac",
    "Crypto",
    "Cryptodome",
    "cryptography",
    "nacl",
    "oqs",
    "liboqs",
    "pqcrypto",
    "kyber",
    "kyber_py",
    "rsa",
    "ecdsa",
    "jwt",
)

_NON_PY_CRYPTO_IMPORT_RE = re.compile(
    r"""(?:require\(\s*['"](?:node:)?crypto['"]\)|from\s+['"](?:node:)?crypto['"]|from\s+['"]@noble/|import\s+["']crypto/|import\s+(?:javax\.crypto|java\.security)|use\s+(?:ring|aes_gcm|chacha20poly1305|pqcrypto_|ml_kem|md5|sha1)\b)"""
)


@dataclass(frozen=True, slots=True)
class RegexRule:
    """Declarative line-level scanning rule."""

    rule_id: str
    title: str
    severity: Severity
    category: str
    primitive: str
    pattern: re.Pattern[str]
    remediation: str
    remediation_hours: float
    reference: str
    extensions: frozenset[str]
    require_no_hybrid_in_file: bool = False


_CODE_EXTS = frozenset({".py", ".js", ".jsx", ".ts", ".tsx", ".mjs", ".cjs", ".go", ".java", ".rs"})
_NON_PY_CODE_EXTS = frozenset({".js", ".jsx", ".ts", ".tsx", ".mjs", ".cjs", ".go", ".java", ".rs"})
_CONFIG_EXTS = frozenset({".yaml", ".yml", ".json", ".env"})
_MANIFEST_EXTS = frozenset({".manifest"})

_REGEX_RULES: tuple[RegexRule, ...] = (
    RegexRule(
        rule_id="CS-CRIT-001",
        title="Broken Hash Primitive (MD5)",
        severity=Severity.CRITICAL,
        category="BROKEN_PRIMITIVE",
        primitive="MD5",
        pattern=re.compile(
            r"""(?:createHash\(\s*['"]md5['"]\)|MessageDigest\.getInstance\(\s*["']MD5["']\)|["']crypto/md5["']|\bmd5::|\bMd5::|\bhashlib\.md5\b)""",
            re.IGNORECASE,
        ),
        remediation="Replace MD5 with SHA-256 / SHA-3 via an abstracted crypto policy wrapper.",
        remediation_hours=1.5,
        reference="NIST SP 800-131A / CWE-328",
        extensions=_NON_PY_CODE_EXTS,
    ),
    RegexRule(
        rule_id="CS-CRIT-002",
        title="Broken Hash Primitive (SHA-1)",
        severity=Severity.CRITICAL,
        category="BROKEN_PRIMITIVE",
        primitive="SHA-1",
        pattern=re.compile(
            r"""(?:createHash\(\s*['"]sha-?1['"]\)|MessageDigest\.getInstance\(\s*["']SHA-?1["']\)|["']crypto/sha1["']|\bsha1::|\bSha1::)""",
            re.IGNORECASE,
        ),
        remediation="Migrate SHA-1 usages to SHA-256 or HMAC-SHA256 behind Vault policy abstraction.",
        remediation_hours=1.5,
        reference="NIST SP 800-131A / CWE-328",
        extensions=_NON_PY_CODE_EXTS,
    ),
    RegexRule(
        rule_id="CS-CRIT-003",
        title="Broken Symmetric Cipher (DES / 3DES / RC4 / ECB)",
        severity=Severity.CRITICAL,
        category="BROKEN_PRIMITIVE",
        primitive="3DES/DES/RC4",
        pattern=re.compile(
            r"""(?:createCipheriv\(\s*['"](?:des|des-ede3|des3|rc4|bf-cbc)[^'"]*['"]|Cipher\.getInstance\(\s*["'](?:DES|DESede|RC4|AES/ECB)[^"']*["']|["']crypto/(?:des|rc4)["']|\bdes::|\brc4::)""",
            re.IGNORECASE,
        ),
        remediation="Replace broken/unauthenticated ciphers with braided AES-256-GCM + ChaCha20-Poly1305 via plysec.Vault.",
        remediation_hours=3.0,
        reference="NIST SP 800-131A / CWE-327",
        extensions=_NON_PY_CODE_EXTS,
    ),
    RegexRule(
        rule_id="CS-CRIT-004",
        title="Insecure RSA Key Size (RSA-1024)",
        severity=Severity.CRITICAL,
        category="BROKEN_PRIMITIVE",
        primitive="RSA-1024",
        pattern=re.compile(
            r"""(?:modulusLength\s*:\s*1024\b|rsa\.GenerateKey\([^,]+,\s*1024\b|\.initialize\(\s*1024\s*\))"""
        ),
        remediation="Eliminate RSA-1024 immediately; migrate to hybrid X25519+ML-KEM-768 or policy-managed AEAD.",
        remediation_hours=4.0,
        reference="NIST SP 800-57 / CWE-326",
        extensions=_NON_PY_CODE_EXTS,
    ),
    RegexRule(
        rule_id="CS-CRIT-005",
        title="Hardcoded PEM Private Key Material",
        severity=Severity.CRITICAL,
        category="HARDCODED_SECRET",
        primitive="HARDCODED_PRIVATE_KEY",
        pattern=_PEM_PRIVATE_KEY_RE,
        remediation="Revoke key immediately, move secrets to KMS/env injection, and wrap payload encryption in plysec.Vault.",
        remediation_hours=3.0,
        reference="CWE-798 / Zero-Trust Secret Hygiene",
        extensions=_CODE_EXTS | _CONFIG_EXTS,
    ),
    RegexRule(
        rule_id="CS-CRIT-006",
        title="Hardcoded Cryptographic Secret Literal",
        severity=Severity.CRITICAL,
        category="HARDCODED_SECRET",
        primitive="HARDCODED_SECRET_KEY",
        pattern=_HARDCODED_SECRET_RE,
        remediation="Load keys via `env:` references in plysec.yaml and rotate compromised key versions.",
        remediation_hours=2.0,
        reference="CWE-798 / OWASP A02",
        extensions=_CODE_EXTS | _CONFIG_EXTS,
    ),
    RegexRule(
        rule_id="CS-CRIT-007",
        title="Deprecated / Weak Cipher or TLS Protocol in Config",
        severity=Severity.CRITICAL,
        category="BROKEN_PRIMITIVE",
        primitive="WEAK_CONFIG_PRIMITIVE",
        pattern=re.compile(
            r"""(?i)(?:tls_min_version|min_tls|ssl_protocol|cipher|algorithm|hash_alg|encryption)\s*[:=]\s*["']?(?:TLSv1\.0|TLSv1\.1|SSLv3|md5|sha1|des|3des|rc4|rsa-1024)["']?(?:\s|$|,)"""
        ),
        remediation="Enforce TLSv1.3 and migrate cipher configuration to plysec.yaml braided AEAD policy.",
        remediation_hours=1.5,
        reference="PCI-DSS 4.0 / RFC 8996",
        extensions=_CONFIG_EXTS,
    ),
    RegexRule(
        rule_id="CS-HIGH-001",
        title="PQC Single-Point-of-Failure: Un-Hybridized ML-KEM / Kyber",
        severity=Severity.HIGH,
        category="PQC_SINGLE_POINT_OF_FAILURE",
        primitive="ML-KEM/Kyber (Un-hybridized)",
        pattern=re.compile(
            r"""(?:ml_kem(?:512|768|1024)|ML-?KEM-?(?:512|768|1024)|Kyber(?:512|768|1024)|pqcrypto_mlkem|circl/kem/mlkem|MLKEM(?:512|768|1024))"""
        ),
        remediation="Never deploy standalone ML-KEM/Kyber. Compose hybrid X25519 + ML-KEM-768 and isolate behind a crypto-agile wrapper.",
        remediation_hours=5.0,
        reference="CIRG-2026-11 Post-Quantum Hybrid Agility Advisory",
        extensions=_NON_PY_CODE_EXTS | _CONFIG_EXTS,
        require_no_hybrid_in_file=True,
    ),
    RegexRule(
        rule_id="CS-HIGH-002",
        title="Legacy RSA-2048 Without Quantum/Rotation Abstraction",
        severity=Severity.HIGH,
        category="LEGACY_ASYMMETRIC",
        primitive="RSA-2048",
        pattern=re.compile(
            r"""(?:modulusLength\s*:\s*2048\b|rsa\.GenerateKey\([^,]+,\s*2048\b|\.initialize\(\s*2048\s*\))"""
        ),
        remediation="Plan migration from hardcoded RSA-2048 to hybrid PQ key exchange and policy-driven rotation.",
        remediation_hours=3.5,
        reference="NIST IR 8547 / CNSA 2.0",
        extensions=_NON_PY_CODE_EXTS,
    ),
    RegexRule(
        rule_id="CS-HIGH-003",
        title="Static ECDSA Key Generation Without Agility Layer",
        severity=Severity.HIGH,
        category="LEGACY_ASYMMETRIC",
        primitive="ECDSA (Static)",
        pattern=re.compile(
            r"""(?:generateKeyPair(?:Sync)?\(\s*['"]ec['"]|ecdsa\.GenerateKey\()"""
        ),
        remediation="Isolate signature/key exchange primitives behind a policy-versioned abstraction for PQC transition.",
        remediation_hours=3.0,
        reference="NIST IR 8547 / Crypto-Agility Framework",
        extensions=_NON_PY_CODE_EXTS,
    ),
    RegexRule(
        rule_id="CS-PKG-001",
        title="Deprecated / Vulnerable Cryptographic Dependency",
        severity=Severity.CRITICAL,
        category="SUPPLY_CHAIN_CRYPTO",
        primitive="DEPRECATED_CRYPTO_PACKAGE",
        pattern=re.compile(
            r"""(?i)(?:^\s*pycrypto\b|["']pycrypto["']|["']crypto-js["']|["']node-forge["']|["']md5["']\s*:|["']sha1["']\s*:)"""
        ),
        remediation="Remove abandoned/broken crypto dependencies (pycrypto, crypto-js, node-forge, md5) and migrate to vetted AEAD primitives via plysec.Vault.",
        remediation_hours=4.0,
        reference="CWE-1104 / OWASP A06 Cryptographic Supply Chain",
        extensions=_MANIFEST_EXTS,
    ),
    RegexRule(
        rule_id="CS-PKG-002",
        title="Classical-Only or Side-Channel-Prone Crypto Dependency",
        severity=Severity.HIGH,
        category="SUPPLY_CHAIN_CRYPTO",
        primitive="LEGACY_CRYPTO_PACKAGE",
        pattern=re.compile(
            r"""(?i)(?:^\s*(?:python-jose|rsa|ecdsa)\b|["'](?:python-jose|rsa|ecdsa|sjcl|tweetnacl)["'])"""
        ),
        remediation="Audit dependency for timing side-channels / lack of PQC hybrid support and abstract behind a policy wrapper.",
        remediation_hours=3.0,
        reference="NIST IR 8547 / Cryptographic Supply-Chain CBOM",
        extensions=_MANIFEST_EXTS,
    ),
)


class _PythonCryptoASTVisitor(ast.NodeVisitor):
    """AST visitor for high-precision Python cryptographic primitive detection."""

    def __init__(self, file_path: str, lines: list[str], has_hybrid_marker: bool) -> None:
        self.file_path = file_path
        self.lines = lines
        self.has_hybrid_marker = has_hybrid_marker
        self.findings: list[Finding] = []
        self.direct_crypto_imports: list[tuple[int, int, str]] = []
        self.uses_plysec = False

    def _snippet(self, lineno: int) -> str:
        if 1 <= lineno <= len(self.lines):
            return self.lines[lineno - 1].strip()
        return ""

    def _add(
        self,
        *,
        node: ast.AST,
        rule_id: str,
        title: str,
        severity: Severity,
        category: str,
        primitive: str,
        remediation: str,
        remediation_hours: float,
        reference: str,
    ) -> None:
        lineno = getattr(node, "lineno", 1)
        col = getattr(node, "col_offset", 0) + 1
        self.findings.append(
            Finding(
                rule_id=rule_id,
                title=title,
                severity=severity,
                category=category,
                primitive=primitive,
                file_path=self.file_path,
                line=lineno,
                column=col,
                snippet=self._snippet(lineno),
                remediation=remediation,
                remediation_hours=remediation_hours,
                reference=reference,
            )
        )

    def visit_Import(self, node: ast.Import) -> None:
        for alias in node.names:
            root = alias.name.split(".")[0]
            if root == "plysec":
                self.uses_plysec = True
            elif root in _DIRECT_CRYPTO_IMPORT_PYTHON:
                self.direct_crypto_imports.append((node.lineno, node.col_offset + 1, alias.name))
        self.generic_visit(node)

    def visit_ImportFrom(self, node: ast.ImportFrom) -> None:
        if node.module:
            root = node.module.split(".")[0]
            if root == "plysec":
                self.uses_plysec = True
            elif root in _DIRECT_CRYPTO_IMPORT_PYTHON:
                self.direct_crypto_imports.append((node.lineno, node.col_offset + 1, node.module))
        self.generic_visit(node)

    def visit_Call(self, node: ast.Call) -> None:
        func_name = _dotted_name(node.func)
        lower_name = func_name.lower()

        # 1. Broken hash functions (MD5 / SHA1)
        if lower_name in {"hashlib.md5", "md5.new"} or lower_name.endswith(".md5"):
            self._add(
                node=node,
                rule_id="CS-CRIT-001",
                title="Broken Hash Primitive (MD5)",
                severity=Severity.CRITICAL,
                category="BROKEN_PRIMITIVE",
                primitive="MD5",
                remediation="Replace MD5 with SHA-256 or HMAC-SHA256 via a centralized policy wrapper.",
                remediation_hours=1.5,
                reference="NIST SP 800-131A / CWE-328",
            )
        elif lower_name in {"hashlib.sha1", "sha.new", "sha1.new"} or lower_name.endswith(".sha1"):
            self._add(
                node=node,
                rule_id="CS-CRIT-002",
                title="Broken Hash Primitive (SHA-1)",
                severity=Severity.CRITICAL,
                category="BROKEN_PRIMITIVE",
                primitive="SHA-1",
                remediation="Replace SHA-1 with SHA-256 / SHA-3 and isolate behind policy configuration.",
                remediation_hours=1.5,
                reference="NIST SP 800-131A / CWE-328",
            )
        elif lower_name == "hashlib.new" and node.args:
            alg_val = _const_str(node.args[0])
            if alg_val and alg_val.lower() in {"md5", "sha1", "sha-1"}:
                prim = "MD5" if alg_val.lower() == "md5" else "SHA-1"
                self._add(
                    node=node,
                    rule_id="CS-CRIT-001" if prim == "MD5" else "CS-CRIT-002",
                    title=f"Broken Hash Primitive ({prim})",
                    severity=Severity.CRITICAL,
                    category="BROKEN_PRIMITIVE",
                    primitive=prim,
                    remediation=f"Replace {prim} in hashlib.new() with SHA-256 or policy-managed hashing.",
                    remediation_hours=1.5,
                    reference="NIST SP 800-131A / CWE-328",
                )

        # 2. Broken symmetric ciphers (DES / 3DES / RC4 / Blowfish / PKCS1_v1_5)
        if any(
            token in lower_name
            for token in (
                "des.new",
                "des3.new",
                "arc4.new",
                "blowfish.new",
                "algorithms.tripledes",
                "algorithms.arc4",
                "algorithms.blowfish",
                "pkcs1_v1_5.new",
            )
        ):
            self._add(
                node=node,
                rule_id="CS-CRIT-003",
                title="Broken / Legacy Cipher Primitive",
                severity=Severity.CRITICAL,
                category="BROKEN_PRIMITIVE",
                primitive=func_name,
                remediation="Replace with plysec.Vault (AES-256-GCM + ChaCha20-Poly1305 braided AEAD).",
                remediation_hours=3.0,
                reference="NIST SP 800-131A / CWE-327",
            )

        # 3. RSA key generation (RSA-1024 CRITICAL, RSA-2048 HIGH)
        if lower_name.endswith("rsa.generate_private_key") or lower_name.endswith("rsa.generate"):
            key_size = _extract_rsa_key_size(node, lower_name)
            if key_size is not None and key_size < 2048:
                self._add(
                    node=node,
                    rule_id="CS-CRIT-004",
                    title=f"Broken Asymmetric Key Size (RSA-{key_size})",
                    severity=Severity.CRITICAL,
                    category="BROKEN_PRIMITIVE",
                    primitive=f"RSA-{key_size}",
                    remediation="Eliminate RSA-1024 immediately; migrate to hybrid X25519+ML-KEM-768 or Vault AEAD.",
                    remediation_hours=4.0,
                    reference="NIST SP 800-57 / CWE-326",
                )
            elif key_size == 2048:
                self._add(
                    node=node,
                    rule_id="CS-HIGH-002",
                    title="Legacy RSA-2048 Without Quantum/Rotation Abstraction",
                    severity=Severity.HIGH,
                    category="LEGACY_ASYMMETRIC",
                    primitive="RSA-2048",
                    remediation="Replace hardcoded RSA-2048 with policy-driven rotation and hybrid PQC transition path.",
                    remediation_hours=3.5,
                    reference="NIST IR 8547 / CNSA 2.0",
                )

        # 4. Static ECDSA
        if lower_name.endswith("ec.generate_private_key") or lower_name.endswith("signingkey.generate"):
            self._add(
                node=node,
                rule_id="CS-HIGH-003",
                title="Static ECDSA Key Generation Without Agility Layer",
                severity=Severity.HIGH,
                category="LEGACY_ASYMMETRIC",
                primitive="ECDSA (Static)",
                remediation="Abstract signing/key generation behind a policy layer ready for hybrid/PQC signatures.",
                remediation_hours=3.0,
                reference="NIST IR 8547 / Crypto-Agility Framework",
            )

        # 5. Un-hybridized Post-Quantum KEM (ML-KEM / Kyber standalone)
        pqc_alg = _extract_standalone_pqc_call(node, lower_name)
        if pqc_alg and not self.has_hybrid_marker:
            self._add(
                node=node,
                rule_id="CS-HIGH-001",
                title=f"PQC Single-Point-of-Failure: Un-Hybridized {pqc_alg}",
                severity=Severity.HIGH,
                category="PQC_SINGLE_POINT_OF_FAILURE",
                primitive=f"{pqc_alg} (Un-hybridized)",
                remediation=(
                    f"Standalone {pqc_alg} lacks classical fallback. Combine with X25519/ECDH hybrid KEM "
                    "and isolate behind a crypto-agile policy wrapper."
                ),
                remediation_hours=5.0,
                reference="CIRG-2026-11 Post-Quantum Hybrid Agility Advisory",
            )

        self.generic_visit(node)


def _dotted_name(node: ast.AST) -> str:
    if isinstance(node, ast.Name):
        return node.id
    if isinstance(node, ast.Attribute):
        parent = _dotted_name(node.value)
        return f"{parent}.{node.attr}" if parent else node.attr
    return ""


def _const_str(node: ast.AST) -> str | None:
    if isinstance(node, ast.Constant) and isinstance(node.value, str):
        return node.value
    return None


def _const_int(node: ast.AST) -> int | None:
    if isinstance(node, ast.Constant) and isinstance(node.value, int) and not isinstance(node.value, bool):
        return node.value
    return None


def _extract_rsa_key_size(node: ast.Call, lower_name: str) -> int | None:
    for kw in node.keywords:
        if kw.arg in {"key_size", "bits"}:
            return _const_int(kw.value)
    if lower_name.endswith("rsa.generate") and node.args:
        return _const_int(node.args[0])
    if lower_name.endswith("rsa.generate_private_key") and len(node.args) >= 2:
        return _const_int(node.args[1])
    return None


def _extract_standalone_pqc_call(node: ast.Call, lower_name: str) -> str | None:
    pqc_fn_tokens = ("keyencapsulation", "kyber", "ml_kem", "mlkem")
    if any(tok in lower_name for tok in pqc_fn_tokens):
        if node.args:
            arg_str = _const_str(node.args[0])
            if arg_str and ("ml-kem" in arg_str.lower() or "kyber" in arg_str.lower()):
                return arg_str
        return lower_name.split(".")[-1].upper()
    return None


def _is_wrapper_file(rel_path: str) -> bool:
    norm = rel_path.replace("\\", "/").lower()
    return norm.endswith("vault.py") or "/plysec/" in norm or norm.startswith("src/plysec/")


def _is_manifest_file(name_or_path: str) -> bool:
    name_lower = Path(name_or_path).name.lower()
    if name_lower in MANIFEST_FILENAMES:
        return True
    return name_lower.startswith("requirements") and name_lower.endswith(".txt")


def _should_scan_file(path: Path) -> bool:
    name_lower = path.name.lower()
    if name_lower.startswith(".env") or _is_manifest_file(name_lower):
        return True
    return path.suffix.lower() in SUPPORTED_EXTENSIONS


def _iter_repo_files(root: Path) -> Iterable[Path]:
    if root.is_file():
        yield root
        return

    for item in sorted(root.rglob("*")):
        if not item.is_file():
            continue
        if any(part in IGNORED_DIRS or part.endswith(".egg-info") for part in item.parts):
            continue
        if _should_scan_file(item):
            try:
                if item.stat().st_size <= MAX_FILE_BYTES:
                    yield item
            except OSError:
                continue


def _compute_score(findings: list[Finding]) -> tuple[int, str]:
    """Compute Crypto-Agility Score (0-100) and letter grade."""
    score = 100
    crit_count = 0
    for finding in findings:
        if finding.severity == Severity.CRITICAL:
            crit_count += 1
            score -= 16 if crit_count <= 3 else 8
        elif finding.severity == Severity.HIGH:
            score -= 10
        elif finding.severity == Severity.AGILITY_DEBT:
            score -= 6

    clamped = max(0, min(100, score))
    if clamped >= 90:
        grade = "A"
    elif clamped >= 75:
        grade = "B"
    elif clamped >= 55:
        grade = "C"
    elif clamped >= 35:
        grade = "D"
    else:
        grade = "F"
    return clamped, grade


class CryptoScanner:
    """Scans directories or snippets for cryptographic risks & agility debt."""

    def _scan_content(
        self,
        *,
        content: str,
        display_path: str,
        ext: str,
        raw_crypto_locations: dict[str, tuple[int, int, str]],
    ) -> list[Finding]:
        findings: list[Finding] = []
        lines = content.splitlines()
        has_hybrid = bool(_HYBRID_PQC_MARKER.search(_strip_comments(content)))
        seen_keys: set[tuple[str, int, str]] = set()

        def add_unique(finding: Finding) -> None:
            key = (finding.file_path, finding.line, finding.rule_id)
            if key not in seen_keys:
                seen_keys.add(key)
                findings.append(finding)

        # 1. Python AST analysis
        if ext == ".py":
            try:
                tree = ast.parse(content, filename=display_path)
                visitor = _PythonCryptoASTVisitor(display_path, lines, has_hybrid)
                visitor.visit(tree)
                for f in visitor.findings:
                    add_unique(f)
                if visitor.direct_crypto_imports and not _is_wrapper_file(display_path):
                    line, col, mod = visitor.direct_crypto_imports[0]
                    raw_crypto_locations[display_path] = (line, col, mod)
            except SyntaxError:
                pass
        elif ext in _NON_PY_CODE_EXTS and not _is_wrapper_file(display_path):
            for idx, line_text in enumerate(lines, start=1):
                match = _NON_PY_CRYPTO_IMPORT_RE.search(line_text)
                if match:
                    raw_crypto_locations[display_path] = (idx, match.start() + 1, match.group(0))
                    break

        # 2. Multi-language, config, and supply-chain manifest line rules
        name_lower = Path(display_path).name.lower()
        if _is_manifest_file(name_lower):
            rule_ext = ".manifest"
        elif name_lower.startswith(".env"):
            rule_ext = ".env"
        else:
            rule_ext = ext
        for line_no, line_text in enumerate(lines, start=1):
            stripped = line_text.strip()
            if (
                not stripped
                or stripped.startswith(("#", "//", "/*", "*"))
                or "plysec:ignore" in line_text
            ):
                continue
            for rule in _REGEX_RULES:
                if rule_ext not in rule.extensions:
                    continue
                if rule.require_no_hybrid_in_file and has_hybrid:
                    continue
                match = rule.pattern.search(line_text)
                if match:
                    add_unique(
                        Finding(
                            rule_id=rule.rule_id,
                            title=rule.title,
                            severity=rule.severity,
                            category=rule.category,
                            primitive=rule.primitive,
                            file_path=display_path,
                            line=line_no,
                            column=match.start() + 1,
                            snippet=stripped[:160],
                            remediation=rule.remediation,
                            remediation_hours=rule.remediation_hours,
                            reference=rule.reference,
                        )
                    )

        return findings

    def _finalize_report(
        self,
        *,
        target: str,
        scanned_files: int,
        findings: list[Finding],
        raw_crypto_locations: dict[str, tuple[int, int, str]],
        snippet_mode: bool,
    ) -> ScanReport:
        # Agility Debt: scattered raw crypto imports across >=2 files (or direct coupling in snippet mode)
        debt_threshold = 1 if snippet_mode else 2
        if len(raw_crypto_locations) >= debt_threshold:
            for file_path, (line, col, mod_name) in sorted(raw_crypto_locations.items()):
                findings.append(
                    Finding(
                        rule_id="CS-DEBT-001",
                        title="Scattered Direct Crypto Import (Agility Debt)",
                        severity=Severity.AGILITY_DEBT,
                        category="AGILITY_DEBT",
                        primitive=f"Direct Import ({mod_name})",
                        file_path=file_path,
                        line=line,
                        column=col,
                        snippet=f"import {mod_name}",
                        remediation=(
                            "Consolidate direct cryptographic library imports behind a single "
                            "policy-driven wrapper using plysec.Vault."
                        ),
                        remediation_hours=2.0,
                        reference="NIST Crypto-Agility Architecture / Zero-Trust Policy",
                    )
                )

        severity_order = {Severity.CRITICAL: 0, Severity.HIGH: 1, Severity.AGILITY_DEBT: 2}
        findings.sort(key=lambda f: (severity_order[f.severity], f.file_path, f.line))

        score, grade = _compute_score(findings)
        total_hours = round(sum(f.remediation_hours for f in findings), 1)
        total_cost = int(round(total_hours * HOURLY_ENGINEERING_RATE_USD))
        counts = {
            Severity.CRITICAL.value: sum(1 for f in findings if f.severity == Severity.CRITICAL),
            Severity.HIGH.value: sum(1 for f in findings if f.severity == Severity.HIGH),
            Severity.AGILITY_DEBT.value: sum(1 for f in findings if f.severity == Severity.AGILITY_DEBT),
        }

        return ScanReport(
            target=target,
            scanned_files=scanned_files,
            findings=findings,
            agility_score=score,
            grade=grade,
            estimated_remediation_hours=total_hours,
            estimated_remediation_cost_usd=total_cost,
            counts_by_severity=counts,
            crypto_import_files=sorted(raw_crypto_locations.keys()),
        )

    def scan_path(self, target_path: str | Path) -> ScanReport:
        """Recursively scan a repository directory or single file."""
        root = Path(target_path).resolve()
        if not root.exists():
            raise FileNotFoundError(f"Scan target does not exist: {target_path}")

        base_dir = root.parent if root.is_file() else root
        all_findings: list[Finding] = []
        raw_crypto_locations: dict[str, tuple[int, int, str]] = {}
        scanned_files = 0

        for file_path in _iter_repo_files(root):
            try:
                content = file_path.read_text(encoding="utf-8", errors="ignore")
            except OSError:
                continue
            scanned_files += 1
            rel = file_path.relative_to(base_dir).as_posix()
            ext = file_path.suffix.lower()
            all_findings.extend(
                self._scan_content(
                    content=content,
                    display_path=rel,
                    ext=ext,
                    raw_crypto_locations=raw_crypto_locations,
                )
            )

        return self._finalize_report(
            target=str(target_path),
            scanned_files=scanned_files,
            findings=all_findings,
            raw_crypto_locations=raw_crypto_locations,
            snippet_mode=root.is_file(),
        )

    def scan_files(
        self,
        files: dict[str, str],
        *,
        target: str = "repository",
        snippet_mode: bool = False,
    ) -> ScanReport:
        """Scan an in-memory mapping of `{relative_path: content}`."""
        all_findings: list[Finding] = []
        raw_crypto_locations: dict[str, tuple[int, int, str]] = {}
        scanned_files = 0

        for rel_path, content in sorted(files.items()):
            scanned_files += 1
            ext = Path(rel_path).suffix.lower() or ".py"
            if Path(rel_path).name.lower().startswith(".env"):
                ext = ".env"
            all_findings.extend(
                self._scan_content(
                    content=content,
                    display_path=rel_path,
                    ext=ext,
                    raw_crypto_locations=raw_crypto_locations,
                )
            )

        return self._finalize_report(
            target=target,
            scanned_files=scanned_files,
            findings=all_findings,
            raw_crypto_locations=raw_crypto_locations,
            snippet_mode=snippet_mode,
        )

    def scan_snippet(self, code: str, filename: str = "snippet.py") -> ScanReport:
        """Scan an in-memory code or configuration snippet (used by API & tests)."""
        ext = Path(filename).suffix.lower() or ".py"
        if Path(filename).name.lower().startswith(".env"):
            ext = ".env"
        raw_crypto_locations: dict[str, tuple[int, int, str]] = {}
        findings = self._scan_content(
            content=code,
            display_path=filename,
            ext=ext,
            raw_crypto_locations=raw_crypto_locations,
        )
        return self._finalize_report(
            target=filename,
            scanned_files=1,
            findings=findings,
            raw_crypto_locations=raw_crypto_locations,
            snippet_mode=True,
        )


def scan_path(target_path: str | Path) -> ScanReport:
    """Convenience wrapper to scan a filesystem path."""
    return CryptoScanner().scan_path(target_path)


def scan_files(files: dict[str, str], *, target: str = "repository") -> ScanReport:
    """Convenience wrapper to scan an in-memory `{path: content}` mapping."""
    return CryptoScanner().scan_files(files, target=target)


def scan_snippet(code: str, filename: str = "snippet.py") -> ScanReport:
    """Convenience wrapper to scan an in-memory snippet."""
    return CryptoScanner().scan_snippet(code, filename=filename)
