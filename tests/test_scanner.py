"""Unit tests for CryptoShift scanner, agility scoring, and CycloneDX CBOM export."""

from __future__ import annotations

import json
from pathlib import Path

from typer.testing import CliRunner

from cryptoshift import CryptoScanner, Severity, generate_cbom, scan_path, scan_snippet
from cryptoshift.cli import app

DEMO_DIR = Path(__file__).resolve().parent.parent / "demo_vulnerable_app"


def test_python_ast_detects_broken_pqc_and_rsa():
    code = """
import hashlib
import oqs
from cryptography.hazmat.primitives.asymmetric import rsa

def bad():
    h = hashlib.md5(b"abc").hexdigest()
    k = rsa.generate_private_key(public_exponent=65537, key_size=1024)
    k2 = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    kem = oqs.KeyEncapsulation("ML-KEM-768")
    return h, k, k2, kem
"""
    report = scan_snippet(code, filename="service.py")
    primitives = {f.primitive for f in report.findings}
    assert "MD5" in primitives
    assert "RSA-1024" in primitives
    assert "RSA-2048" in primitives
    assert any("ML-KEM-768" in p for p in primitives)
    assert report.counts_by_severity[Severity.CRITICAL.value] >= 2
    assert report.counts_by_severity[Severity.HIGH.value] >= 2
    assert report.counts_by_severity[Severity.AGILITY_DEBT.value] >= 1
    assert 0 <= report.agility_score < 60


def test_hybrid_pqc_does_not_trigger_standalone_pqc_warning():
    code = """
import oqs
from cryptography.hazmat.primitives.asymmetric import x25519

def hybrid_kem(peer_pk: bytes):
    classical = x25519.X25519PrivateKey.generate()
    kem = oqs.KeyEncapsulation("ML-KEM-768")
    return classical, kem
"""
    report = scan_snippet(code, filename="hybrid.py")
    assert not any(f.category == "PQC_SINGLE_POINT_OF_FAILURE" for f in report.findings)


def test_multi_language_detection_ts_go_java_rust_and_yaml():
    ts_report = scan_snippet(
        'import crypto from "node:crypto";\n'
        'crypto.createHash("sha1");\n'
        'crypto.createCipheriv("rc4", key, iv);\n'
        'ml_kem768.encapsulate(pk);\n',
        filename="auth.ts",
    )
    assert ts_report.counts_by_severity[Severity.CRITICAL.value] >= 2
    assert any(f.category == "PQC_SINGLE_POINT_OF_FAILURE" for f in ts_report.findings)

    go_report = scan_snippet(
        'import "crypto/md5"\n'
        'import "circl/kem/mlkem"\n',
        filename="server.go",
    )
    assert any(f.primitive == "MD5" for f in go_report.findings)
    assert any(f.category == "PQC_SINGLE_POINT_OF_FAILURE" for f in go_report.findings)

    java_report = scan_snippet(
        'import javax.crypto.Cipher;\n'
        'MessageDigest.getInstance("MD5");\n'
        'Cipher.getInstance("DESede/CBC/PKCS5Padding");\n',
        filename="Crypto.java",
    )
    assert java_report.counts_by_severity[Severity.CRITICAL.value] >= 2

    rust_report = scan_snippet(
        "use md5::Md5;\nuse pqcrypto_mlkem::mlkem768;\n",
        filename="lib.rs",
    )
    assert any(f.primitive == "MD5" for f in rust_report.findings)
    assert any(f.category == "PQC_SINGLE_POINT_OF_FAILURE" for f in rust_report.findings)

    yaml_report = scan_snippet(
        'tls_min_version: TLSv1.0\nkey_exchange: ML-KEM-768\nAES_KEY: "super-secret-literal-key"\n',
        filename="deploy.yaml",
    )
    assert yaml_report.counts_by_severity[Severity.CRITICAL.value] >= 2
    assert yaml_report.counts_by_severity[Severity.HIGH.value] >= 1


def test_clean_vault_code_scores_100():
    clean_code = """
from cryptoshift import Vault

def encrypt_payload(data: bytes) -> str:
    return Vault.protect(data)
"""
    report = scan_snippet(clean_code, filename="clean_service.py")
    assert report.agility_score == 100
    assert report.grade == "A"
    assert report.findings == []


def test_scan_demo_vulnerable_app_and_cbom_export(tmp_path: Path):
    report = scan_path(DEMO_DIR)
    assert report.scanned_files == 4
    assert report.counts_by_severity[Severity.CRITICAL.value] >= 5
    assert report.counts_by_severity[Severity.HIGH.value] >= 4
    assert report.counts_by_severity[Severity.AGILITY_DEBT.value] >= 3
    assert report.agility_score < 35
    assert report.grade == "F"
    assert report.estimated_remediation_hours > 10.0

    cbom = generate_cbom(report)
    assert cbom["bomFormat"] == "CycloneDX"
    assert cbom["specVersion"] == "1.6"
    assert len(cbom["components"]) >= 5
    assert len(cbom["vulnerabilities"]) >= 5

    cbom_out = tmp_path / "out" / "cbom.json"
    runner = CliRunner()
    result = runner.invoke(app, ["scan", str(DEMO_DIR), "--cbom", str(cbom_out), "--fail-under", "80"])
    assert result.exit_code == 1
    assert cbom_out.is_file()
    parsed = json.loads(cbom_out.read_text(encoding="utf-8"))
    assert parsed["bomFormat"] == "CycloneDX"


def test_scanner_skips_ignored_directories(tmp_path: Path):
    ignored = tmp_path / "node_modules" / "bad.js"
    ignored.parent.mkdir(parents=True)
    ignored.write_text('crypto.createHash("md5");', encoding="utf-8")

    clean = tmp_path / "app.py"
    clean.write_text("from cryptoshift import Vault\n", encoding="utf-8")

    report = CryptoScanner().scan_path(tmp_path)
    assert report.scanned_files == 1
    assert report.agility_score == 100
