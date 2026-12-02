"""Adversarial edge-case tests for PlySec v0.2.0."""

from __future__ import annotations

import asyncio
import json

# â”€â”€ import API app â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€
import sys
import time
from pathlib import Path

import httpx
import pytest
from httpx import ASGITransport

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "src"))

from api.index import _rate_buckets, app  # noqa: E402
from plysec import generate_sarif, scan_snippet, shield_badge_md  # noqa: E402
from plysec.simulate import simulate_break  # noqa: E402
from plysec.vault import Vault, VaultTamperError  # noqa: E402

# â”€â”€ async test helper â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€

def _request(method: str, url: str, **kwargs) -> httpx.Response:
    async def _inner():
        async with httpx.AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as client:
            return await client.request(method, url, **kwargs)

    return asyncio.run(_inner())


# ---------------------------------------------------------------------------
# Scanner edge cases
# ---------------------------------------------------------------------------

def test_empty_file_scan():
    report = scan_snippet("", filename="empty.py")
    assert report.agility_score == 100
    assert report.findings == []
    assert report.scanned_files == 1


def test_malformed_python_syntax():
    broken = "def foo(:\n    pass\n    if if if\n"
    report = scan_snippet(broken, filename="broken.py")
    assert report.scanned_files == 1
    # Must not raise; score is valid integer
    assert 0 <= report.agility_score <= 100


def test_binary_file_disguised_as_py(tmp_path: Path):
    binary_file = tmp_path / "sneaky.py"
    binary_file.write_bytes(b"\x00\x01\x02\xff\xfe" + b"RSA-1024" + b"\x00" * 100)
    report = scan_snippet(binary_file.read_text(errors="ignore"), filename="sneaky.py")
    # Must not crash; files with null bytes are handled gracefully
    assert report.scanned_files == 1


# ---------------------------------------------------------------------------
# Vault tamper / truncation tests
# ---------------------------------------------------------------------------

def _make_vault(tmp_path: Path) -> Vault:
    key = Vault.generate_master_key()
    policy_file = tmp_path / "plysec.yaml"
    policy_file.write_text(
        f'version: 1\nactive_key_version: "v1"\nlayers:\n  - "aes-256-gcm"\n  - "chacha20-poly1305"\nkeys:\n  v1: "{key}"\n',
        encoding="utf-8",
    )
    return Vault.from_yaml(str(policy_file))


def test_truncated_vault_token(tmp_path: Path):
    vault = _make_vault(tmp_path)
    token = vault.protect(b"secret data")
    # Truncate to 20 chars â€” clearly invalid
    truncated = token[:20]
    with pytest.raises(VaultTamperError):
        vault.unprotect(truncated)


def test_vault_invalid_prefix(tmp_path: Path):
    vault = _make_vault(tmp_path)
    with pytest.raises(VaultTamperError):
        vault.unprotect("bad.totally.wrong.token.here")


def test_vault_bit_flip(tmp_path: Path):
    vault = _make_vault(tmp_path)
    token = vault.protect(b"flip me")
    # Flip a byte near the end of the payload section
    parts = token.split(".")
    if len(parts) >= 2:
        import base64
        try:
            raw = base64.urlsafe_b64decode(parts[-1] + "==")
            flipped = raw[:-4] + bytes([raw[-4] ^ 0xFF]) + raw[-3:]
            parts[-1] = base64.urlsafe_b64encode(flipped).rstrip(b"=").decode()
            bad_token = ".".join(parts)
        except Exception:
            bad_token = token + "X"
    else:
        bad_token = token + "X"
    with pytest.raises(VaultTamperError):
        vault.unprotect(bad_token)


# ---------------------------------------------------------------------------
# API: oversized payload â†’ 422
# ---------------------------------------------------------------------------

def test_oversized_api_payload():
    huge_code = "x" * 60_000  # 60 KB > 50 KB limit
    resp = _request("POST", "/api/scan", json={"code": huge_code, "filename": "big.py"})
    assert resp.status_code == 422


def test_oversized_simulate_payload():
    huge_code = "x" * 60_000
    resp = _request("POST", "/api/simulate", json={"code": huge_code, "filename": "big.py", "break_algo": "MD5"})
    assert resp.status_code == 422


# ---------------------------------------------------------------------------
# API: rate limiting â†’ 429
# ---------------------------------------------------------------------------

_TEST_IP = "192.0.2.99"


def test_rate_limit_429():
    # Pre-fill bucket with 15 recent timestamps so the next request triggers 429
    now = time.monotonic()
    _rate_buckets[_TEST_IP] = [now - i * 0.1 for i in range(15)]
    try:
        resp = _request(
            "POST",
            "/api/scan",
            json={"code": "import hashlib\nhashlib.md5(b'x')", "filename": "t.py"},
            headers={"x-forwarded-for": _TEST_IP},
        )
        assert resp.status_code == 429
        assert "Retry-After" in resp.headers
    finally:
        # Clean up so we don't affect other tests
        _rate_buckets.pop(_TEST_IP, None)


# ---------------------------------------------------------------------------
# Blast-radius simulator tests
# ---------------------------------------------------------------------------

_RSA_CODE = """
from cryptography.hazmat.primitives.asymmetric import rsa
key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
"""

_MD5_CODE = """
import hashlib
h = hashlib.md5(b"test").hexdigest()
"""

_CLEAN_CODE = """
from plysec import Vault
vault = Vault(policy_path="plysec.yaml")
token = vault.protect(b"clean")
"""


def test_blast_radius_rsa2048():
    report = scan_snippet(_RSA_CODE, filename="rsa_service.py")
    result = simulate_break(report, "RSA-2048")
    assert result["affected_file_count"] >= 1
    assert result["blast_radius_pct"] > 0
    assert result["risk_level"] != "NONE"


def test_blast_radius_no_match():
    report = scan_snippet(_CLEAN_CODE, filename="clean.py")
    result = simulate_break(report, "MD5")
    assert result["affected_file_count"] == 0
    assert result["risk_level"] == "NONE"


def test_blast_radius_md5():
    report = scan_snippet(_MD5_CODE, filename="hasher.py")
    result = simulate_break(report, "MD5")
    assert result["affected_finding_count"] >= 1
    assert result["blast_radius_pct"] > 0


# ---------------------------------------------------------------------------
# SARIF structure
# ---------------------------------------------------------------------------

def test_sarif_structure():
    report = scan_snippet(_MD5_CODE, filename="hasher.py")
    sarif = generate_sarif(report)
    assert sarif["version"] == "2.1.0"
    assert len(sarif["runs"]) == 1
    run = sarif["runs"][0]
    assert len(run["results"]) >= 1
    for result in run["results"]:
        assert "ruleId" in result
        assert "level" in result
        assert "locations" in result
        assert len(result["locations"]) >= 1


def test_sarif_empty_scan():
    report = scan_snippet(_CLEAN_CODE, filename="clean.py")
    sarif = generate_sarif(report)
    assert sarif["version"] == "2.1.0"
    assert sarif["runs"][0]["results"] == []


# ---------------------------------------------------------------------------
# Shield badge
# ---------------------------------------------------------------------------

def test_shield_badge_high_score():
    badge = shield_badge_md(96)
    assert "brightgreen" in badge
    assert "96" in badge
    assert "plysec.dev" in badge


def test_shield_badge_low_score():
    badge = shield_badge_md(42)
    assert "red" in badge
    assert "42" in badge


def test_shield_badge_mid_score():
    badge = shield_badge_md(72)
    assert "yellow" in badge


# ---------------------------------------------------------------------------
# Symlink safety
# ---------------------------------------------------------------------------

def test_symlink_scan_does_not_crash(tmp_path: Path):
    real_file = tmp_path / "real.py"
    real_file.write_text("import hashlib\nhashlib.md5(b'x')\n", encoding="utf-8")
    link = tmp_path / "link.py"
    try:
        link.symlink_to(real_file)
    except OSError:
        pytest.skip("Symlinks not supported on this platform")

    # scan_snippet on the real file â€” ensure no crash with symlinks present in a dir
    from plysec.scanner import scan_path
    report = scan_path(tmp_path)
    assert report.scanned_files >= 1


# ---------------------------------------------------------------------------
# /api/simulate endpoint
# ---------------------------------------------------------------------------

def test_simulate_api_endpoint():
    resp = _request(
        "POST",
        "/api/simulate",
        json={"code": _MD5_CODE, "filename": "hasher.py", "break_algo": "MD5"},
    )
    assert resp.status_code == 200
    data = resp.json()
    assert data["affected_file_count"] >= 1
    assert "blast_radius_pct" in data
    assert "risk_level" in data


def test_simulate_api_no_match():
    resp = _request(
        "POST",
        "/api/simulate",
        json={"code": _CLEAN_CODE, "filename": "clean.py", "break_algo": "MD5"},
    )
    assert resp.status_code == 200
    assert resp.json()["risk_level"] == "NONE"


# ---------------------------------------------------------------------------
# Security header checks
# ---------------------------------------------------------------------------

def test_security_headers_present():
    resp = _request("GET", "/api/health")
    assert resp.headers.get("x-content-type-options") == "nosniff"
    assert resp.headers.get("x-frame-options") == "DENY"
    assert "strict-origin-when-cross-origin" in resp.headers.get("referrer-policy", "")


def test_scan_response_has_badge_md():
    resp = _request("POST", "/api/scan", json={"code": _MD5_CODE, "filename": "h.py"})
    assert resp.status_code == 200
    assert "badge_md" in resp.json()
    assert "img.shields.io" in resp.json()["badge_md"]
