"""Tests for PlySec v0.3.0 features: HNDL Mosca, supply-chain, GitHub zero-clone, fixer, badge SVG, MCP."""

from __future__ import annotations

import asyncio
import io
import json
from pathlib import Path

import httpx
import pytest
from httpx import ASGITransport
from typer.testing import CliRunner

from api.index import app
from plysec import (
    GitHubScanError,
    evaluate_hndl,
    generate_badge_svg,
    generate_patch_for_files,
    generate_patch_for_path,
    scan_github_repo,
    scan_snippet,
)
from plysec.cli import app as cli_app
from plysec.github_scan import parse_github_repo
from plysec.mcp_server import handle_mcp_message, serve_stdio


def _request(method: str, url: str, **kwargs) -> httpx.Response:
    async def _inner():
        async with httpx.AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as client:
            return await client.request(method, url, **kwargs)

    return asyncio.run(_inner())


# ---------------------------------------------------------------------------
# HNDL Mosca Engine
# ---------------------------------------------------------------------------

def test_hndl_mosca_long_term_patient_data():
    code = """
from cryptography.hazmat.primitives.asymmetric import rsa

def encrypt_patient_archive():
    return rsa.generate_private_key(public_exponent=65537, key_size=2048)
"""
    report = scan_snippet(code, filename="patient_archive.py")
    hndl = evaluate_hndl(report, quantum_horizon_years=4.0, source_map={"patient_archive.py": code})
    assert hndl["mosca_status"] == "MOSCA_BREACH"
    assert hndl["hndl_exposed_count"] >= 1
    assert hndl["max_shelf_life_years"] == 25.0
    assert hndl["prioritized_findings"][0]["verdict"] == "HNDL_CRITICAL"


def test_hndl_mosca_immediate_breach_for_md5():
    code = "import hashlib\nh = hashlib.md5(b'token').hexdigest()\n"
    report = scan_snippet(code, filename="auth.py")
    hndl = evaluate_hndl(report, quantum_horizon_years=4.0)
    assert hndl["mosca_status"] == "EXPOSED_NOW"
    assert hndl["immediate_breach_count"] >= 1
    assert hndl["prioritized_findings"][0]["verdict"] == "IMMEDIATE_BREACH"


def test_hndl_mosca_safe_on_clean_code():
    code = "from plysec import Vault\n"
    report = scan_snippet(code, filename="clean.py")
    hndl = evaluate_hndl(report)
    assert hndl["mosca_status"] == "SAFE"
    assert hndl["prioritized_findings"] == []


# ---------------------------------------------------------------------------
# Cryptographic Supply-Chain Manifest Scanner
# ---------------------------------------------------------------------------

def test_supply_chain_manifest_rules():
    req_report = scan_snippet("pycrypto==2.6.1\npython-jose==3.3.0\ncryptography>=42.0.0\n", filename="requirements.txt")
    rule_ids = {f.rule_id for f in req_report.findings}
    assert "CS-PKG-001" in rule_ids
    assert "CS-PKG-002" in rule_ids

    pkg_report = scan_snippet('{"dependencies": {"crypto-js": "^4.1.1", "md5": "^2.3.0"}}', filename="package.json")
    assert any(f.rule_id == "CS-PKG-001" for f in pkg_report.findings)

    clean_req = scan_snippet("cryptography>=42.0.0\npyyaml>=6.0.1\n", filename="requirements.txt")
    assert clean_req.agility_score == 100


# ---------------------------------------------------------------------------
# Zero-Clone GitHub Repo Scanner (mocked HTTP transport, zero network)
# ---------------------------------------------------------------------------

def test_parse_github_repo_validation():
    assert parse_github_repo("bloriner/plysec") == "bloriner/plysec"
    assert parse_github_repo("gh:psf/requests") == "psf/requests"
    assert parse_github_repo("https://github.com/pallets/flask.git") == "pallets/flask"

    for bad in ["https://evil.com/owner/repo", "../etc/passwd", "singleword", "a/b/c/d"]:
        with pytest.raises(GitHubScanError):
            parse_github_repo(bad)


def test_zero_clone_github_repo_scan_mocked():
    sample_py = (
        "import hashlib\n"
        "import oqs\n"
        "def run(data: bytes):\n"
        "    digest = hashlib.md5(data).hexdigest()\n"
        '    kem = oqs.KeyEncapsulation("ML-KEM-768")\n'
        "    return digest, kem\n"
    )
    sample_req = "pycrypto==2.6.1\n"

    def handler(request: httpx.Request) -> httpx.Response:
        url = str(request.url)
        if url.endswith("/repos/acme/fintech"):
            return httpx.Response(
                200,
                json={"default_branch": "main", "stargazers_count": 420, "language": "Python", "description": "Fintech"},
            )
        if "/git/trees/main" in url:
            return httpx.Response(
                200,
                json={
                    "tree": [
                        {"type": "blob", "path": "src/auth.py", "size": len(sample_py)},
                        {"type": "blob", "path": "requirements.txt", "size": len(sample_req)},
                        {"type": "blob", "path": "node_modules/ignored.js", "size": 50},
                    ]
                },
            )
        if url.endswith("/src/auth.py"):
            return httpx.Response(200, text=sample_py)
        if url.endswith("/requirements.txt"):
            return httpx.Response(200, text=sample_req)
        return httpx.Response(404)

    transport = httpx.MockTransport(handler)
    result = asyncio.run(scan_github_repo("acme/fintech", transport=transport))

    assert result["repo"] == "acme/fintech"
    assert result["scanned_files"] == 2
    assert result["score"] < 70
    assert result["hndl"]["mosca_status"] == "EXPOSED_NOW"
    assert result["permalink"] == "https://www.plysec.dev/?repo=acme/fintech"
    assert "api/badge?repo=acme/fintech" in result["badge_md"]
    assert result["cbom"]["bomFormat"] == "CycloneDX"


def test_scan_repo_endpoint_rejects_bad_url():
    resp = _request("POST", "/api/scan-repo", json={"repo": "https://evil.example.com/a/b"})
    assert resp.status_code == 400
    assert "error" in resp.json()


# ---------------------------------------------------------------------------
# SVG Badge Endpoint
# ---------------------------------------------------------------------------

def test_badge_svg_generation_and_endpoint():
    svg = generate_badge_svg(98)
    assert "<svg" in svg
    assert "98/100" in svg
    assert "#10b981" in svg

    resp = _request("GET", "/api/badge?score=45")
    assert resp.status_code == 200
    assert "image/svg+xml" in resp.headers["content-type"]
    assert "45/100" in resp.text
    assert "#dc2626" in resp.text

    resp_empty = _request("GET", "/api/badge")
    assert resp_empty.status_code == 200
    assert "unavailable" in resp_empty.text


# ---------------------------------------------------------------------------
# Safe Auto-Fix Patcher
# ---------------------------------------------------------------------------

def test_auto_fix_patcher_and_cli(tmp_path: Path):
    py_code = "import hashlib\nh = hashlib.md5(b'abc').hexdigest()\n"
    cfg_code = "tls_min_version: TLSv1.0\n"
    py_file = tmp_path / "svc.py"
    cfg_file = tmp_path / "cfg.yaml"
    py_file.write_text(py_code, encoding="utf-8")
    cfg_file.write_text(cfg_code, encoding="utf-8")

    # Dry run must not mutate disk
    dry = generate_patch_for_path(tmp_path, apply=False)
    assert dry["auto_fixable_count"] == 2
    assert "hashlib.sha256(" in dry["unified_diff"]
    assert "TLSv1.3" in dry["unified_diff"]
    assert "hashlib.md5(" in py_file.read_text(encoding="utf-8")

    # Apply via CLI
    runner = CliRunner()
    res = runner.invoke(cli_app, ["fix", str(tmp_path), "--apply"])
    assert res.exit_code == 0
    assert "hashlib.sha256(" in py_file.read_text(encoding="utf-8")
    assert "TLSv1.3" in cfg_file.read_text(encoding="utf-8")


# ---------------------------------------------------------------------------
# Zero-Dependency MCP Server
# ---------------------------------------------------------------------------

def test_mcp_server_protocol_and_tools():
    init_resp = handle_mcp_message({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}})
    assert init_resp is not None
    assert init_resp["result"]["serverInfo"]["name"] == "plysec-mcp"

    list_resp = handle_mcp_message({"jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {}})
    assert list_resp is not None
    tool_names = {t["name"] for t in list_resp["result"]["tools"]}
    assert {"plysec_scan_code", "plysec_scan_path", "plysec_simulate_break", "plysec_generate_vault_policy"} <= tool_names

    call_resp = handle_mcp_message(
        {
            "jsonrpc": "2.0",
            "id": 3,
            "method": "tools/call",
            "params": {
                "name": "plysec_scan_code",
                "arguments": {"code": "import hashlib\nhashlib.md5(b'x')\n", "filename": "a.py"},
            },
        }
    )
    assert call_resp is not None
    assert call_resp["result"]["isError"] is False
    parsed = json.loads(call_resp["result"]["content"][0]["text"])
    assert parsed["hndl"]["mosca_status"] == "EXPOSED_NOW"
    assert parsed["auto_fix"]["auto_fixable_count"] == 1

    # Notifications return None
    assert handle_mcp_message({"jsonrpc": "2.0", "method": "notifications/initialized"}) is None

    # Stdio loop smoke test
    inp = io.StringIO('{"jsonrpc":"2.0","id":9,"method":"ping"}\n')
    out = io.StringIO()
    serve_stdio(stdin=inp, stdout=out)
    assert '"id": 9' in out.getvalue()


def test_api_scan_includes_hndl_and_auto_fix():
    resp = _request(
        "POST",
        "/api/scan",
        json={"code": "import hashlib\nhashlib.md5(b'123')\n", "filename": "patient_hash.py"},
    )
    assert resp.status_code == 200
    data = resp.json()
    assert data["hndl"]["mosca_status"] == "EXPOSED_NOW"
    assert data["auto_fix"]["auto_fixable_count"] == 1
    assert "hashlib.sha256(" in data["auto_fix"]["unified_diff"]
