"""Integration tests for the FastAPI serverless scanner endpoints."""

from __future__ import annotations

import asyncio

import httpx

from api.index import app


def _request(method: str, url: str, **kwargs) -> httpx.Response:
    async def _do() -> httpx.Response:
        transport = httpx.ASGITransport(app=app)
        async with httpx.AsyncClient(transport=transport, base_url="http://testserver") as client:
            return await client.request(method, url, **kwargs)

    return asyncio.run(_do())


def test_health_endpoint():
    res = _request("GET", "/api/health")
    assert res.status_code == 200
    body = res.json()
    assert body["status"] == "ok"
    assert body["engine"] == "cryptoshift-ast-hybrid"


def test_samples_and_landing_page():
    samples_res = _request("GET", "/api/samples")
    assert samples_res.status_code == 200
    samples = samples_res.json()
    assert "python" in samples
    assert "pqc_exposure" in samples
    assert len(samples) >= 3

    home_res = _request("GET", "/")
    assert home_res.status_code == 200
    assert "CryptoShift" in home_res.text


def test_scan_endpoint_returns_score_findings_and_cbom():
    payload = {
        "filename": "auth_service.py",
        "code": (
            "import hashlib\n"
            "import oqs\n"
            "def f(x):\n"
            "    h = hashlib.md5(x).hexdigest()\n"
            '    kem = oqs.KeyEncapsulation("ML-KEM-768")\n'
            "    return h, kem\n"
        ),
    }
    res = _request("POST", "/api/scan", json=payload)
    assert res.status_code == 200
    data = res.json()
    assert 0 <= data["score"] < 100
    assert data["grade"] in {"A", "B", "C", "D", "F"}
    assert data["counts_by_severity"]["CRITICAL"] >= 1
    assert data["counts_by_severity"]["HIGH"] >= 1
    assert data["cbom"]["bomFormat"] == "CycloneDX"
    assert len(data["findings"]) >= 2
