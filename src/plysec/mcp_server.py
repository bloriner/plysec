"""Zero-dependency Model Context Protocol (MCP) stdio JSON-RPC server for PlySec.

Allows AI coding agents (Claude Code, Cursor, Antigravity, Windsurf, Codex) to audit
code snippets, repositories, HNDL Mosca risks, and blast-radius exposure before writing
or merging cryptographic code.
"""

from __future__ import annotations

import json
import sys
from pathlib import Path
from typing import Any, TextIO

from . import __version__
from .fixer import generate_patch_for_files
from .hndl import evaluate_hndl
from .scanner import scan_path, scan_snippet
from .simulate import simulate_break
from .vault import Vault

MCP_PROTOCOL_VERSION = "2024-11-05"

TOOLS_SPEC: list[dict[str, Any]] = [
    {
        "name": "plysec_scan_code",
        "description": (
            "Audit a source code or configuration snippet for broken cryptography (MD5, SHA-1, DES, RSA-1024), "
            "standalone un-hybridized PQC calls (ML-KEM/Kyber without X25519), HNDL Mosca risks, and agility debt. "
            "Returns Crypto-Agility Score (0-100), findings, HNDL verdict, and safe auto-fix unified diff."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "code": {"type": "string", "description": "Source code or config text to audit."},
                "filename": {"type": "string", "description": "Filename with extension (e.g. auth.py, config.yaml)."},
                "quantum_horizon_years": {"type": "number", "description": "Mosca quantum horizon Z in years (default 4)."},
            },
            "required": ["code"],
        },
    },
    {
        "name": "plysec_scan_path",
        "description": "Recursively scan a local project directory or file for cryptographic exposures, HNDL risks, and agility debt.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "path": {"type": "string", "description": "Absolute or relative path to audit."},
                "quantum_horizon_years": {"type": "number", "description": "Mosca quantum horizon Z in years (default 4)."},
            },
            "required": ["path"],
        },
    },
    {
        "name": "plysec_simulate_break",
        "description": "Simulate blast radius (% of files exposed) if an algorithm (e.g. ML-KEM, RSA-2048, ECDSA, MD5) breaks today.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "code": {"type": "string", "description": "Optional snippet to audit (provide either code or path)."},
                "filename": {"type": "string", "description": "Snippet filename when auditing code."},
                "path": {"type": "string", "description": "Optional local directory/file path to audit."},
                "break_algo": {"type": "string", "description": "Algorithm name to break (e.g. ML-KEM, RSA-2048, MD5)."},
            },
            "required": ["break_algo"],
        },
    },
    {
        "name": "plysec_generate_vault_policy",
        "description": "Generate a starter plysec.yaml policy for braided AES-256-GCM + ChaCha20-Poly1305 Vault usage.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "active_key_version": {"type": "string", "description": "Key version label (default v1)."},
            },
        },
    },
]


def _tool_result(payload: Any, *, is_error: bool = False) -> dict[str, Any]:
    text = payload if isinstance(payload, str) else json.dumps(payload, indent=2)
    return {
        "content": [{"type": "text", "text": text}],
        "isError": is_error,
    }


def _call_tool(name: str, arguments: dict[str, Any]) -> dict[str, Any]:
    if name == "plysec_scan_code":
        code = str(arguments.get("code") or "")
        filename = Path(str(arguments.get("filename") or "snippet.py")).name or "snippet.py"
        horizon = float(arguments.get("quantum_horizon_years", 4.0))
        report = scan_snippet(code, filename=filename)
        hndl = evaluate_hndl(report, quantum_horizon_years=horizon, source_map={filename: code})
        patch = generate_patch_for_files({filename: code}, report.findings)
        patch.pop("updated_files", None)
        return _tool_result(
            {
                **report.to_dict(),
                "hndl": hndl,
                "auto_fix": patch,
            }
        )

    if name == "plysec_scan_path":
        target = Path(str(arguments.get("path") or "."))
        if not target.exists():
            return _tool_result(f"Path does not exist: {target}", is_error=True)
        horizon = float(arguments.get("quantum_horizon_years", 4.0))
        report = scan_path(target)
        hndl = evaluate_hndl(report, quantum_horizon_years=horizon)
        return _tool_result({**report.to_dict(), "hndl": hndl})

    if name == "plysec_simulate_break":
        algo = str(arguments.get("break_algo") or "").strip()
        if not algo:
            return _tool_result("break_algo is required.", is_error=True)
        if arguments.get("code"):
            filename = Path(str(arguments.get("filename") or "snippet.py")).name or "snippet.py"
            report = scan_snippet(str(arguments["code"]), filename=filename)
        else:
            target = Path(str(arguments.get("path") or "."))
            if not target.exists():
                return _tool_result(f"Path does not exist: {target}", is_error=True)
            report = scan_path(target)
        return _tool_result(simulate_break(report, algo))

    if name == "plysec_generate_vault_policy":
        kv = str(arguments.get("active_key_version") or "v1").strip() or "v1"
        env_var = f"PLYSEC_MASTER_KEY_{kv.upper()}"
        yaml_text = (
            "version: 1\n"
            f'active_key_version: "{kv}"\n'
            "layers:\n"
            '  - "aes-256-gcm"\n'
            '  - "chacha20-poly1305"\n'
            "keys:\n"
            f'  {kv}: "env:{env_var}"\n'
        )
        return _tool_result(
            {
                "plysec_yaml": yaml_text,
                "env_var": env_var,
                "sample_key_preview_cmd": "plysec keygen",
                "sample_python": (
                    "from plysec import Vault\n"
                    'vault = Vault.from_yaml("plysec.yaml")\n'
                    'token = vault.protect(b"sensitive payload")\n'
                    "plaintext = vault.unprotect(token)\n"
                ),
                "generated_key": Vault.generate_master_key(),
            }
        )

    return _tool_result(f"Unknown tool: {name}", is_error=True)


def handle_mcp_message(msg: dict[str, Any]) -> dict[str, Any] | None:
    """Process one JSON-RPC 2.0 MCP message and return response dict (or None for notifications)."""
    req_id = msg.get("id")
    method = msg.get("method", "")
    params = msg.get("params") or {}

    # Notifications (no id) require no response
    if req_id is None and method.startswith("notifications/"):
        return None

    if method == "initialize":
        return {
            "jsonrpc": "2.0",
            "id": req_id,
            "result": {
                "protocolVersion": MCP_PROTOCOL_VERSION,
                "capabilities": {"tools": {}},
                "serverInfo": {"name": "plysec-mcp", "version": __version__},
            },
        }

    if method == "ping":
        return {"jsonrpc": "2.0", "id": req_id, "result": {}}

    if method == "tools/list":
        return {"jsonrpc": "2.0", "id": req_id, "result": {"tools": TOOLS_SPEC}}

    if method == "tools/call":
        tool_name = str(params.get("name") or "")
        arguments = params.get("arguments") or {}
        return {"jsonrpc": "2.0", "id": req_id, "result": _call_tool(tool_name, arguments)}

    if req_id is None:
        return None

    return {
        "jsonrpc": "2.0",
        "id": req_id,
        "error": {"code": -32601, "message": f"Method not found: {method}"},
    }


def serve_stdio(stdin: TextIO | None = None, stdout: TextIO | None = None) -> None:
    """Run blocking line-delimited JSON-RPC loop over stdio."""
    inp = stdin or sys.stdin
    out = stdout or sys.stdout
    for raw_line in inp:
        line = raw_line.strip()
        if not line:
            continue
        try:
            msg = json.loads(line)
        except json.JSONDecodeError:
            err = {
                "jsonrpc": "2.0",
                "id": None,
                "error": {"code": -32700, "message": "Parse error"},
            }
            out.write(json.dumps(err) + "\n")
            out.flush()
            continue

        resp = handle_mcp_message(msg)
        if resp is not None:
            out.write(json.dumps(resp) + "\n")
            out.flush()
