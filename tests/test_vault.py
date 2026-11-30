"""Unit tests for policy-driven Matryoshka AEAD Vault SDK."""

from __future__ import annotations

import base64
import json
from pathlib import Path

import pytest

from cryptoshift import Vault, VaultConfigError, VaultTamperError


def _write_policy(path: Path, content: str) -> Path:
    path.write_text(content, encoding="utf-8")
    return path


def test_vault_roundtrip_braided_layers_and_class_api(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    k1 = Vault.generate_master_key()
    k2 = Vault.generate_master_key()
    monkeypatch.setenv("CS_TEST_KEY_V1", k1)
    monkeypatch.setenv("CS_TEST_KEY_V2", k2)

    policy_file = _write_policy(
        tmp_path / "cryptoshift.yaml",
        """
version: 1
active_key_version: "v2"
layers:
  - "aes-256-gcm"
  - "chacha20-poly1305"
keys:
  v1: "env:CS_TEST_KEY_V1"
  v2: "env:CS_TEST_KEY_V2"
""",
    )

    Vault.configure(policy_file)
    token = Vault.protect(b"zero-trust-secret-payload", aad=b"tenant:42")
    assert token.startswith("cs1.")
    recovered = Vault.unprotect(token, aad=b"tenant:42")
    assert recovered == b"zero-trust-secret-payload"

    # Instance-level protect/unprotect must also work independently
    inst_token = Vault.from_yaml(policy_file).protect(b"instance-payload")
    assert Vault.from_yaml(policy_file).unprotect(inst_token) == b"instance-payload"


def test_vault_tamper_detection(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    k1 = Vault.generate_master_key()
    monkeypatch.setenv("CS_TAMPER_KEY", k1)
    policy_file = _write_policy(
        tmp_path / "cryptoshift.yaml",
        """
version: 1
active_key_version: "v1"
layers:
  - "aes-256-gcm"
  - "chacha20-poly1305"
keys:
  v1: "env:CS_TAMPER_KEY"
""",
    )
    vault = Vault.from_yaml(policy_file)
    token = vault.protect("top-secret", aad=b"scope:prod")

    # Wrong AAD must fail AEAD verification
    with pytest.raises(VaultTamperError):
        vault.unprotect(token, aad=b"scope:dev")

    # Modified ciphertext must fail
    raw = token[4:]
    pad = "=" * (-len(raw) % 4)
    env = json.loads(base64.urlsafe_b64decode(raw + pad).decode("utf-8"))
    ct_bytes = bytearray(base64.urlsafe_b64decode(env["ct"] + "=" * (-len(env["ct"]) % 4)))
    ct_bytes[0] ^= 0xFF
    env["ct"] = base64.urlsafe_b64encode(bytes(ct_bytes)).rstrip(b"=").decode("ascii")
    tampered_token = "cs1." + base64.urlsafe_b64encode(
        json.dumps(env, separators=(",", ":")).encode("utf-8")
    ).rstrip(b"=").decode("ascii")

    with pytest.raises(VaultTamperError):
        vault.unprotect(tampered_token, aad=b"scope:prod")

    # Modified layer metadata in header must also fail AAD binding
    env2 = json.loads(base64.urlsafe_b64decode(raw + pad).decode("utf-8"))
    env2["layers"] = list(reversed(env2["layers"]))
    reordered_token = "cs1." + base64.urlsafe_b64encode(
        json.dumps(env2, separators=(",", ":")).encode("utf-8")
    ).rstrip(b"=").decode("ascii")

    with pytest.raises(VaultTamperError):
        vault.unprotect(reordered_token, aad=b"scope:prod")


def test_vault_policy_cipher_and_key_rotation(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    k1 = Vault.generate_master_key()
    k2 = Vault.generate_master_key()
    monkeypatch.setenv("CS_ROT_V1", k1)
    monkeypatch.setenv("CS_ROT_V2", k2)

    policy_path = tmp_path / "cryptoshift.yaml"
    _write_policy(
        policy_path,
        """
version: 1
active_key_version: "v1"
layers:
  - "aes-256-gcm"
keys:
  v1: "env:CS_ROT_V1"
""",
    )
    v1_vault = Vault.from_yaml(policy_path)
    legacy_token = v1_vault.protect(b"migrate-me-smoothly")

    # Rotate policy to v2 + reversed dual-layer Matryoshka braid
    _write_policy(
        policy_path,
        """
version: 1
active_key_version: "v2"
layers:
  - "chacha20-poly1305"
  - "aes-256-gcm"
keys:
  v1: "env:CS_ROT_V1"
  v2: "env:CS_ROT_V2"
""",
    )
    v2_vault = Vault.from_yaml(policy_path)

    # New vault seamlessly decrypts legacy v1 token and can re-encrypt under v2
    assert v2_vault.decrypt(legacy_token) == b"migrate-me-smoothly"
    rotated_token = v2_vault.rotate_token(legacy_token)
    assert v2_vault.decrypt(rotated_token) == b"migrate-me-smoothly"


def test_vault_invalid_policy_raises_config_error(tmp_path: Path):
    bad_policy = _write_policy(
        tmp_path / "bad.yaml",
        """
version: 1
active_key_version: "v1"
layers:
  - "rot13"
keys:
  v1: "not-used"
""",
    )
    with pytest.raises(VaultConfigError):
        Vault.from_yaml(bad_policy)
