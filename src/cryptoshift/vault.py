"""Policy-driven 'Matryoshka' Crypto-Agility Vault SDK.

Strictly composes vetted `pyca/cryptography` AEAD primitives (AES-256-GCM and
ChaCha20-Poly1305) with independent HKDF-SHA256 derived subkeys per layer and
authenticated versioned envelope headers. Never implements custom crypto math.
"""

from __future__ import annotations

import base64
import json
import os
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import yaml
from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM, ChaCha20Poly1305
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

ENVELOPE_PREFIX = "cs1."
ENVELOPE_MAGIC = b"CSVAULT1"
SUPPORTED_LAYERS = ("aes-256-gcm", "chacha20-poly1305")


class VaultError(Exception):
    """Base exception for Vault policy and cryptographic failures."""


class VaultConfigError(VaultError):
    """Raised when cryptoshift.yaml policy or key material is invalid."""


class VaultTamperError(VaultError):
    """Raised when ciphertext, header, or AAD fails AEAD verification."""


def _b64u_encode(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


def _b64u_decode(encoded: str) -> bytes:
    padding = "=" * (-len(encoded) % 4)
    try:
        return base64.urlsafe_b64decode((encoded + padding).encode("ascii"))
    except Exception as exc:
        raise VaultTamperError("Malformed base64url envelope payload.") from exc


def _parse_key_material(spec: str, key_version: str) -> bytes:
    """Resolve a 32-byte master key from `env:VAR`, `b64:...`, or base64url string."""
    if not isinstance(spec, str) or not spec.strip():
        raise VaultConfigError(f"Empty key specification for version '{key_version}'.")

    raw_value = spec.strip()
    if raw_value.startswith("env:"):
        env_name = raw_value[4:].strip()
        env_val = os.environ.get(env_name)
        if not env_val:
            raise VaultConfigError(
                f"Environment variable '{env_name}' for key version '{key_version}' is not set."
            )
        raw_value = env_val.strip()
    elif raw_value.startswith("b64:"):
        raw_value = raw_value[4:].strip()

    try:
        key_bytes = _b64u_decode(raw_value)
    except VaultTamperError as exc:
        raise VaultConfigError(
            f"Key material for '{key_version}' must be URL-safe base64 encoded."
        ) from exc

    if len(key_bytes) != 32:
        raise VaultConfigError(
            f"Master key for '{key_version}' must decode to 32 bytes (256 bits), got {len(key_bytes)}."
        )
    return key_bytes


@dataclass(slots=True)
class VaultPolicy:
    """Declarative policy loaded from `cryptoshift.yaml`."""

    version: int = 1
    active_key_version: str = "v1"
    layers: list[str] = field(default_factory=lambda: ["aes-256-gcm", "chacha20-poly1305"])
    keys: dict[str, str] = field(default_factory=dict)

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> "VaultPolicy":
        """Validate and build a VaultPolicy from a parsed YAML/dict mapping."""
        if not isinstance(data, dict):
            raise VaultConfigError("Policy configuration must be a mapping.")

        version = int(data.get("version", 1))
        active_kv = str(data.get("active_key_version", "")).strip()
        layers = data.get("layers") or ["aes-256-gcm", "chacha20-poly1305"]
        keys = data.get("keys") or {}

        if not active_kv:
            raise VaultConfigError("'active_key_version' is required in policy.")
        if not isinstance(layers, list) or not layers:
            raise VaultConfigError("'layers' must be a non-empty list of AEAD ciphers.")

        normalized_layers = [str(layer).strip().lower() for layer in layers]
        for layer in normalized_layers:
            if layer not in SUPPORTED_LAYERS:
                raise VaultConfigError(
                    f"Unsupported cipher layer '{layer}'. Supported: {', '.join(SUPPORTED_LAYERS)}."
                )

        if not isinstance(keys, dict) or active_kv not in keys:
            raise VaultConfigError(
                f"Active key version '{active_kv}' must exist under 'keys'."
            )

        return cls(
            version=version,
            active_key_version=active_kv,
            layers=normalized_layers,
            keys={str(k): str(v) for k, v in keys.items()},
        )

    @classmethod
    def from_yaml(cls, path: str | Path) -> "VaultPolicy":
        """Load and validate a VaultPolicy from a YAML file."""
        policy_path = Path(path)
        if not policy_path.is_file():
            raise VaultConfigError(f"Policy file not found: {policy_path}")
        try:
            loaded = yaml.safe_load(policy_path.read_text(encoding="utf-8"))
        except yaml.YAMLError as exc:
            raise VaultConfigError(f"Invalid YAML in {policy_path}: {exc}") from exc
        return cls.from_dict(loaded)


class _DualMethod:
    """Descriptor allowing protect/unprotect calls on both Vault class and instances."""

    def __init__(self, func: Any) -> None:
        self.func = func

    def __get__(self, instance: "Vault | None", owner: type["Vault"]) -> Any:
        target = instance if instance is not None else owner._get_default()
        return self.func.__get__(target, type(target))


class Vault:
    """Policy-driven braided AEAD Vault ('Matryoshka' envelope encryption)."""

    _default_instance: Vault | None = None

    def __init__(self, policy: VaultPolicy) -> None:
        self.policy = policy
        self._resolved_keys: dict[str, bytes] = {
            kv: _parse_key_material(spec, kv) for kv, spec in policy.keys.items()
        }

    @classmethod
    def generate_master_key(cls) -> str:
        """Generate a cryptographically random 256-bit master key (base64url)."""
        return _b64u_encode(os.urandom(32))

    @classmethod
    def from_yaml(cls, path: str | Path) -> "Vault":
        """Instantiate a Vault from a `cryptoshift.yaml` file."""
        return cls(VaultPolicy.from_yaml(path))

    @classmethod
    def configure(cls, path: str | Path | VaultPolicy) -> "Vault":
        """Configure the global default Vault for class-level protect/unprotect calls."""
        if isinstance(path, VaultPolicy):
            instance = cls(path)
        else:
            instance = cls.from_yaml(path)
        cls._default_instance = instance
        return instance

    @classmethod
    def _get_default(cls) -> "Vault":
        if cls._default_instance is None:
            default_path = Path("cryptoshift.yaml")
            if default_path.is_file():
                cls._default_instance = cls.from_yaml(default_path)
            else:
                raise VaultConfigError(
                    "Vault is not configured. Call Vault.configure('cryptoshift.yaml') "
                    "or instantiate Vault.from_yaml(...)."
                )
        return cls._default_instance

    def _derive_layer_key(
        self,
        master_key: bytes,
        key_version: str,
        layer_index: int,
        layer_name: str,
    ) -> bytes:
        hkdf = HKDF(
            algorithm=hashes.SHA256(),
            length=32,
            salt=None,
            info=f"cryptoshift:v1:{key_version}:layer:{layer_index}:{layer_name}".encode("utf-8"),
        )
        return hkdf.derive(master_key)

    @staticmethod
    def _aead_for(layer_name: str, subkey: bytes) -> AESGCM | ChaCha20Poly1305:
        if layer_name == "aes-256-gcm":
            return AESGCM(subkey)
        if layer_name == "chacha20-poly1305":
            return ChaCha20Poly1305(subkey)
        raise VaultConfigError(f"Unsupported cipher layer: {layer_name}")

    @staticmethod
    def _build_layer_aad(
        key_version: str,
        layers: list[str],
        layer_index: int,
        layer_name: str,
        user_aad: bytes | None,
    ) -> bytes:
        pipeline = ",".join(layers).encode("utf-8")
        prefix = (
            ENVELOPE_MAGIC
            + b"|"
            + key_version.encode("utf-8")
            + b"|"
            + pipeline
            + b"|"
            + str(layer_index).encode("ascii")
            + b"|"
            + layer_name.encode("utf-8")
        )
        if user_aad:
            return prefix + b"|" + user_aad
        return prefix

    def encrypt(self, data: bytes | str, aad: bytes | None = None) -> str:
        """Encrypt plaintext through all configured AEAD layers (inner-to-outer)."""
        plaintext = data.encode("utf-8") if isinstance(data, str) else bytes(data)
        key_version = self.policy.active_key_version
        master_key = self._resolved_keys[key_version]
        layers = list(self.policy.layers)

        payload = plaintext
        nonces: list[str] = []

        for idx, layer_name in enumerate(layers):
            subkey = self._derive_layer_key(master_key, key_version, idx, layer_name)
            aead = self._aead_for(layer_name, subkey)
            nonce = os.urandom(12)
            layer_aad = self._build_layer_aad(key_version, layers, idx, layer_name, aad)
            payload = aead.encrypt(nonce, payload, layer_aad)
            nonces.append(_b64u_encode(nonce))

        envelope = {
            "v": 1,
            "kv": key_version,
            "layers": layers,
            "nonces": nonces,
            "ct": _b64u_encode(payload),
        }
        raw_json = json.dumps(envelope, separators=(",", ":"), sort_keys=True).encode("utf-8")
        return ENVELOPE_PREFIX + _b64u_encode(raw_json)

    def decrypt(self, token: str, aad: bytes | None = None) -> bytes:
        """Verify and peel all AEAD layers (outer-to-inner) using envelope metadata."""
        if not isinstance(token, str) or not token.startswith(ENVELOPE_PREFIX):
            raise VaultTamperError("Invalid CryptoShift Vault token prefix.")

        raw_json = _b64u_decode(token[len(ENVELOPE_PREFIX):])
        try:
            envelope = json.loads(raw_json.decode("utf-8"))
        except Exception as exc:
            raise VaultTamperError("Corrupted Vault envelope JSON.") from exc

        if not isinstance(envelope, dict) or envelope.get("v") != 1:
            raise VaultTamperError("Unsupported Vault envelope version.")

        key_version = str(envelope.get("kv", ""))
        layers = envelope.get("layers")
        nonces_b64 = envelope.get("nonces")
        ct_b64 = envelope.get("ct")

        if (
            not key_version
            or not isinstance(layers, list)
            or not isinstance(nonces_b64, list)
            or len(layers) == 0
            or len(layers) != len(nonces_b64)
            or not isinstance(ct_b64, str)
        ):
            raise VaultTamperError("Malformed Vault envelope structure.")

        if key_version not in self._resolved_keys:
            raise VaultConfigError(
                f"Token was encrypted with key version '{key_version}', which is not present in policy."
            )

        for layer_name in layers:
            if layer_name not in SUPPORTED_LAYERS:
                raise VaultTamperError(f"Unsupported layer '{layer_name}' in envelope.")

        master_key = self._resolved_keys[key_version]
        payload = _b64u_decode(ct_b64)

        for idx in range(len(layers) - 1, -1, -1):
            layer_name = layers[idx]
            nonce = _b64u_decode(nonces_b64[idx])
            if len(nonce) != 12:
                raise VaultTamperError("Invalid AEAD nonce length in envelope.")
            subkey = self._derive_layer_key(master_key, key_version, idx, layer_name)
            aead = self._aead_for(layer_name, subkey)
            layer_aad = self._build_layer_aad(key_version, layers, idx, layer_name, aad)
            try:
                payload = aead.decrypt(nonce, payload, layer_aad)
            except InvalidTag as exc:
                raise VaultTamperError(
                    f"AEAD authentication failed at layer {idx} ({layer_name})."
                ) from exc

        return payload

    def rotate_token(self, token: str, aad: bytes | None = None) -> str:
        """Re-encrypt an older token under the current active key version and layer order."""
        plaintext = self.decrypt(token, aad=aad)
        return self.encrypt(plaintext, aad=aad)

    protect = _DualMethod(encrypt)
    unprotect = _DualMethod(decrypt)
