"""Mock vulnerable authentication microservice for CryptoShift audit demos."""

import hashlib
import oqs
from cryptography.hazmat.primitives.asymmetric import rsa


LEGACY_JWT_SECRET = "dev-hardcoded-jwt-secret-994812"
MOCK_SIGNING_PEM = """
-----BEGIN RSA PRIVATE KEY-----
DEMO_FIXTURE_ONLY_NOT_A_REAL_PRIVATE_KEY
-----END RSA PRIVATE KEY-----
"""


def fingerprint_session(session_id: str) -> str:
    # CRITICAL: MD5 broken hash primitive
    return hashlib.md5(session_id.encode("utf-8")).hexdigest()


def provision_signing_key():
    # HIGH: Hardcoded RSA-2048 without rotation or PQC hybrid abstraction
    return rsa.generate_private_key(public_exponent=65537, key_size=2048)


def establish_pqc_channel(peer_public_key: bytes):
    # HIGH (PQC Single-Point-of-Failure): Standalone ML-KEM-768 without X25519 hybrid fallback
    kem = oqs.KeyEncapsulation("ML-KEM-768")
    ciphertext, shared_secret = kem.encap_secret(peer_public_key)
    return ciphertext, shared_secret
