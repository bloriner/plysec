"""Mock payment worker demonstrating scattered crypto imports and legacy primitives."""

import hashlib
from cryptography.hazmat.primitives.ciphers import algorithms
from cryptography.hazmat.primitives.asymmetric import ec, rsa


def legacy_checksum(payload: bytes) -> str:
    # CRITICAL: SHA-1 deprecated digest
    return hashlib.sha1(payload).hexdigest()


def legacy_card_cipher(key: bytes):
    # CRITICAL: TripleDES deprecated symmetric cipher
    return algorithms.TripleDES(key)


def generate_legacy_merchant_key():
    # CRITICAL: RSA-1024 insecure key size
    return rsa.generate_private_key(public_exponent=65537, key_size=1024)


def generate_static_ecdsa():
    # HIGH: Static ECDSA without policy wrapper
    return ec.generate_private_key(ec.SECP256R1())
