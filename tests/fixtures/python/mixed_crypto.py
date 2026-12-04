"""Sample service touching several crypto primitives, used to exercise the
Python detection rules: RSA keygen, AES usage, a PQC liboqs call, and a
SHA-256 hash."""
from __future__ import annotations

import hashlib

import oqs
from Crypto.Cipher import AES
from cryptography.hazmat.primitives.asymmetric import rsa


def generate_server_identity_key():
    """Classical RSA keypair still used for the legacy TLS endpoint."""
    private_key = rsa.generate_private_key(
        public_exponent=65537,
        key_size=2048,
    )
    return private_key


def encrypt_session_payload(key: bytes, nonce: bytes, plaintext: bytes) -> bytes:
    """AES-GCM remains fine against quantum attackers in practice."""
    cipher = AES.new(key, AES.MODE_GCM, nonce=nonce)
    ciphertext, tag = cipher.encrypt_and_digest(plaintext)
    return ciphertext + tag


def negotiate_pq_handshake():
    """Kyber key encapsulation for the new quantum-safe handshake path."""
    kem = oqs.KeyEncapsulation("Kyber768")
    public_key = kem.generate_keypair()
    return kem, public_key


def fingerprint_artifact(data: bytes) -> str:
    """Content-addressed hash for build artifacts, not security sensitive."""
    return hashlib.sha256(data).hexdigest()


if __name__ == "__main__":
    key = generate_server_identity_key()
    digest = fingerprint_artifact(b"hello world")
    print(digest)
