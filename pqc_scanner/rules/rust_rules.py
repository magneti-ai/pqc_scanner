from __future__ import annotations
from ..models import Category, Rule
from . import register

RULES: list[Rule] = [
    Rule(
        id="rust-rsa-crate",
        language="rust",
        pattern=r'\brsa::|^\s*rsa\s*=\s*"[^"]*"',
        algorithm="RSA (rsa crate)",
        category=Category.CLASSICAL_NOT_PQ_SAFE,
        note="The rsa crate implements RSA, whose security depends on factoring being hard, but a quantum computer running Shor's algorithm factors these keys efficiently, breaking confidentiality and signatures alike.",
    ),
    Rule(
        id="rust-ecdsa-crates",
        language="rust",
        pattern=r'\b(p256|p384|k256)::|^\s*(p256|p384|k256)\s*=\s*"[^"]*"',
        algorithm="ECDSA (p256/p384/k256)",
        category=Category.CLASSICAL_NOT_PQ_SAFE,
        note="These curve crates implement ECDSA, which is strong classically but reduces to an elliptic-curve discrete-log problem that Shor's algorithm solves on a quantum computer, so keys from them do not survive the PQC transition.",
    ),
    Rule(
        id="rust-dalek-crates",
        language="rust",
        pattern=r'\b(x25519_dalek|ed25519_dalek)::|^\s*(x25519-dalek|ed25519-dalek)\s*=\s*"[^"]*"',
        algorithm="X25519/Ed25519 (dalek)",
        category=Category.CLASSICAL_NOT_PQ_SAFE,
        note="x25519-dalek and ed25519-dalek are modern, well-regarded elliptic-curve implementations, but their underlying math is still broken by Shor's algorithm on a quantum computer, so they remain quantum-vulnerable despite their classical reputation.",
    ),
    Rule(
        id="rust-openssl-rsa",
        language="rust",
        pattern=r"openssl::rsa::Rsa",
        algorithm="RSA (openssl crate)",
        category=Category.CLASSICAL_NOT_PQ_SAFE,
        note="Generating RSA keys through the openssl crate is still RSA underneath, and a quantum computer running Shor's algorithm factors RSA keys efficiently, exposing anything protected by them.",
    ),
    Rule(
        id="rust-openssl-ec",
        language="rust",
        pattern=r"openssl::ec::EcKey",
        algorithm="EC (openssl crate)",
        category=Category.CLASSICAL_NOT_PQ_SAFE,
        note="Elliptic-curve keys generated via the openssl crate rely on the elliptic-curve discrete-log problem, which Shor's algorithm solves on a quantum computer, so this key material is not quantum-safe.",
    ),
    Rule(
        id="rust-pqcrypto-kyber",
        language="rust",
        pattern=r'\bpqcrypto_kyber::|^\s*pqcrypto-kyber\s*=\s*"[^"]*"',
        algorithm="Kyber (pqcrypto-kyber)",
        category=Category.PQC_READY,
        note="pqcrypto-kyber implements the NIST-standardized Kyber lattice-based key encapsulation scheme, which has no known efficient quantum attack, making it a genuinely future-proof choice.",
    ),
    Rule(
        id="rust-pqcrypto-dilithium",
        language="rust",
        pattern=r'\bpqcrypto_dilithium::|^\s*pqcrypto-dilithium\s*=\s*"[^"]*"',
        algorithm="Dilithium (pqcrypto-dilithium)",
        category=Category.PQC_READY,
        note="pqcrypto-dilithium implements the NIST-standardized Dilithium lattice-based signature scheme, so signatures produced this way are expected to remain secure even against an attacker with a quantum computer.",
    ),
    Rule(
        id="rust-oqs-crate",
        language="rust",
        pattern=r'\boqs::|^\s*oqs\s*=\s*"[^"]*"',
        algorithm="oqs",
        category=Category.PQC_READY,
        note="The oqs crate wraps liboqs's collection of NIST post-quantum candidate algorithms, so relying on it signals this code is already using quantum-resistant cryptography.",
    ),
    Rule(
        id="rust-symmetric-crates",
        language="rust",
        pattern=r'\b(aes_gcm|chacha20poly1305)::|^\s*(aes-gcm|chacha20poly1305)\s*=\s*"[^"]*"',
        algorithm="AES-GCM/ChaCha20-Poly1305",
        category=Category.SYMMETRIC_OK,
        note="AES-GCM and ChaCha20-Poly1305 are symmetric authenticated ciphers, and symmetric cryptography only loses about half its key strength to quantum attacks via Grover's algorithm, so these remain secure choices post-quantum.",
    ),
    Rule(
        id="rust-hash-crates",
        language="rust",
        pattern=r'\b(sha2|sha3)::|\bSha3?_?(256|512)\b|^\s*(sha2|sha3)\s*=\s*"[^"]*"',
        algorithm="SHA-2/SHA-3 (sha2/sha3 crates)",
        category=Category.HASH_INFO,
        note="Hash functions like SHA-256 and SHA-3 only face a modest quantum speedup via Grover's algorithm rather than a full break, so this is informational rather than an urgent quantum-safety concern.",
    ),
]
register(RULES)
