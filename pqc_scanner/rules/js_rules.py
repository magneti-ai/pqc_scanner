from __future__ import annotations
from ..models import Category, Rule
from . import register

RULES: list[Rule] = [
    # --- CLASSICAL_NOT_PQ_SAFE: Node's built-in crypto module ---
    Rule(
        id="js-crypto-generatekeypair-rsa",
        language="js",
        pattern=r"\bgenerateKeyPair(?:Sync)?\s*\(\s*['\"]rsa['\"]",
        algorithm="RSA (node:crypto)",
        category=Category.CLASSICAL_NOT_PQ_SAFE,
        note="RSA key generation here relies on the difficulty of factoring large numbers, a problem a sufficiently capable quantum computer running Shor's algorithm solves efficiently, so this key would no longer protect anything once that capability exists.",
    ),
    Rule(
        id="js-crypto-generatekeypair-dsa",
        language="js",
        pattern=r"\bgenerateKeyPair(?:Sync)?\s*\(\s*['\"]dsa['\"]",
        algorithm="DSA (node:crypto)",
        category=Category.CLASSICAL_NOT_PQ_SAFE,
        note="DSA signatures depend on the discrete logarithm problem, which Shor's algorithm also breaks on a quantum computer, meaning any signature made this way would become forgeable.",
    ),
    Rule(
        id="js-crypto-generatekeypair-ec",
        language="js",
        pattern=r"\bgenerateKeyPair(?:Sync)?\s*\(\s*['\"]ec['\"]",
        algorithm="ECDSA/ECDH (node:crypto)",
        category=Category.CLASSICAL_NOT_PQ_SAFE,
        note="Elliptic-curve keys are strong against classical attackers, but the underlying elliptic-curve discrete logarithm problem still falls to Shor's algorithm on a quantum computer, so this key offers no quantum-era protection.",
    ),
    Rule(
        id="js-crypto-generatekeypair-dh",
        language="js",
        pattern=r"\bgenerateKeyPair(?:Sync)?\s*\(\s*['\"]dh['\"]",
        algorithm="Diffie-Hellman (node:crypto)",
        category=Category.CLASSICAL_NOT_PQ_SAFE,
        note="Plain Diffie-Hellman key exchange relies on the discrete logarithm problem, which a quantum computer running Shor's algorithm can solve, letting an attacker recover the shared secret.",
    ),
    Rule(
        id="js-crypto-generatekeypair-ed25519",
        language="js",
        pattern=r"\bgenerateKeyPair(?:Sync)?\s*\(\s*['\"]ed25519['\"]",
        algorithm="Ed25519 (node:crypto)",
        category=Category.CLASSICAL_NOT_PQ_SAFE,
        note="Ed25519 is a well-regarded, fast signature scheme against today's classical attackers, but it is still built on elliptic-curve math that Shor's algorithm breaks on a quantum computer, so it needs a PQC replacement eventually too.",
    ),
    Rule(
        id="js-crypto-generatekeypair-x25519",
        language="js",
        pattern=r"\bgenerateKeyPair(?:Sync)?\s*\(\s*['\"]x25519['\"]",
        algorithm="X25519 (node:crypto)",
        category=Category.CLASSICAL_NOT_PQ_SAFE,
        note="X25519 is a modern, widely trusted key-exchange curve against classical attacks, but like all elliptic-curve schemes it is solvable by Shor's algorithm on a quantum computer, so the shared secret it derives would not stay safe.",
    ),
    Rule(
        id="js-elliptic-package",
        language="js",
        pattern=r"require\s*\(\s*['\"]elliptic['\"]\s*\)|from\s+['\"]elliptic['\"]",
        algorithm="ECDSA (elliptic npm package)",
        category=Category.CLASSICAL_NOT_PQ_SAFE,
        note="The elliptic package implements ECDSA, and while elliptic curves are strong against classical attackers, they are solvable by Shor's algorithm on a quantum computer, so signatures made this way would eventually become forgeable.",
    ),
    Rule(
        id="js-node-forge-rsa",
        language="js",
        pattern=r"forge\.pki\.rsa\.generateKeyPair\s*\(",
        algorithm="RSA (node-forge)",
        category=Category.CLASSICAL_NOT_PQ_SAFE,
        note="RSA key generation here relies on the difficulty of factoring large numbers, a problem a sufficiently capable quantum computer running Shor's algorithm solves efficiently, so this key would no longer protect anything once that capability exists.",
    ),
    # --- PQC_READY ---
    Rule(
        id="js-crystals-kyber-package",
        language="js",
        pattern=r"require\s*\(\s*['\"]crystals-kyber['\"]\s*\)|from\s+['\"]crystals-kyber['\"]",
        algorithm="Kyber (crystals-kyber)",
        category=Category.PQC_READY,
        note="This code uses the crystals-kyber package, an implementation of the post-quantum Kyber key encapsulation mechanism, so it is already using cryptography expected to resist attacks from a quantum computer.",
    ),
    Rule(
        id="js-pqc-kyber-package",
        language="js",
        pattern=r"require\s*\(\s*['\"]pqc-kyber['\"]\s*\)|from\s+['\"]pqc-kyber['\"]",
        algorithm="Kyber (pqc-kyber)",
        category=Category.PQC_READY,
        note="This code uses the pqc-kyber package, an implementation of the post-quantum Kyber key encapsulation mechanism, so it is already using cryptography expected to resist attacks from a quantum computer.",
    ),
    Rule(
        id="js-liboqs-node-package",
        language="js",
        pattern=r"require\s*\(\s*['\"]liboqs-node['\"]\s*\)|from\s+['\"]liboqs-node['\"]",
        algorithm="liboqs-node usage",
        category=Category.PQC_READY,
        note="This code uses liboqs-node, bindings to the post-quantum liboqs library, putting it ahead of the curve on quantum-resistant cryptography.",
    ),
    Rule(
        id="js-noble-post-quantum-package",
        language="js",
        pattern=r"require\s*\(\s*['\"]@noble/post-quantum(?:/[\w.\-]*)?['\"]\s*\)|from\s+['\"]@noble/post-quantum(?:/[\w.\-]*)?['\"]|[\"']@noble/post-quantum[\"']\s*:",
        algorithm="ML-KEM/ML-DSA (@noble/post-quantum)",
        category=Category.PQC_READY,
        note="This depends on @noble/post-quantum, a from-scratch implementation of ML-KEM, ML-DSA, and SLH-DSA, so it is already using cryptography expected to resist attacks from a quantum computer.",
    ),
    # --- SYMMETRIC_OK ---
    Rule(
        id="js-crypto-aes-cipher",
        language="js",
        pattern=r"\bcreate(?:Cipheriv|Decipheriv)\s*\(\s*['\"]aes-",
        algorithm="AES",
        category=Category.SYMMETRIC_OK,
        note="AES is a symmetric cipher, and while quantum computers weaken symmetric keys somewhat (via Grover's algorithm), using a reasonably sized key still keeps AES practically secure, so no urgent change is needed here.",
    ),
    # --- HASH_INFO ---
    Rule(
        id="js-hash-sha256",
        language="js",
        pattern=r"\bcreateHash\s*\(\s*['\"]sha256['\"]",
        algorithm="SHA-256",
        category=Category.HASH_INFO,
        note="SHA-256 is a hash function, not a key-exchange or signature scheme, and Shor's algorithm does not apply to it, so it stays informational here rather than a quantum risk.",
    ),
    Rule(
        id="js-hash-sha3-256",
        language="js",
        pattern=r"\bcreateHash\s*\(\s*['\"]sha3-256['\"]",
        algorithm="SHA3-256",
        category=Category.HASH_INFO,
        note="SHA3-256 is a hash function, not a key-exchange or signature scheme, and Shor's algorithm does not apply to it, so it stays informational here rather than a quantum risk.",
    ),
    Rule(
        id="js-hash-sha512",
        language="js",
        pattern=r"\bcreateHash\s*\(\s*['\"]sha512['\"]",
        algorithm="SHA-512",
        category=Category.HASH_INFO,
        note="SHA-512 is a hash function, not a key-exchange or signature scheme, and Shor's algorithm does not apply to it, so it stays informational here rather than a quantum risk.",
    ),
]

register(RULES)
