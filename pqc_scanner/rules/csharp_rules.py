from __future__ import annotations
from ..models import Category, Rule
from . import register

RULES: list[Rule] = [
    # --- CLASSICAL_NOT_PQ_SAFE: System.Security.Cryptography ---
    Rule(
        id="cs-rsa-create",
        language="csharp",
        pattern=r"\bRSA\.Create\s*\(",
        algorithm="RSA (System.Security.Cryptography)",
        category=Category.CLASSICAL_NOT_PQ_SAFE,
        note="RSA key generation here relies on the difficulty of factoring large numbers, a problem a sufficiently capable quantum computer running Shor's algorithm solves efficiently, so this key would no longer protect anything once that capability exists.",
    ),
    Rule(
        id="cs-dsa-create",
        language="csharp",
        pattern=r"\bDSA\.Create\s*\(",
        algorithm="DSA (System.Security.Cryptography)",
        category=Category.CLASSICAL_NOT_PQ_SAFE,
        note="DSA signatures depend on the discrete logarithm problem, which Shor's algorithm also breaks on a quantum computer, meaning any signature made this way would become forgeable.",
    ),
    Rule(
        id="cs-ecdsa-create",
        language="csharp",
        pattern=r"\bECDsa\.Create\s*\(",
        algorithm="ECDSA (System.Security.Cryptography)",
        category=Category.CLASSICAL_NOT_PQ_SAFE,
        note="Elliptic-curve keys are strong against classical attackers, but the underlying elliptic-curve discrete logarithm problem still falls to Shor's algorithm on a quantum computer, so this key offers no quantum-era protection.",
    ),
    Rule(
        id="cs-ecdiffiehellman-create",
        language="csharp",
        pattern=r"\bECDiffieHellman\.Create\s*\(",
        algorithm="ECDH (System.Security.Cryptography)",
        category=Category.CLASSICAL_NOT_PQ_SAFE,
        note="ECDH key exchange is a strong classical design, but it is still based on elliptic-curve discrete logs, so a quantum computer running Shor's algorithm can derive the shared secret and defeat it.",
    ),
    # --- PQC_READY: .NET 10 native System.Security.Cryptography support ---
    Rule(
        id="cs-dotnet-mlkem",
        language="csharp",
        pattern=r"\bMLKem\.GenerateKey\s*\(",
        algorithm="ML-KEM (System.Security.Cryptography, .NET 10)",
        category=Category.PQC_READY,
        note="The MLKem class is .NET 10's native implementation of ML-KEM (NIST FIPS 203), a post-quantum key encapsulation mechanism with no known efficient quantum attack, so this needs no third-party library.",
    ),
    Rule(
        id="cs-dotnet-mldsa",
        language="csharp",
        pattern=r"\bMLDsa\.GenerateKey\s*\(",
        algorithm="ML-DSA (System.Security.Cryptography, .NET 10)",
        category=Category.PQC_READY,
        note="The MLDsa class is .NET 10's native implementation of ML-DSA (NIST FIPS 204), a post-quantum signature scheme with no known efficient quantum attack, so this needs no third-party library.",
    ),
    # --- PQC_READY: BouncyCastle.NET PQC provider ---
    Rule(
        id="cs-bouncycastle-pqc-namespace",
        language="csharp",
        pattern=r"Org\.BouncyCastle\.Pqc\.[A-Za-z0-9_.]+",
        algorithm="Bouncy Castle PQC provider (ML-KEM/ML-DSA/Kyber/Dilithium)",
        category=Category.PQC_READY,
        note="BouncyCastle.NET's Pqc namespace implements NIST post-quantum algorithms (ML-KEM/Kyber, ML-DSA/Dilithium, and others), so code using it is already relying on cryptography designed to resist quantum attacks.",
    ),
    # --- SYMMETRIC_OK ---
    Rule(
        id="cs-aes-create",
        language="csharp",
        pattern=r"\bAes\.Create\s*\(",
        algorithm="AES (System.Security.Cryptography)",
        category=Category.SYMMETRIC_OK,
        note="AES is a symmetric cipher, and while quantum computers weaken symmetric keys somewhat (via Grover's algorithm), using a reasonably sized key still keeps AES practically secure, so no urgent change is needed here.",
    ),
    # --- HASH_INFO ---
    Rule(
        id="cs-hash-sha256",
        language="csharp",
        pattern=r"\bSHA256\.Create\s*\(",
        algorithm="SHA-256",
        category=Category.HASH_INFO,
        note="SHA-256 is a hash function, not a key-exchange or signature scheme, and Shor's algorithm does not apply to it, so it stays informational here rather than a quantum risk.",
    ),
    Rule(
        id="cs-hash-sha384",
        language="csharp",
        pattern=r"\bSHA384\.Create\s*\(",
        algorithm="SHA-384",
        category=Category.HASH_INFO,
        note="SHA-384 is a hash function, not a key-exchange or signature scheme, and Shor's algorithm does not apply to it, so it stays informational here rather than a quantum risk.",
    ),
    Rule(
        id="cs-hash-sha512",
        language="csharp",
        pattern=r"\bSHA512\.Create\s*\(",
        algorithm="SHA-512",
        category=Category.HASH_INFO,
        note="SHA-512 is a hash function, not a key-exchange or signature scheme, and Shor's algorithm does not apply to it, so it stays informational here rather than a quantum risk.",
    ),
]

register(RULES)
