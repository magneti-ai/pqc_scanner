from __future__ import annotations
from ..models import Category, Rule
from . import register

RULES: list[Rule] = [
    Rule(
        id="java-rsa-keygen",
        language="java",
        pattern=r'KeyPairGenerator\.getInstance\(\s*"RSA"',
        algorithm="RSA",
        category=Category.CLASSICAL_NOT_PQ_SAFE,
        note="RSA key generation depends on factoring being hard, but a quantum computer running Shor's algorithm factors RSA keys efficiently, so any RSA keys generated here become breakable once that hardware exists.",
    ),
    Rule(
        id="java-dsa-keygen",
        language="java",
        pattern=r'KeyPairGenerator\.getInstance\(\s*"DSA"',
        algorithm="DSA",
        category=Category.CLASSICAL_NOT_PQ_SAFE,
        note="DSA relies on the discrete logarithm problem, which Shor's algorithm on a quantum computer solves just as readily as factoring, making DSA keys quantum-vulnerable.",
    ),
    Rule(
        id="java-ec-keygen",
        language="java",
        pattern=r'KeyPairGenerator\.getInstance\(\s*"EC"',
        algorithm="EC (ECDSA/ECDH)",
        category=Category.CLASSICAL_NOT_PQ_SAFE,
        note="Elliptic-curve keys are secure against classical attackers but their security reduces to an elliptic-curve discrete-log problem that Shor's algorithm solves on a quantum computer, so EC keys do not carry forward into a post-quantum world.",
    ),
    Rule(
        id="java-dh-keyagreement",
        language="java",
        pattern=r'KeyAgreement\.getInstance\(\s*"DH"',
        algorithm="Diffie-Hellman",
        category=Category.CLASSICAL_NOT_PQ_SAFE,
        note="Classic Diffie-Hellman key exchange relies on the discrete logarithm problem, which a quantum computer running Shor's algorithm breaks, exposing any session keys negotiated this way to future decryption.",
    ),
    Rule(
        id="java-ecdh-keyagreement",
        language="java",
        pattern=r'KeyAgreement\.getInstance\(\s*"ECDH"',
        algorithm="ECDH",
        category=Category.CLASSICAL_NOT_PQ_SAFE,
        note="ECDH key exchange is a strong classical design, but it is still based on elliptic-curve discrete logs, so a quantum computer running Shor's algorithm can derive the shared secret and defeat it.",
    ),
    Rule(
        id="java-ecdsa-signature",
        language="java",
        pattern=r'Signature\.getInstance\(\s*"SHA(?:1|224|256|384|512)withECDSA"',
        algorithm="ECDSA signature",
        category=Category.CLASSICAL_NOT_PQ_SAFE,
        note="An ECDSA signature is only as strong as the elliptic-curve problem behind it, and Shor's algorithm on a quantum computer solves that problem, so every signature produced this way can eventually be forged.",
    ),
    Rule(
        id="java-bc-pqc-provider-class",
        language="java",
        pattern=r"org\.bouncycastle\.pqc\.[A-Za-z0-9_.]+",
        algorithm="Bouncy Castle PQC provider",
        category=Category.PQC_READY,
        note="Bouncy Castle's PQC package implements NIST-standardized post-quantum algorithms like Kyber, Dilithium, Falcon, and SPHINCS+, so code importing from it is already using cryptography designed to resist quantum attacks.",
    ),
    Rule(
        id="java-bcpqc-keygen",
        language="java",
        pattern=r'KeyPairGenerator\.getInstance\(\s*"(Kyber|Dilithium|Falcon|SPHINCS\+)"\s*,\s*"BCPQC"',
        algorithm="Kyber/Dilithium/Falcon/SPHINCS+ (BCPQC)",
        category=Category.PQC_READY,
        note="Requesting Kyber, Dilithium, Falcon, or SPHINCS+ from the BCPQC provider generates a post-quantum keypair whose security does not rely on problems that Shor's algorithm can solve, making this a future-proof choice.",
    ),
    Rule(
        id="java-aes-cipher",
        language="java",
        pattern=r'Cipher\.getInstance\(\s*"AES[^"]*"',
        algorithm="AES",
        category=Category.SYMMETRIC_OK,
        note="AES is symmetric encryption, and symmetric ciphers only lose roughly half their key strength to quantum attacks via Grover's algorithm, so AES-256 usage here remains solidly secure post-quantum.",
    ),
    Rule(
        id="java-hash-digest",
        language="java",
        pattern=r'MessageDigest\.getInstance\(\s*"(SHA-256|SHA3-256|SHA-512)"',
        algorithm="SHA-256/SHA3-256/SHA-512",
        category=Category.HASH_INFO,
        note="Hash functions such as SHA-256 and SHA-512 only face a modest quantum speedup from Grover's algorithm rather than a full break, so this is flagged for awareness rather than as an urgent quantum risk.",
    ),
]
register(RULES)
