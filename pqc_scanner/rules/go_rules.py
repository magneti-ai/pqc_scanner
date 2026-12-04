from __future__ import annotations
from ..models import Category, Rule
from . import register

RULES: list[Rule] = [
    Rule(
        id="go-rsa",
        language="go",
        pattern=r'"crypto/rsa"|rsa\.(GenerateKey|GenerateMultiPrimeKey)\(',
        algorithm="RSA",
        category=Category.CLASSICAL_NOT_PQ_SAFE,
        note="RSA relies on integer factorization being hard, but a sufficiently large quantum computer running Shor's algorithm factors these keys efficiently, so anything encrypted or signed with RSA today is exposed the moment that hardware exists.",
    ),
    Rule(
        id="go-dsa",
        language="go",
        pattern=r'"crypto/dsa"|dsa\.(GenerateKey|GenerateParameters|Sign)\(',
        algorithm="DSA",
        category=Category.CLASSICAL_NOT_PQ_SAFE,
        note="DSA's security rests on the discrete logarithm problem, which Shor's algorithm solves just as easily as factoring, so a quantum computer breaks DSA signatures the same way it breaks RSA.",
    ),
    Rule(
        id="go-ecdsa",
        language="go",
        pattern=r'"crypto/ecdsa"|ecdsa\.(GenerateKey|Sign|SignASN1)\(',
        algorithm="ECDSA",
        category=Category.CLASSICAL_NOT_PQ_SAFE,
        note="ECDSA is built on the elliptic curve discrete logarithm problem, which a quantum computer running Shor's algorithm solves efficiently, so these keys and signatures are not quantum-safe despite being perfectly strong classically.",
    ),
    Rule(
        id="go-ed25519",
        language="go",
        pattern=r'"golang\.org/x/crypto/ed25519"|ed25519\.(GenerateKey|Sign|NewKeyFromSeed)\(',
        algorithm="Ed25519",
        category=Category.CLASSICAL_NOT_PQ_SAFE,
        note="Ed25519 is excellent, modern classical cryptography, but it is still an elliptic-curve scheme underneath, so Shor's algorithm on a quantum computer breaks it exactly like older EC schemes.",
    ),
    Rule(
        id="go-curve25519",
        language="go",
        pattern=r'"golang\.org/x/crypto/curve25519"|curve25519\.(ScalarMult|X25519)\(',
        algorithm="Curve25519",
        category=Category.CLASSICAL_NOT_PQ_SAFE,
        note="Curve25519 key exchange is well-regarded and widely trusted classically, but its security is an elliptic-curve discrete-log problem that a quantum computer running Shor's algorithm would solve, so it does not survive the transition to PQC.",
    ),
    Rule(
        id="go-circl-kyber",
        language="go",
        pattern=r'"github\.com/cloudflare/circl/kem/kyber[^"]*"',
        algorithm="Kyber (CIRCL)",
        category=Category.PQC_READY,
        note="Kyber is a lattice-based key encapsulation mechanism selected by NIST for post-quantum standardization, and lattice problems like this have no known efficient quantum attack, so using it here is a genuinely future-proof choice.",
    ),
    Rule(
        id="go-circl-dilithium",
        language="go",
        pattern=r'"github\.com/cloudflare/circl/sign/dilithium[^"]*"',
        algorithm="Dilithium (CIRCL)",
        category=Category.PQC_READY,
        note="Dilithium is a lattice-based digital signature scheme chosen by NIST as a post-quantum standard, so signatures made with it are expected to remain secure even against an attacker with a quantum computer.",
    ),
    Rule(
        id="go-liboqs",
        language="go",
        pattern=r'"github\.com/open-quantum-safe/liboqs-go[^"]*"',
        algorithm="liboqs",
        category=Category.PQC_READY,
        note="liboqs bundles a wide range of NIST post-quantum candidate algorithms, so relying on it signals this code is already built with quantum-resistant cryptography in mind.",
    ),
    Rule(
        id="go-aes",
        language="go",
        pattern=r'"crypto/aes"|aes\.NewCipher\(',
        algorithm="AES",
        category=Category.SYMMETRIC_OK,
        note="AES is a symmetric cipher, and symmetric ciphers only lose about half their effective key strength to quantum attacks (via Grover's algorithm), so AES-256 in particular remains comfortably secure in a post-quantum world.",
    ),
    Rule(
        id="go-hash",
        language="go",
        pattern=r'"crypto/sha256"|"crypto/sha512"|"golang\.org/x/crypto/sha3"|sha256\.Sum256\(|sha512\.Sum512\(|sha3\.Sum256\(',
        algorithm="SHA-2/SHA-3",
        category=Category.HASH_INFO,
        note="Cryptographic hash functions like SHA-256 and SHA-3 only suffer a modest quantum speedup (Grover's algorithm), not a full break, so they are informational here rather than a quantum risk needing urgent replacement.",
    ),
]
register(RULES)
