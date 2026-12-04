from __future__ import annotations
from ..models import Category, Rule
from . import register

RULES: list[Rule] = [
    # --- CLASSICAL_NOT_PQ_SAFE: raw OpenSSL API ---
    Rule(
        id="c-openssl-rsa-generate-key",
        language="c",
        pattern=r"\bRSA_generate_key(?:_ex)?\s*\(",
        algorithm="RSA (OpenSSL)",
        category=Category.CLASSICAL_NOT_PQ_SAFE,
        note="RSA key generation here relies on the difficulty of factoring large numbers, a problem a sufficiently capable quantum computer running Shor's algorithm solves efficiently, so this key would no longer protect anything once that capability exists.",
    ),
    Rule(
        id="c-openssl-ec-keygen",
        language="c",
        pattern=r"\bEC_KEY_new\s*\(|\bEC_KEY_generate_key\s*\(",
        algorithm="EC/ECDSA (OpenSSL)",
        category=Category.CLASSICAL_NOT_PQ_SAFE,
        note="Elliptic-curve keys are strong against classical attackers, but the underlying elliptic-curve discrete logarithm problem still falls to Shor's algorithm on a quantum computer, so this key offers no quantum-era protection.",
    ),
    Rule(
        id="c-openssl-dh-generate-key",
        language="c",
        pattern=r"\bDH_generate_key\s*\(",
        algorithm="Diffie-Hellman (OpenSSL)",
        category=Category.CLASSICAL_NOT_PQ_SAFE,
        note="Plain Diffie-Hellman key exchange relies on the discrete logarithm problem, which a quantum computer running Shor's algorithm can solve, letting an attacker recover the shared secret.",
    ),
    Rule(
        id="c-openssl-dsa-generate-key",
        language="c",
        pattern=r"\bDSA_generate_key\s*\(",
        algorithm="DSA (OpenSSL)",
        category=Category.CLASSICAL_NOT_PQ_SAFE,
        note="DSA signatures depend on the discrete logarithm problem, which Shor's algorithm also breaks on a quantum computer, meaning any signature made this way would become forgeable.",
    ),
    # --- CLASSICAL_NOT_PQ_SAFE: modern OpenSSL 3.x EVP API ---
    Rule(
        id="c-openssl-evp-pkey-ctx-new-id",
        language="c",
        pattern=r"\bEVP_PKEY_CTX_new_id\s*\(\s*(?:NULL\s*,\s*)?EVP_PKEY_(?:RSA|EC|DSA|DH)\b",
        algorithm="RSA/EC/DSA/DH (OpenSSL EVP_PKEY)",
        category=Category.CLASSICAL_NOT_PQ_SAFE,
        note="The EVP_PKEY high-level API is the modern, recommended way to drive OpenSSL, but requesting RSA, EC, DSA, or DH here still generates keys whose security reduces to factoring or discrete-log problems that Shor's algorithm solves on a quantum computer, so the convenience of EVP does not make the underlying math quantum-safe.",
    ),
    # --- CLASSICAL_NOT_PQ_SAFE: libsodium ---
    Rule(
        id="c-libsodium-box-keypair",
        language="c",
        pattern=r"\bcrypto_box_keypair\s*\(",
        algorithm="X25519 (libsodium crypto_box)",
        category=Category.CLASSICAL_NOT_PQ_SAFE,
        note="crypto_box_keypair generates an X25519 key exchange keypair, and like all elliptic-curve schemes its security is solvable by Shor's algorithm on a quantum computer, so the shared secret it derives would not stay safe.",
    ),
    Rule(
        id="c-libsodium-sign-keypair",
        language="c",
        pattern=r"\bcrypto_sign_keypair\s*\(",
        algorithm="Ed25519 (libsodium crypto_sign)",
        category=Category.CLASSICAL_NOT_PQ_SAFE,
        note="crypto_sign_keypair generates an Ed25519 signing keypair, and while Ed25519 is excellent, modern classical cryptography, it is still an elliptic-curve scheme underneath, so Shor's algorithm on a quantum computer breaks it exactly like older EC schemes.",
    ),
    # --- CLASSICAL_NOT_PQ_SAFE: mbedTLS ---
    Rule(
        id="c-mbedtls-rsa-gen-key",
        language="c",
        pattern=r"\bmbedtls_rsa_gen_key\s*\(",
        algorithm="RSA (mbedTLS)",
        category=Category.CLASSICAL_NOT_PQ_SAFE,
        note="RSA key generation here relies on the difficulty of factoring large numbers, a problem a sufficiently capable quantum computer running Shor's algorithm solves efficiently, so this key would no longer protect anything once that capability exists.",
    ),
    Rule(
        id="c-mbedtls-ecdsa-genkey",
        language="c",
        pattern=r"\bmbedtls_ecdsa_genkey\s*\(",
        algorithm="ECDSA (mbedTLS)",
        category=Category.CLASSICAL_NOT_PQ_SAFE,
        note="Elliptic-curve keys are strong against classical attackers, but the underlying elliptic-curve discrete logarithm problem still falls to Shor's algorithm on a quantum computer, so this key offers no quantum-era protection.",
    ),
    # --- CLASSICAL_NOT_PQ_SAFE: wolfSSL ---
    Rule(
        id="c-wolfssl-make-rsa-key",
        language="c",
        pattern=r"\bwc_MakeRsaKey\s*\(",
        algorithm="RSA (wolfSSL)",
        category=Category.CLASSICAL_NOT_PQ_SAFE,
        note="RSA key generation here relies on the difficulty of factoring large numbers, a problem a sufficiently capable quantum computer running Shor's algorithm solves efficiently, so this key would no longer protect anything once that capability exists.",
    ),
    Rule(
        id="c-wolfssl-ecc-make-key",
        language="c",
        pattern=r"\bwc_ecc_make_key(?:_ex)?\s*\(",
        algorithm="ECC (wolfSSL)",
        category=Category.CLASSICAL_NOT_PQ_SAFE,
        note="Elliptic-curve keys are strong against classical attackers, but the underlying elliptic-curve discrete logarithm problem still falls to Shor's algorithm on a quantum computer, so this key offers no quantum-era protection.",
    ),
    # --- PQC_READY: liboqs ---
    Rule(
        id="c-liboqs-kem-new",
        language="c",
        pattern=r"\bOQS_KEM_new\s*\(",
        algorithm="Kyber/ML-KEM (liboqs)",
        category=Category.PQC_READY,
        note="This calls liboqs to construct a post-quantum key encapsulation mechanism (such as Kyber/ML-KEM), which is designed to stay secure even against an attacker with a quantum computer.",
    ),
    Rule(
        id="c-liboqs-sig-new",
        language="c",
        pattern=r"\bOQS_SIG_new\s*\(",
        algorithm="Dilithium/Falcon/SPHINCS+ (liboqs)",
        category=Category.PQC_READY,
        note="This calls liboqs to construct a post-quantum digital signature scheme (such as Dilithium/ML-DSA, Falcon, or SPHINCS+), which remains secure even if large-scale quantum computers arrive.",
    ),
    # --- PQC_READY: oqs-provider (OpenSSL 3.2+ provider) ---
    Rule(
        id="c-oqsprovider-load",
        language="c",
        pattern=r'\bOSSL_PROVIDER_load\s*\(\s*\w+\s*,\s*"oqsprovider"',
        algorithm="oqs-provider (OpenSSL provider)",
        category=Category.PQC_READY,
        note="Loading oqsprovider wires post-quantum KEMs and signatures (Kyber/ML-KEM, Dilithium/ML-DSA, Falcon, SPHINCS+) into OpenSSL 3.2+'s standard EVP/TLS machinery, so anything negotiated through it is already using algorithms with no known efficient quantum attack.",
    ),
    # --- PQC_READY: wolfSSL ML-KEM / ML-DSA ---
    Rule(
        id="c-wolfssl-mlkem-makekey",
        language="c",
        pattern=r"\bwc_MlKemKey_MakeKey(?:WithRandom)?\s*\(",
        algorithm="ML-KEM (wolfSSL)",
        category=Category.PQC_READY,
        note="wolfSSL's wc_MlKemKey API implements ML-KEM (standardized from Kyber), a NIST post-quantum key encapsulation mechanism with no known efficient quantum attack, shipped natively in wolfssl/wolfcrypt since 5.7.x.",
    ),
    Rule(
        id="c-wolfssl-mldsa-makekey",
        language="c",
        pattern=r"\bwc_MlDsaKey_MakeKey(?:FromSeed)?\s*\(",
        algorithm="ML-DSA (wolfSSL)",
        category=Category.PQC_READY,
        note="wolfSSL's wc_MlDsaKey API implements ML-DSA (standardized from Dilithium), a NIST post-quantum signature scheme with no known efficient quantum attack, shipped natively in wolfssl/wolfcrypt.",
    ),
    # --- SYMMETRIC_OK ---
    Rule(
        id="c-openssl-evp-aes",
        language="c",
        pattern=r"\bEVP_aes_(?:128|192|256)_\w+\s*\(\s*\)",
        algorithm="AES (OpenSSL EVP)",
        category=Category.SYMMETRIC_OK,
        note="AES is a symmetric cipher, and while quantum computers weaken symmetric keys somewhat (via Grover's algorithm), using a reasonably sized key still keeps AES practically secure, so no urgent change is needed here.",
    ),
    Rule(
        id="c-libsodium-secretbox",
        language="c",
        pattern=r"\bcrypto_secretbox_easy\s*\(|\bcrypto_secretbox_keygen\s*\(",
        algorithm="XSalsa20-Poly1305 (libsodium crypto_secretbox)",
        category=Category.SYMMETRIC_OK,
        note="crypto_secretbox is symmetric authenticated encryption, and symmetric ciphers only lose about half their effective key strength to quantum attacks (via Grover's algorithm), so this remains a safe choice in practice.",
    ),
    # --- HASH_INFO ---
    Rule(
        id="c-openssl-evp-sha256",
        language="c",
        pattern=r"\bEVP_sha256\s*\(\s*\)",
        algorithm="SHA-256 (OpenSSL EVP)",
        category=Category.HASH_INFO,
        note="SHA-256 is a hash function, not a key-exchange or signature scheme, and Shor's algorithm does not apply to it, so it stays informational here rather than a quantum risk.",
    ),
    Rule(
        id="c-openssl-evp-sha3",
        language="c",
        pattern=r"\bEVP_sha3_256\s*\(\s*\)|\bEVP_sha3_512\s*\(\s*\)",
        algorithm="SHA-3 (OpenSSL EVP)",
        category=Category.HASH_INFO,
        note="SHA-3 is a hash function, not a key-exchange or signature scheme, and Shor's algorithm does not apply to it, so it stays informational here rather than a quantum risk.",
    ),
    Rule(
        id="c-openssl-evp-sha512",
        language="c",
        pattern=r"\bEVP_sha512\s*\(\s*\)",
        algorithm="SHA-512 (OpenSSL EVP)",
        category=Category.HASH_INFO,
        note="SHA-512 is a hash function, not a key-exchange or signature scheme, and Shor's algorithm does not apply to it, so it stays informational here rather than a quantum risk.",
    ),
    Rule(
        id="c-libsodium-hash",
        language="c",
        pattern=r"\bcrypto_hash_sha256\s*\(|\bcrypto_hash_sha512\s*\(",
        algorithm="SHA-256/SHA-512 (libsodium)",
        category=Category.HASH_INFO,
        note="These libsodium hash functions are not a key-exchange or signature scheme, and Shor's algorithm does not apply to them, so they stay informational here rather than a quantum risk.",
    ),
    # --- PQC_READY (native stdlib/standard-API additions) ---
    Rule(
        id="c-openssl-native-mlkem",
        language="c",
        pattern=r"\bEVP_PKEY_ML_KEM_(?:512|768|1024)\b|\"ML-KEM-(?:512|768|1024)\"",
        algorithm="ML-KEM (OpenSSL 3.5+ native EVP_PKEY type)",
        category=Category.PQC_READY,
        note="OpenSSL 3.5 added ML-KEM as a built-in EVP_PKEY type (EVP_PKEY_ML_KEM_512/768/1024, algorithm name \"ML-KEM-768\" etc.) - no oqs-provider or other plugin needed anymore.",
    ),
    Rule(
        id="c-openssl-native-mldsa",
        language="c",
        pattern=r"\bEVP_PKEY_ML_DSA_(?:44|65|87)\b|\"ML-DSA-(?:44|65|87)\"",
        algorithm="ML-DSA (OpenSSL 3.5+ native EVP_PKEY type)",
        category=Category.PQC_READY,
        note="OpenSSL 3.5 added ML-DSA as a built-in EVP_PKEY type (EVP_PKEY_ML_DSA_44/65/87, algorithm name \"ML-DSA-65\" etc.) - no oqs-provider or other plugin needed anymore.",
    ),
    Rule(
        id="c-ssh-pqc-hybrid-kex",
        language="c",
        pattern=r"\b(?:mlkem768x25519|sntrup761x25519)\b",
        algorithm="mlkem768x25519 / sntrup761x25519 (SSH hybrid KEX)",
        category=Category.PQC_READY,
        note="These are OpenSSH's own post-quantum hybrid key-exchange methods (ML-KEM-768+X25519 and Streamlined NTRU Prime+X25519) - OpenSSH itself originated these algorithm names.",
    ),
]

register(RULES)
