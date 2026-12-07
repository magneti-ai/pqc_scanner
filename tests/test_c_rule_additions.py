"""Rule-specific tests for the 17 new C/C++ detection rules added for
Windows CNG, Apple Security/CommonCrypto, GnuTLS, NSS, libgcrypt, Botan,
Arm PSA Crypto, OpenSSL 3.0's EVP_PKEY_Q_keygen, liboqs's direct
per-algorithm calls, and libjwt.

Self-contained: writes a small realistic snippet to a temp dir per rule,
runs scan_path on it, and asserts the expected rule_id fired. Does not
touch tests/fixtures/ or any existing test.
"""
from __future__ import annotations

import tempfile
from pathlib import Path

import pytest

from pqc_scanner.scanner import scan_path

# (rule_id, file extension, source snippet)
CASES = [
    (
        "c-cng-open-classical-alg",
        ".c",
        """
        NTSTATUS status = BCryptOpenAlgorithmProvider(
            &hAlg,
            BCRYPT_RSA_ALGORITHM,
            NULL,
            0);
        """,
    ),
    (
        "c-cng-pqc-mlkem-mldsa",
        ".c",
        """
        status = BCryptOpenAlgorithmProvider(&hAlg, BCRYPT_MLKEM_ALGORITHM, NULL, 0);
        """,
    ),
    (
        "c-apple-seckey-classical",
        ".c",
        """
        CFDictionarySetValue(attributes, kSecAttrKeyType, kSecAttrKeyTypeRSA);
        """,
    ),
    (
        "c-apple-cc-rsa-generate-pair",
        ".c",
        """
        CCCryptorStatus status = CCRSACryptorGeneratePair(2048, 65537, &publicKey, &privateKey);
        """,
    ),
    (
        "c-openssl-evp-pkey-q-keygen",
        ".c",
        """
        EVP_PKEY *pkey = EVP_PKEY_Q_keygen(NULL, NULL, "RSA", 2048);
        """,
    ),
    (
        "c-botan-classical-privkey-ctor",
        ".cpp",
        """
        auto key = new Botan::RSA_PrivateKey(rng, 2048);
        """,
    ),
    (
        "c-botan-pqc-privkey-ctor",
        ".cpp",
        """
        auto key = new Botan::ML_KEM_PrivateKey(rng, Botan::ML_KEM_Mode::ML_KEM_768);
        """,
    ),
    (
        "c-gnutls-privkey-generate",
        ".c",
        """
        ret = gnutls_privkey_generate(key, GNUTLS_PK_RSA, 2048, 0);
        """,
    ),
    (
        "c-nss-pk11-generate-keypair",
        ".c",
        """
        privKey = PK11_GenerateKeyPair(slot, CKM_RSA_PKCS_KEY_PAIR_GEN, &rsaParams,
                                        &pubKey, PR_TRUE, PR_TRUE, NULL);
        """,
    ),
    (
        "c-libgcrypt-pk-genkey-classical",
        ".c",
        """
        const char *genkey_parms = "(genkey (rsa (nbits 4:2048)))";
        """,
    ),
    (
        "c-psa-crypto-generate-key-classical",
        ".c",
        """
        psa_set_key_type(&attributes, PSA_KEY_TYPE_RSA_KEY_PAIR);
        """,
    ),
    (
        "c-liboqs-direct-alg-keypair",
        ".c",
        """
        OQS_STATUS rc = OQS_KEM_ml_kem_768_keypair(public_key, secret_key);
        """,
    ),
    (
        "c-cng-open-aes",
        ".c",
        """
        status = BCryptOpenAlgorithmProvider(&hAlg, BCRYPT_AES_ALGORITHM, NULL, 0);
        """,
    ),
    (
        "c-apple-cccrypt-aes",
        ".c",
        """
        CCCryptorStatus status = CCCrypt(kCCEncrypt, kCCAlgorithmAES128,
                                          kCCOptionPKCS7Padding, key, kCCKeySizeAES128,
                                          iv, dataIn, dataInLength, dataOut,
                                          dataOutAvailable, &dataOutMoved);
        """,
    ),
    (
        "c-cng-open-hash",
        ".c",
        """
        status = BCryptOpenAlgorithmProvider(&hAlg, BCRYPT_SHA256_ALGORITHM, NULL, 0);
        """,
    ),
    (
        "c-apple-cc-sha-digest",
        ".c",
        """
        CC_SHA256(data, (CC_LONG)dataLength, digest);
        """,
    ),
    (
        "c-libjwt-classical-alg",
        ".c",
        """
        int ret = jwt_add_alg(jwt, JWT_ALG_RS256);
        """,
    ),
]


@pytest.mark.parametrize("rule_id,extension,snippet", CASES, ids=[c[0] for c in CASES])
def test_rule_fires_on_realistic_snippet(rule_id, extension, snippet):
    with tempfile.TemporaryDirectory() as tmp:
        src = Path(tmp) / f"sample{extension}"
        src.write_text(snippet)
        result = scan_path(Path(tmp))
        matched_ids = [f.rule_id for f in result.findings]
        assert rule_id in matched_ids, (
            f"expected rule {rule_id!r} to fire on snippet, got rule_ids={matched_ids}"
        )


def test_all_17_new_rules_are_covered():
    expected = {
        "c-cng-open-classical-alg",
        "c-cng-pqc-mlkem-mldsa",
        "c-apple-seckey-classical",
        "c-apple-cc-rsa-generate-pair",
        "c-openssl-evp-pkey-q-keygen",
        "c-botan-classical-privkey-ctor",
        "c-botan-pqc-privkey-ctor",
        "c-gnutls-privkey-generate",
        "c-nss-pk11-generate-keypair",
        "c-libgcrypt-pk-genkey-classical",
        "c-psa-crypto-generate-key-classical",
        "c-liboqs-direct-alg-keypair",
        "c-cng-open-aes",
        "c-apple-cccrypt-aes",
        "c-cng-open-hash",
        "c-apple-cc-sha-digest",
        "c-libjwt-classical-alg",
    }
    assert expected == {c[0] for c in CASES}
    assert len(expected) == 17
