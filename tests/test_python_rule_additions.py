"""Coverage for the 13 new python_rules.py rules added for JWT algorithms,
PyNaCl, paramiko, pyOpenSSL, pycryptodome ElGamal, the standalone ecdsa
package, AWS/GCP/Azure KMS asymmetric key creation, and quantcrypt /
kyber-py / dilithium-py. Each rule gets its own realistic snippet written
to a temp directory and scanned with scan_path, asserting at least one
Finding carries the expected rule_id. Self-contained: does not touch
tests/fixtures/ or any existing test."""
from __future__ import annotations

import tempfile
from pathlib import Path

import pytest

from pqc_scanner.scanner import scan_path

SNIPPETS = {
    "py-ecdsa-pkg-generate": (
        "from ecdsa import SigningKey, SECP256k1\n"
        "sk = SigningKey.generate(curve=SECP256k1)\n"
    ),
    "py-jwt-classical-alg": (
        "import jwt\n"
        "token = jwt.encode(payload, private_key, algorithm=\"RS256\")\n"
    ),
    "py-pynacl-signing": (
        "import nacl.signing\n"
        "signing_key = nacl.signing.SigningKey.generate()\n"
    ),
    "py-pynacl-box": (
        "import nacl.public\n"
        "private_key = nacl.public.PrivateKey.generate()\n"
    ),
    "py-paramiko-rsa": (
        "from paramiko import RSAKey\n"
        "key = RSAKey.generate(2048)\n"
    ),
    "py-paramiko-ecdsa": (
        "from paramiko import ECDSAKey\n"
        "key = ECDSAKey.generate()\n"
    ),
    "py-pyopenssl-pkey-generate": (
        "from OpenSSL import crypto\n"
        "pkey = crypto.PKey()\n"
        "pkey.generate_key(crypto.TYPE_RSA, 2048)\n"
    ),
    "py-pycryptodome-elgamal": (
        "from Crypto.PublicKey import ElGamal\n"
        "from Crypto import Random\n"
        "key = ElGamal.generate(2048, Random.new().read)\n"
    ),
    "py-boto3-kms-asymmetric": (
        "import boto3\n"
        "client = boto3.client('kms')\n"
        "response = client.create_key(KeySpec='RSA_2048', KeyUsage='SIGN_VERIFY')\n"
    ),
    "py-boto3-kms-sign-verify": (
        "import boto3\n"
        "client = boto3.client('kms')\n"
        "response = client.sign(\n"
        "    KeyId=key_id,\n"
        "    Message=message,\n"
        "    SigningAlgorithm='RSASSA_PKCS1_V1_5_SHA_256',\n"
        ")\n"
    ),
    "py-boto3-kms-encrypt-decrypt-rsa": (
        "import boto3\n"
        "client = boto3.client('kms')\n"
        "response = client.encrypt(\n"
        "    KeyId=key_id,\n"
        "    Plaintext=data,\n"
        "    EncryptionAlgorithm='RSAES_OAEP_SHA_256',\n"
        ")\n"
    ),
    "py-gcp-kms-asymmetric": (
        "from google.cloud import kms_v1\n"
        "algorithm = kms_v1.CryptoKeyVersion.CryptoKeyVersionAlgorithm.RSA_SIGN_PKCS1_2048_SHA256\n"
    ),
    "py-azure-keyvault-keys": (
        "from azure.keyvault.keys import KeyClient\n"
        "client = KeyClient(vault_url=vault_url, credential=credential)\n"
        "key = client.create_rsa_key(\"my-rsa-key\", size=2048)\n"
    ),
    "py-quantcrypt-import": (
        "from quantcrypt.kem import MLKEM_768\n"
        "kem = MLKEM_768()\n"
    ),
    "py-pure-python-pqc": (
        "from kyber_py.ml_kem import ML_KEM_768\n"
        "ek, dk = ML_KEM_768.keygen()\n"
    ),
}


@pytest.mark.parametrize("rule_id", sorted(SNIPPETS))
def test_new_rule_matches_realistic_snippet(rule_id):
    snippet = SNIPPETS[rule_id]
    with tempfile.TemporaryDirectory() as tmp:
        path = Path(tmp) / "sample.py"
        path.write_text(snippet, encoding="utf-8")

        result = scan_path(Path(tmp))

        matching_ids = {f.rule_id for f in result.findings}
        assert rule_id in matching_ids, (
            f"expected rule {rule_id!r} to match snippet:\n{snippet}\n"
            f"but got rule ids: {matching_ids}"
        )
