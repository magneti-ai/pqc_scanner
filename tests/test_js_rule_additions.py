"""Rule-specific regression tests for the 12 new JS/TS detection rules
added to pqc_scanner/rules/js_rules.py. Each test writes a small, realistic
snippet to its own temp directory and asserts scan_path finds the expected
rule_id. Does not touch tests/fixtures/ or any existing test."""
from __future__ import annotations

import tempfile
from pathlib import Path

import pytest

from pqc_scanner.scanner import scan_path

CASES = [
    (
        "js-webcrypto-generatekey-rsa-ec",
        """
await crypto.subtle.generateKey(
  { name: "RSA-OAEP", modulusLength: 2048, publicExponent: new Uint8Array([1,0,1]), hash: "SHA-256" },
  true,
  ["encrypt", "decrypt"]
);
""",
    ),
    (
        "js-webcrypto-generatekey-ed25519-x25519",
        """
const keyPair = await crypto.subtle.generateKey(
  { name: "Ed25519" },
  true,
  ["sign", "verify"]
);
""",
    ),
    (
        "js-jwt-sign-algorithm-classical",
        """
jwt.sign(payload, privateKey, { algorithm: 'RS256' });
""",
    ),
    (
        "js-jwt-sign-algorithm-eddsa",
        """
jwt.sign(payload, privateKey, { algorithm: 'EdDSA' });
""",
    ),
    (
        "js-crypto-createsign-rsa-sha",
        """
const signer = crypto.createSign('RSA-SHA256');
signer.update(data);
""",
    ),
    (
        "js-tweetnacl-keypair",
        """
const keys = nacl.sign.keyPair();
console.log(keys.publicKey);
""",
    ),
    (
        "js-libsodium-box-keypair",
        """
const sodium = require('libsodium-wrappers');
await sodium.ready;
const keyPair = sodium.crypto_box_keypair();
""",
    ),
    (
        "js-libsodium-sign-keypair",
        """
import sodium from 'libsodium-wrappers-sumo';
await sodium.ready;
const keyPair = sodium.crypto_sign_keypair();
""",
    ),
    (
        "js-jose-generatekeypair-rsa-ec",
        """
import { generateKeyPair } from 'jose';
const { publicKey, privateKey } = await generateKeyPair('RS256');
""",
    ),
    (
        "js-jose-generatekeypair-eddsa",
        """
import { generateKeyPair } from 'jose';
const { publicKey, privateKey } = await generateKeyPair('EdDSA');
""",
    ),
    (
        "js-noble-curves-classical-import",
        """
import { secp256k1 } from '@noble/curves/secp256k1';
const sig = secp256k1.sign(msgHash, privKey);
""",
    ),
    (
        "js-noble-secp256k1-package",
        """
import * as secp from '@noble/secp256k1';
const sig = await secp.sign(msgHash, privKey);
""",
    ),
    (
        "js-web3-wallet-packages",
        """
import { ethers } from 'ethers';
const wallet = new ethers.Wallet(privateKey);
""",
    ),
    (
        "js-crypto-createecdh-namedcurve",
        """
const ecdh = crypto.createECDH('secp256k1');
ecdh.generateKeys();
""",
    ),
    (
        "js-pqc-npm-package",
        """
const pqc = require('pqc');
const { publicKey, privateKey } = pqc.mlkem.generateKeyPair();
""",
    ),
    (
        "js-openforge-liboqs-package",
        """
import { KeyEncapsulation } from '@openforge-sh/liboqs';
const kem = new KeyEncapsulation('ML-KEM-768');
""",
    ),
]


@pytest.mark.parametrize("rule_id,snippet", CASES, ids=[c[0] for c in CASES])
def test_new_js_rule_matches_realistic_snippet(rule_id, snippet):
    with tempfile.TemporaryDirectory() as tmp:
        path = Path(tmp) / "sample.js"
        path.write_text(snippet, encoding="utf-8")

        result = scan_path(Path(tmp))

        matched_ids = {f.rule_id for f in result.findings}
        assert rule_id in matched_ids, (
            f"expected rule {rule_id!r} to fire on snippet, got rule_ids={matched_ids!r}"
        )
