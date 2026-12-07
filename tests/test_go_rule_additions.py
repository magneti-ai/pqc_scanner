"""Standalone tests for the Go rule additions: the broadened go-ed25519
rule plus the 8 new rules covering nacl, golang-jwt, crypto/ecdh, btcec,
CIRCL's broken SIDH/SIKE, CIRCL's hybrid PQC schemes, AWS KMS key specs,
and golang.org/x/crypto/ssh host-key algorithm constants.

Each test writes a small, realistic Go snippet to a fresh temp dir and
asserts that scan_path finds the expected rule_id. This file does not
touch tests/fixtures/ or any pre-existing test.
"""
from __future__ import annotations

import tempfile
from pathlib import Path

from pqc_scanner.scanner import scan_path


def _rule_ids(root: Path) -> set[str]:
    return {f.rule_id for f in scan_path(root).findings}


def _write_and_scan(code: str) -> set[str]:
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)
        (root / "main.go").write_text(code)
        return _rule_ids(root)


def test_go_ed25519_stdlib_import_and_verify():
    code = '''package main

import (
    "crypto/ed25519"
)

func verify(pub ed25519.PublicKey, msg, sig []byte) bool {
    return ed25519.Verify(pub, msg, sig)
}
'''
    assert "go-ed25519" in _write_and_scan(code)


def test_go_nacl_box():
    code = '''package main

import (
    "crypto/rand"

    "golang.org/x/crypto/nacl/box"
)

func genKeys() {
    pub, priv, err := box.GenerateKey(rand.Reader)
    _ = pub
    _ = priv
    _ = err
}
'''
    assert "go-nacl" in _write_and_scan(code)


def test_go_jwt_classical_signing_method():
    code = '''package main

import "github.com/golang-jwt/jwt/v5"

func makeToken(claims jwt.Claims) {
    token := jwt.NewWithClaims(jwt.SigningMethodRS256, claims)
    _ = token
}
'''
    assert "go-jwt-classical" in _write_and_scan(code)


def test_go_ecdh_classical_curve():
    code = '''package main

import "crypto/ecdh"

func newCurve() {
    curve := ecdh.P256()
    _ = curve
}
'''
    assert "go-ecdh-classical-curves" in _write_and_scan(code)


def test_go_btcec_secp256k1():
    code = '''package main

import "github.com/btcsuite/btcd/btcec/v2"

func genKey() {
    priv, err := btcec.NewPrivateKey()
    _ = priv
    _ = err
}
'''
    assert "go-btcec-secp256k1" in _write_and_scan(code)


def test_go_circl_sike_broken():
    code = '''package main

import "github.com/cloudflare/circl/kem/sike/sike434"

func useSike() {
    _ = sike434.KeySize
}
'''
    assert "go-circl-sike-broken" in _write_and_scan(code)


def test_go_circl_hybrid_pqc():
    code = '''package main

import "github.com/cloudflare/circl/kem/xwing"

func useXWing() {
    _ = xwing.Scheme()
}
'''
    assert "go-circl-hybrid-pqc" in _write_and_scan(code)


def test_go_aws_kms_classical():
    code = '''package main

import "github.com/aws/aws-sdk-go-v2/service/kms/types"

func keySpec() types.KeySpec {
    return types.KeySpecRsa2048
}
'''
    assert "go-aws-kms-classical" in _write_and_scan(code)


def test_go_ssh_classical_hostkey():
    code = '''package main

import "golang.org/x/crypto/ssh"

func hostKeyAlgo() string {
    return ssh.KeyAlgoRSA
}
'''
    assert "go-ssh-classical-hostkey" in _write_and_scan(code)
