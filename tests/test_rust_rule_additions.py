"""Coverage for the newly added Rust rules (ring, secp256k1, jsonwebtoken,
and the pqcrypto-sphincsplus/falcon/hqc/classicmceliece siblings), plus a
regression test proving the Cargo.toml scanning fix works."""
import tempfile
from pathlib import Path

from pqc_scanner.models import Category
from pqc_scanner.scanner import scan_path

SNIPPETS = {
    "rust-ring-signature-rsa": """
use ring::signature::{self, RsaKeyPair};

fn sign(private_key_der: &[u8]) {
    let key_pair = RsaKeyPair::from_pkcs8(private_key_der).unwrap();
}
""",
    "rust-ring-signature-ecdsa": """
use ring::signature::{self, EcdsaKeyPair, ECDSA_P256_SHA256_FIXED_SIGNING};

fn sign(seed: &[u8]) {
    let key_pair = EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, seed).unwrap();
}
""",
    "rust-ring-signature-ed25519": """
use ring::signature::Ed25519KeyPair;

fn sign(seed: &[u8]) {
    let key_pair = Ed25519KeyPair::from_seed_unchecked(seed).unwrap();
}
""",
    "rust-ring-agreement-ecdh": """
fn agree() {
    let my_private_key = ring::agreement::EphemeralPrivateKey::generate(&ring::agreement::X25519, &rng).unwrap();
}
""",
    "rust-secp256k1-crate": """
use secp256k1::Secp256k1;

fn make_ctx() {
    let secp = Secp256k1::new();
}
""",
    "rust-jsonwebtoken-classical-alg": """
use jsonwebtoken::{encode, Algorithm, Header};

fn make_header() {
    let header = Header::new(Algorithm::RS256);
}
""",
    "rust-pqcrypto-sphincsplus": """
use pqcrypto_sphincsplus::sphincsshake256128frobust::*;

fn gen() {
    let (pk, sk) = keypair();
}
""",
    "rust-pqcrypto-falcon": """
use pqcrypto_falcon::falcon512::*;

fn gen() {
    let (pk, sk) = keypair();
}
""",
    "rust-pqcrypto-hqc": """
use pqcrypto_hqc::hqc128::*;

fn gen() {
    let (pk, sk) = keypair();
}
""",
    "rust-pqcrypto-classicmceliece": """
use pqcrypto_classicmceliece::mceliece348864::*;

fn gen() {
    let (pk, sk) = keypair();
}
""",
}


def _scan_snippet(code: str):
    with tempfile.TemporaryDirectory() as tmp:
        path = Path(tmp) / "sample.rs"
        path.write_text(code)
        return scan_path(Path(tmp))


def test_each_new_rust_rule_fires_on_a_realistic_snippet():
    for rule_id, code in SNIPPETS.items():
        result = _scan_snippet(code)
        rule_ids = {f.rule_id for f in result.findings}
        assert rule_id in rule_ids, f"expected {rule_id} to fire on:\n{code}"


def test_cargo_toml_is_now_scanned_as_rust():
    """Regression test: Cargo.toml has no file extension, so before the
    scanner.py fix it was skipped entirely by the path.suffix-only lookup.
    The existing rust-rsa-crate rule's pattern was written to double as a
    Cargo.toml dependency-line matcher, but that half could never fire."""
    with tempfile.TemporaryDirectory() as tmp:
        cargo_toml = Path(tmp) / "Cargo.toml"
        cargo_toml.write_text(
            """
[package]
name = "example"
version = "0.1.0"

[dependencies]
rsa = "0.9"
"""
        )
        result = scan_path(Path(tmp))
        matching = [f for f in result.findings if f.rule_id == "rust-rsa-crate"]
        assert matching, "expected rust-rsa-crate to fire against Cargo.toml's dependency line"
        assert any(f.category == Category.CLASSICAL_NOT_PQ_SAFE for f in matching)
