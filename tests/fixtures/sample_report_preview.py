"""Standalone preview script: hand-builds a ScanResult covering all four
Category values and renders it through pqc_scanner.report.html.render(),
writing the result to sample_report.html next to this script.

Does not touch the scanner engine or rule files - only the shared models
and the HTML renderer, per the project's module boundaries.

Run from the project root:
    python3 tests/fixtures/sample_report_preview.py
"""
from __future__ import annotations

from pathlib import Path

from pqc_scanner.models import Category, Finding, ScanResult
from pqc_scanner.report.html import render

FINDINGS = [
    Finding(
        file=Path("src/auth/session.py"),
        line=42,
        snippet="signature = rsa.sign(payload, private_key, padding.PKCS1v15(), hashes.SHA256())",
        language="python",
        algorithm="RSA-2048",
        category=Category.CLASSICAL_NOT_PQ_SAFE,
        note="RSA signatures are broken by Shor's algorithm on a sufficiently capable quantum computer.",
        rule_id="py-rsa-sign",
    ),
    Finding(
        file=Path("src/transport/handshake.go"),
        line=118,
        snippet="curve := elliptic.P256(); x, y := curve.ScalarBaseMult(priv)",
        language="go",
        algorithm="ECDH P-256",
        category=Category.CLASSICAL_NOT_PQ_SAFE,
        note="Elliptic-curve Diffie-Hellman key exchange, vulnerable to Shor's algorithm.",
        rule_id="go-ecdh",
    ),
    Finding(
        file=Path("services/billing/certs/renew.js"),
        line=27,
        snippet="const key = crypto.generateKeyPairSync('rsa', { modulusLength: 2048 })",
        language="javascript",
        algorithm="RSA-2048",
        category=Category.CLASSICAL_NOT_PQ_SAFE,
        note="RSA key generation for TLS certificate renewal; not quantum-safe.",
        rule_id="js-rsa-keygen",
    ),
    Finding(
        file=Path("src/kex/pqc_handshake.rs"),
        line=9,
        snippet="let (ct, ss) = ml_kem_768::encapsulate(&public_key);",
        language="rust",
        algorithm="ML-KEM-768",
        category=Category.PQC_READY,
        note="NIST-standardized post-quantum key encapsulation mechanism.",
        rule_id="rs-ml-kem",
    ),
    Finding(
        file=Path("src/kex/pqc_handshake.rs"),
        line=34,
        snippet="let sig = ml_dsa_65::sign(&message, &signing_key);",
        language="rust",
        algorithm="ML-DSA-65",
        category=Category.PQC_READY,
        note="NIST-standardized post-quantum signature scheme.",
        rule_id="rs-ml-dsa",
    ),
    Finding(
        file=Path("src/storage/vault.py"),
        line=61,
        snippet="cipher = AES.new(key, AES.MODE_GCM, nonce=nonce)",
        language="python",
        algorithm="AES-256-GCM",
        category=Category.SYMMETRIC_OK,
        note="Symmetric cipher with a 256-bit key; considered quantum-resistant at this key size.",
        rule_id="py-aes-gcm",
    ),
    Finding(
        file=Path("pkg/crypto/encrypt.go"),
        line=15,
        snippet="block, _ := aes.NewCipher(key)",
        language="go",
        algorithm="AES-128",
        category=Category.SYMMETRIC_OK,
        note="AES-128 is symmetric and not broken by Shor's algorithm, though Grover's algorithm halves its effective key size.",
        rule_id="go-aes128",
    ),
    Finding(
        file=Path("src/utils/hashing.py"),
        line=8,
        snippet="digest = hashlib.sha256(data).hexdigest()",
        language="python",
        algorithm="SHA-256",
        category=Category.HASH_INFO,
        note="Hashing is informational here; SHA-256 is not a key-exchange or signature primitive.",
        rule_id="py-sha256",
    ),
    Finding(
        file=Path("scripts/legacy/checksum.sh"),
        line=4,
        snippet="md5sum \"$FILE\" > \"$FILE.md5\"",
        language="shell",
        algorithm="MD5",
        category=Category.HASH_INFO,
        note="MD5 is cryptographically broken for collision resistance, flagged for awareness even though it predates the PQC discussion.",
        rule_id="sh-md5",
    ),
]


def main() -> None:
    result = ScanResult(findings=FINDINGS)
    output_html = render(result, repo_name="example/demo-repo")

    out_path = Path(__file__).parent / "sample_report.html"
    out_path.write_text(output_html, encoding="utf-8")
    print(f"wrote {out_path} ({len(output_html)} bytes)")
    print(f"score={result.score} grade={result.grade} counts={result.counts}")


if __name__ == "__main__":
    main()
