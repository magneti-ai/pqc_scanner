"""Tests for pqc_scanner.models.remediation_for - the "what do I migrate
this to?" heuristic for a classical finding - and for its surfacing in the
HTML report, the terminal report's Note-column text, and the JSON payload.
"""
from __future__ import annotations

from pqc_scanner.cli import _endpoint_json_payload, _json_payload
from pqc_scanner.models import (
    Category,
    EndpointFinding,
    EndpointScanResult,
    Finding,
    ScanResult,
    remediation_for,
)
from pqc_scanner.report.html import render, render_endpoint
from pqc_scanner.report.terminal import _note_text


def _finding(algorithm: str, category: Category, note: str = "") -> Finding:
    return Finding(
        file="src/crypto.py",
        line=1,
        snippet="",
        language="python",
        algorithm=algorithm,
        category=category,
        note=note,
        rule_id="test-rule",
    )


def test_rsa_signing_context_recommends_ml_dsa():
    f = _finding("RSASSA-PSS", Category.CLASSICAL_NOT_PQ_SAFE, note="RSA signature scheme.")
    assert remediation_for(f) == "Replace with ML-DSA (Dilithium) for signing."


def test_rsa_encryption_context_recommends_ml_kem():
    f = _finding("RSA-OAEP", Category.CLASSICAL_NOT_PQ_SAFE, note="RSA encryption padding.")
    assert remediation_for(f) == "Replace with ML-KEM (Kyber) for key establishment."


def test_bare_rsa_with_no_signing_or_encryption_signal_gets_combined_answer():
    f = _finding("RSA", Category.CLASSICAL_NOT_PQ_SAFE, note="RSA key generation.")
    assert remediation_for(f) == (
        "Replace with ML-DSA for signing or ML-KEM for key exchange, depending "
        "on how this key is used."
    )


def test_ecdsa_recommends_ml_dsa_or_slh_dsa():
    f = _finding("ECDSA", Category.CLASSICAL_NOT_PQ_SAFE, note="Elliptic curve signature.")
    assert remediation_for(f) == "Replace with ML-DSA (Dilithium) or SLH-DSA (SPHINCS+) for signing."


def test_ed25519_recommends_ml_dsa_or_slh_dsa():
    f = _finding("Ed25519", Category.CLASSICAL_NOT_PQ_SAFE, note="EdDSA signature.")
    assert remediation_for(f) == "Replace with ML-DSA (Dilithium) or SLH-DSA (SPHINCS+) for signing."


def test_ecdh_recommends_ml_kem():
    f = _finding("ECDH", Category.CLASSICAL_NOT_PQ_SAFE, note="Elliptic curve Diffie-Hellman.")
    assert remediation_for(f) == "Replace with ML-KEM (Kyber) for key establishment."


def test_x25519_recommends_ml_kem():
    f = _finding("X25519", Category.CLASSICAL_NOT_PQ_SAFE, note="Curve25519 key exchange.")
    assert remediation_for(f) == "Replace with ML-KEM (Kyber) for key establishment."


def test_dsa_recommends_ml_dsa():
    f = _finding("DSA", Category.CLASSICAL_NOT_PQ_SAFE, note="Digital Signature Algorithm.")
    assert remediation_for(f) == "Replace with ML-DSA (Dilithium)."


def test_unmatched_classical_algorithm_gets_generic_fallback():
    f = _finding("Some Future Classical Scheme", Category.CLASSICAL_NOT_PQ_SAFE, note="Not a known keyword.")
    assert remediation_for(f) == (
        "Replace with a NIST-standardized post-quantum algorithm (ML-KEM for "
        "key exchange, ML-DSA or SLH-DSA for signing), chosen by how this "
        "algorithm is used here."
    )


def test_non_classical_categories_get_no_remediation():
    for category in (
        Category.PQC_READY,
        Category.SYMMETRIC_OK,
        Category.HASH_INFO,
        Category.INFO,
    ):
        f = _finding("RSA", category)  # algorithm text is irrelevant once category isn't classical
        assert remediation_for(f) is None


def test_endpoint_finding_also_gets_remediation():
    f = EndpointFinding(
        host="edge-01.example.com",
        port=22,
        source="sshd_config",
        algorithm="diffie-hellman-group14-sha256",
        category=Category.CLASSICAL_NOT_PQ_SAFE,
        note="Classical Diffie-Hellman key exchange.",
        rule_id="ssh-dh-group14",
    )
    assert remediation_for(f) == "Replace with ML-KEM (Kyber) for key establishment."


def test_html_report_shows_migration_line_for_classical_finding():
    result = ScanResult(
        findings=[_finding("ECDSA", Category.CLASSICAL_NOT_PQ_SAFE, note="Elliptic curve signature.")],
        root=None,
    )
    out = render(result)
    assert "Migrate" in out
    assert "ML-DSA (Dilithium) or SLH-DSA (SPHINCS+) for signing" in out


def test_html_report_shows_no_migration_line_for_pqc_ready_finding():
    result = ScanResult(
        findings=[_finding("ML-KEM-768", Category.PQC_READY, note="Post-quantum key encapsulation.")],
        root=None,
    )
    out = render(result)
    assert "Migrate" not in out


def test_html_endpoint_report_shows_migration_line():
    result = EndpointScanResult(
        host="edge-01.example.com",
        findings=[
            EndpointFinding(
                host="edge-01.example.com",
                port=443,
                source="tls:443",
                algorithm="ECDHE-RSA-AES256-GCM-SHA384",
                category=Category.CLASSICAL_NOT_PQ_SAFE,
                note="Classical key exchange cipher suite.",
                rule_id="tls-classical-suite",
            ),
        ],
    )
    out = render_endpoint(result)
    assert "Migrate" in out
    assert "ML-KEM (Kyber) for key establishment" in out


def test_terminal_note_text_appends_migration_line_for_classical_finding():
    f = _finding("DSA", Category.CLASSICAL_NOT_PQ_SAFE, note="Digital Signature Algorithm.")
    text = _note_text(f)
    plain = text.plain if hasattr(text, "plain") else text
    assert "Digital Signature Algorithm." in plain
    assert "Migrate: Replace with ML-DSA (Dilithium)." in plain


def test_terminal_note_text_is_plain_note_for_non_classical_finding():
    f = _finding("ML-DSA-65", Category.PQC_READY, note="Post-quantum signature.")
    text = _note_text(f)
    assert text == "Post-quantum signature."


def test_json_payload_includes_remediation_key():
    result = ScanResult(
        findings=[
            _finding("ECDSA", Category.CLASSICAL_NOT_PQ_SAFE, note="Elliptic curve signature."),
            _finding("ML-KEM-768", Category.PQC_READY, note="Post-quantum key encapsulation."),
        ],
        root=None,
    )
    payload = _json_payload(result)
    by_algorithm = {f["algorithm"]: f for f in payload["findings"]}
    assert by_algorithm["ECDSA"]["remediation"] == (
        "Replace with ML-DSA (Dilithium) or SLH-DSA (SPHINCS+) for signing."
    )
    assert by_algorithm["ML-KEM-768"]["remediation"] is None


def test_endpoint_json_payload_includes_remediation_key():
    result = EndpointScanResult(
        host="edge-01.example.com",
        findings=[
            EndpointFinding(
                host="edge-01.example.com",
                port=22,
                source="sshd_config",
                algorithm="diffie-hellman-group14-sha256",
                category=Category.CLASSICAL_NOT_PQ_SAFE,
                note="Classical Diffie-Hellman key exchange.",
                rule_id="ssh-dh-group14",
            ),
        ],
    )
    payload = _endpoint_json_payload(result)
    assert payload["findings"][0]["remediation"] == "Replace with ML-KEM (Kyber) for key establishment."
