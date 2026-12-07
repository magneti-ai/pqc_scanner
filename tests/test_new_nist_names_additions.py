"""Tests for the new HQC/Classic McEliece (Java BCPQC) and native
SLH-DSA (OpenSSL 3.5+) detection rules. Self-contained: writes its own
temp files rather than touching tests/fixtures/."""
from __future__ import annotations

import tempfile
from pathlib import Path

from pqc_scanner.models import Category
from pqc_scanner.scanner import scan_path


def test_java_bc_additional_pqc_detects_hqc_keygen():
    with tempfile.TemporaryDirectory() as tmp:
        java_file = Path(tmp) / "Example.java"
        java_file.write_text(
            'KeyPairGenerator kpg = KeyPairGenerator.getInstance("HQC", "BCPQC");\n'
        )
        result = scan_path(Path(tmp))
        matches = [f for f in result.findings if f.rule_id == "java-bc-additional-pqc"]
        assert len(matches) == 1
        assert matches[0].category == Category.PQC_READY


def test_c_openssl_native_slhdsa_detects_slh_dsa_string():
    with tempfile.TemporaryDirectory() as tmp:
        c_file = Path(tmp) / "example.c"
        c_file.write_text(
            'EVP_PKEY *pkey = EVP_PKEY_Q_keygen(NULL, NULL, "SLH-DSA-SHA2-128s");\n'
        )
        result = scan_path(Path(tmp))
        matches = [f for f in result.findings if f.rule_id == "c-openssl-native-slhdsa"]
        assert len(matches) == 1
        assert matches[0].category == Category.PQC_READY
