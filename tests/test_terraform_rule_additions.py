"""Self-contained tests for the Terraform (.tf) rule additions. Does not
touch the shared tests/fixtures/ tree used by test_scanner.py's global
count/score assertions."""
from __future__ import annotations

import tempfile
from pathlib import Path

from pqc_scanner.scanner import scan_path


def test_classical_aws_kms_key_spec_is_detected():
    with tempfile.TemporaryDirectory() as tmp:
        tf_file = Path(tmp) / "main.tf"
        tf_file.write_text(
            """
resource "aws_kms_key" "legacy_signing_key" {
  description              = "Legacy RSA signing key"
  customer_master_key_spec = "RSA_2048"
  key_usage                 = "SIGN_VERIFY"
}
"""
        )

        result = scan_path(Path(tmp))
        rule_ids = {f.rule_id for f in result.findings}
        assert "tf-aws-kms-classical" in rule_ids


def test_mldsa_aws_kms_key_spec_is_detected():
    with tempfile.TemporaryDirectory() as tmp:
        tf_file = Path(tmp) / "main.tf"
        tf_file.write_text(
            """
resource "aws_kms_key" "pq_signing_key" {
  description = "Post-quantum ML-DSA signing key"
  key_spec    = "ML_DSA_65"
  key_usage   = "SIGN_VERIFY"
}
"""
        )

        result = scan_path(Path(tmp))
        rule_ids = {f.rule_id for f in result.findings}
        assert "tf-aws-kms-mldsa" in rule_ids
