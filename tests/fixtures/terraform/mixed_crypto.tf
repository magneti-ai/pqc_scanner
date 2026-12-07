resource "aws_kms_key" "legacy_signing_key" {
  description              = "Legacy RSA signing key"
  customer_master_key_spec = "RSA_2048"
  key_usage                 = "SIGN_VERIFY"
}

resource "aws_kms_key" "pq_signing_key" {
  description = "Post-quantum ML-DSA signing key"
  key_spec    = "ML_DSA_65"
  key_usage   = "SIGN_VERIFY"
}
