from __future__ import annotations
from ..models import Category, Rule
from . import register

RULES: list[Rule] = [
    Rule(
        id="tf-aws-kms-classical",
        language="terraform",
        pattern=r'(?:customer_master_key_spec|key_spec)\s*=\s*"(?:RSA_\d{4}|ECC_[A-Z0-9_]+)"',
        algorithm="RSA/ECC (AWS KMS key_spec, Terraform)",
        category=Category.CLASSICAL_NOT_PQ_SAFE,
        note="An AWS KMS key provisioned in Terraform with an RSA or ECC key spec is still classical key material, and Shor's algorithm breaks it the same way regardless of the HSM protecting it - and this is visible before the key is ever deployed.",
    ),
    Rule(
        id="tf-aws-kms-mldsa",
        language="terraform",
        pattern=r'(?:customer_master_key_spec|key_spec)\s*=\s*"ML_DSA_(?:44|65|87)"',
        algorithm="ML-DSA (AWS KMS key_spec, Terraform)",
        category=Category.PQC_READY,
        note="AWS KMS now offers ML-DSA key specs directly in Terraform, a NIST-standardized post-quantum signature scheme with no known efficient quantum attack, managed the same way as its classical RSA/ECC keys.",
    ),
]
register(RULES)
