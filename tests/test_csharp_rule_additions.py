"""Rule-specific tests for the new C# detection coverage added in
csharp_rules.py (legacy CSP/CNG ctors, native .NET 10 PQC types, modern
hash APIs, raw CNG, JWT signing, cloud KMS, and BouncyCastle lightweight
generators). Each test writes a small realistic C# snippet to its own
temp dir and asserts the expected rule_id fires on it.

Self-contained: does not touch tests/fixtures/ or any existing test.
"""
from __future__ import annotations

import tempfile
from pathlib import Path

import pytest

from pqc_scanner.scanner import scan_path

SNIPPETS: dict[str, str] = {
    "cs-rsa-legacy-ctor": "var rsa = new RSACryptoServiceProvider(2048);",
    "cs-dsa-legacy-ctor": "var dsa = new DSACryptoServiceProvider(1024);",
    "cs-ecdsa-legacy-ctor": "var ecdsa = new ECDsaCng(256);",
    "cs-ecdh-legacy-ctor": "var ecdh = new ECDiffieHellmanCng(256);",
    "cs-aes-legacy-ctor": "var aes = new AesCryptoServiceProvider();",
    "cs-dotnet-slhdsa": "var key = SlhDsa.GenerateKey(SlhDsaAlgorithm.SlhDsaSha2_128s);",
    "cs-dotnet-compositemldsa": (
        "var key = CompositeMLDsa.GenerateKey(CompositeMLDsaAlgorithm.MLDsa44WithRSA2048Pss);"
    ),
    "cs-hash-hashdata": "var digest = SHA256.HashData(payload);",
    "cs-hash-incrementalhash": (
        "var inc = IncrementalHash.CreateHash(HashAlgorithmName.SHA256);"
    ),
    "cs-cngkey-create-classical": "var key = CngKey.Create(CngAlgorithm.Rsa);",
    "cs-jwt-identitymodel-classical": (
        "var creds = new SigningCredentials(securityKey, SecurityAlgorithms.RsaSha256);"
    ),
    "cs-azure-keyvault-classical": (
        'var options = new CreateRsaKeyOptions("myKey", hardwareProtected: false);'
    ),
    "cs-aws-kms-classical": "var spec = KeySpec.RSA_2048;",
    "cs-aws-kms-mldsa": "var spec = KeySpec.ML_DSA_44;",
    "cs-bouncycastle-lightweight-classical": "var gen = new RSAKeyPairGenerator();",
    "cs-bouncycastle-ed25519-x25519": "var gen = new Ed25519KeyPairGenerator();",
}


@pytest.mark.parametrize("rule_id", sorted(SNIPPETS))
def test_rule_fires_on_realistic_snippet(rule_id: str):
    snippet = SNIPPETS[rule_id]
    code = f"""
using System.Security.Cryptography;

namespace Example
{{
    public class Example
    {{
        public void Run()
        {{
            {snippet}
        }}
    }}
}}
"""
    with tempfile.TemporaryDirectory() as tmp:
        cs_file = Path(tmp) / "Example.cs"
        cs_file.write_text(code, encoding="utf-8")

        result = scan_path(Path(tmp))

        matching = [f for f in result.findings if f.rule_id == rule_id]
        assert matching, (
            f"expected rule {rule_id!r} to fire on snippet: {snippet!r}; "
            f"got rule_ids={[f.rule_id for f in result.findings]}"
        )
