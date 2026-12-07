"""Tests for the new Java detection rules covering RSA/ECDSA signing,
EdDSA, XDH, Android Keystore, Bouncy Castle lightweight API, JWT libraries,
and cloud KMS classical key specs. Self-contained: writes its own snippets
to temp files rather than touching tests/fixtures/."""
import tempfile
from pathlib import Path

from pqc_scanner.scanner import scan_path

SNIPPETS = {
    "java-rsa-signature": """
import java.security.Signature;
public class Signer {
    void sign() throws Exception {
        Signature sig = Signature.getInstance("SHA256withRSA");
    }
}
""",
    "java-ecdsa-signature-other-forms": """
import java.security.Signature;
public class Verifier {
    void verify() throws Exception {
        Signature sig = Signature.getInstance("NONEwithECDSA");
    }
}
""",
    "java-eddsa": """
import java.security.KeyPairGenerator;
public class EdKeys {
    void gen() throws Exception {
        KeyPairGenerator kpg = KeyPairGenerator.getInstance("Ed25519");
    }
}
""",
    "java-xdh": """
import java.security.KeyAgreement;
public class XdhExchange {
    void agree() throws Exception {
        KeyAgreement ka = KeyAgreement.getInstance("XDH");
    }
}
""",
    "java-keyfactory-classical": """
import java.security.KeyFactory;
public class KeyLoader {
    void load() throws Exception {
        KeyFactory kf = KeyFactory.getInstance("RSA");
    }
}
""",
    "java-android-keystore-classical": """
import android.security.keystore.KeyProperties;
import java.security.KeyPairGenerator;
public class AndroidKeys {
    void gen() throws Exception {
        KeyPairGenerator kpg = KeyPairGenerator.getInstance(KeyProperties.KEY_ALGORITHM_EC, "AndroidKeyStore");
    }
}
""",
    "java-jjwt-classical-alg": """
import io.jsonwebtoken.SignatureAlgorithm;
public class JwtSigner {
    void sign() {
        SignatureAlgorithm alg = SignatureAlgorithm.RS256;
    }
}
""",
    "java-nimbus-jwsalgorithm-classical": """
import com.nimbusds.jose.JWSAlgorithm;
public class JwsSigner {
    void sign() {
        JWSAlgorithm alg = JWSAlgorithm.ES256;
    }
}
""",
    "java-bc-lightweight-classical-keygen": """
import org.bouncycastle.crypto.generators.RSAKeyPairGenerator;
public class BcKeys {
    void gen() {
        RSAKeyPairGenerator gen = new RSAKeyPairGenerator();
    }
}
""",
    "java-aws-kms-classical": """
import software.amazon.awssdk.services.kms.model.KeySpec;
public class KmsKeys {
    void create() {
        KeySpec spec = KeySpec.RSA_2048;
    }
}
""",
    "java-gcp-kms-classical": """
import com.google.cloud.kms.v1.CryptoKeyVersion.CryptoKeyVersionAlgorithm;
public class GcpKmsKeys {
    void create() {
        CryptoKeyVersionAlgorithm alg = CryptoKeyVersionAlgorithm.EC_SIGN_P256_SHA256;
    }
}
""",
}


def _rule_ids_for(snippet: str) -> set[str]:
    with tempfile.TemporaryDirectory() as tmp:
        path = Path(tmp) / "Sample.java"
        path.write_text(snippet)
        result = scan_path(Path(tmp))
        return {f.rule_id for f in result.findings}


def test_all_new_rule_ids_are_registered():
    from pqc_scanner.rules import ALL_RULES

    ids = {r.id for r in ALL_RULES}
    for rule_id in SNIPPETS:
        assert rule_id in ids, f"{rule_id} missing from ALL_RULES"


def test_java_rsa_signature():
    assert "java-rsa-signature" in _rule_ids_for(SNIPPETS["java-rsa-signature"])


def test_java_ecdsa_signature_other_forms():
    assert "java-ecdsa-signature-other-forms" in _rule_ids_for(
        SNIPPETS["java-ecdsa-signature-other-forms"]
    )


def test_java_eddsa():
    assert "java-eddsa" in _rule_ids_for(SNIPPETS["java-eddsa"])


def test_java_xdh():
    assert "java-xdh" in _rule_ids_for(SNIPPETS["java-xdh"])


def test_java_keyfactory_classical():
    assert "java-keyfactory-classical" in _rule_ids_for(SNIPPETS["java-keyfactory-classical"])


def test_java_android_keystore_classical():
    assert "java-android-keystore-classical" in _rule_ids_for(
        SNIPPETS["java-android-keystore-classical"]
    )


def test_java_jjwt_classical_alg():
    assert "java-jjwt-classical-alg" in _rule_ids_for(SNIPPETS["java-jjwt-classical-alg"])


def test_java_nimbus_jwsalgorithm_classical():
    assert "java-nimbus-jwsalgorithm-classical" in _rule_ids_for(
        SNIPPETS["java-nimbus-jwsalgorithm-classical"]
    )


def test_java_bc_lightweight_classical_keygen():
    assert "java-bc-lightweight-classical-keygen" in _rule_ids_for(
        SNIPPETS["java-bc-lightweight-classical-keygen"]
    )


def test_java_aws_kms_classical():
    assert "java-aws-kms-classical" in _rule_ids_for(SNIPPETS["java-aws-kms-classical"])


def test_java_gcp_kms_classical():
    assert "java-gcp-kms-classical" in _rule_ids_for(SNIPPETS["java-gcp-kms-classical"])
