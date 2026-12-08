"""Tests for kotlin_rules.py: Kotlin's RULES are derived from java_rules.py
(JCA calls are textually identical between the two languages), except for
java-bc-lightweight-classical-keygen, which requires Java's `new` keyword
- a keyword Kotlin doesn't have. Self-contained: writes its own snippets
to temp files rather than touching tests/fixtures/ (which already carries
one end-to-end fixture, exercised by test_scanner.py)."""
from __future__ import annotations

import tempfile
from pathlib import Path

from pqc_scanner.rules.java_rules import RULES as JAVA_RULES
from pqc_scanner.rules.kotlin_rules import RULES as KOTLIN_RULES
from pqc_scanner.scanner import scan_path


def _scan_snippet(snippet: str):
    with tempfile.TemporaryDirectory() as tmp:
        path = Path(tmp) / "Crypto.kt"
        path.write_text(snippet)
        return scan_path(Path(tmp))


def test_kotlin_rules_are_derived_one_to_one_from_java_rules():
    assert len(KOTLIN_RULES) == len(JAVA_RULES)
    assert {r.id for r in KOTLIN_RULES} == {
        r.id.replace("java-", "kotlin-", 1) for r in JAVA_RULES
    }
    assert all(r.language == "kotlin" for r in KOTLIN_RULES)


def test_kotlin_rsa_keygen_matches_the_same_jca_call_as_java():
    result = _scan_snippet(
        """
import java.security.KeyPairGenerator

fun generate(): java.security.KeyPair {
    val kpg = KeyPairGenerator.getInstance("RSA")
    return kpg.generateKeyPair()
}
"""
    )
    assert any(f.rule_id == "kotlin-rsa-keygen" for f in result.findings)


def test_kotlin_bc_lightweight_keygen_matches_without_the_new_keyword():
    """The one rule that needed its pattern rewritten for Kotlin, not just
    retagged: Kotlin constructor calls never use `new`."""
    result = _scan_snippet(
        """
fun generate(): ECKeyPairGenerator {
    return ECKeyPairGenerator()
}
"""
    )
    assert any(
        f.rule_id == "kotlin-bc-lightweight-classical-keygen" for f in result.findings
    )


def test_unmodified_java_pattern_would_not_have_matched_kotlin_syntax():
    """Proves the override in kotlin_rules.py was necessary, not just
    harmless caution: the *Java* pattern for this same rule - which
    requires a literal `new` - does not match the Kotlin constructor-call
    syntax used above."""
    java_rule = next(r for r in JAVA_RULES if r.id == "java-bc-lightweight-classical-keygen")
    import re

    assert re.search(java_rule.pattern, "return ECKeyPairGenerator()") is None
