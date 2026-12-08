"""Kotlin detection rules.

Kotlin's interop with the JCA (javax.crypto / java.security) is textually
identical to Java's - `KeyPairGenerator.getInstance("RSA")` is the same
call in both languages - so every java_rules.py pattern built on a JCA
method call, an enum constant, or a provider class name applies to Kotlin
source unchanged. Rather than hand-duplicating that whole rule set, this
module derives Kotlin's RULES from java_rules.RULES directly, retagging
id/language so findings report accurately as Kotlin rather than Java.

The one pattern that does NOT carry over unchanged is
java-bc-lightweight-classical-keygen: it requires the literal `new`
keyword (`\\bnew\\s+RSAKeyPairGenerator\\s*\\(`), and Kotlin has no `new`
keyword at all - constructor calls look like `RSAKeyPairGenerator()`
directly. Blindly copying that pattern would ship a rule that can never
match real Kotlin source. It's rewritten below with the `new` requirement
dropped instead of silently losing that coverage (or shipping a dead
rule) for Kotlin.
"""
from __future__ import annotations

from ..models import Rule
from . import register
from .java_rules import RULES as _JAVA_RULES

_NEW_KEYWORD_OVERRIDE_ID = "java-bc-lightweight-classical-keygen"
_KOTLIN_CONSTRUCTOR_PATTERN = (
    r"\b(?:RSAKeyPairGenerator|ECKeyPairGenerator|DSAKeyPairGenerator|"
    r"Ed25519KeyPairGenerator|X25519KeyPairGenerator)\s*\("
)

RULES: list[Rule] = [
    Rule(
        id=rule.id.replace("java-", "kotlin-", 1),
        language="kotlin",
        pattern=(
            _KOTLIN_CONSTRUCTOR_PATTERN
            if rule.id == _NEW_KEYWORD_OVERRIDE_ID
            else rule.pattern
        ),
        algorithm=rule.algorithm,
        category=rule.category,
        note=rule.note,
    )
    for rule in _JAVA_RULES
]
register(RULES)
