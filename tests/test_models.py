"""Tests for pqc_scanner.models.Rule.compiled: patterns are compiled once
and reused, not recompiled on every access, and compilation doesn't change
what a pattern matches."""
from __future__ import annotations

import re

from pqc_scanner.models import Category, Rule


def _rule(pattern: str) -> Rule:
    return Rule(
        id="test-rule",
        language="python",
        pattern=pattern,
        algorithm="Test",
        category=Category.CLASSICAL_NOT_PQ_SAFE,
        note="test",
    )


def test_compiled_matches_the_same_text_as_the_raw_pattern():
    rule = _rule(r"\brsa\.generate_private_key\s*\(")
    text = "key = rsa.generate_private_key(key_size=2048)"

    raw_match = re.search(rule.pattern, text, re.MULTILINE)
    compiled_match = rule.compiled.search(text)

    assert raw_match is not None
    assert compiled_match is not None
    assert raw_match.span() == compiled_match.span()


def test_compiled_is_cached_not_recompiled_on_every_access():
    rule = _rule(r"foo")

    assert rule.compiled is rule.compiled
