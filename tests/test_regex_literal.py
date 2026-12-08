"""Tests for pqc_scanner._regex_literal.required_literals() - the literal-
substring pre-filter scanner.py uses to skip a rule's full regex on a file
that provably cannot match it.

Three layers, from most to least direct:
1. Hand-picked patterns exercising each derivation rule (literal run,
   optional group, alternation, nested group, char class, anchors).
2. A sweep of every real rule's pattern in ALL_RULES: never raises, and
   when a literal is derived, it's cross-checked against every known
   matching snippet for that rule_id from the two rule-addition test files
   that expose their cases as an importable (rule_id, snippet) list.
3. A full end-to-end equivalence check: scanning tests/fixtures/ with the
   filter forced on vs. forced off must produce byte-identical findings -
   the same regression method as a parser rewrite, just applied to an
   optimization instead."""
from __future__ import annotations

from pathlib import Path

import pytest

from pqc_scanner._regex_literal import required_literals
from pqc_scanner.rules import ALL_RULES
from pqc_scanner.scanner import scan_path

FIXTURES = Path(__file__).parent / "fixtures"


# --- 1. Hand-picked derivation-rule cases ---------------------------------

@pytest.mark.parametrize(
    "pattern,expected",
    [
        (r"\bRSA_generate_key(?:_ex)?\s*\(", frozenset({"RSA_generate_key"})),
        (r"\bcrypto_box_keypair\s*\(", frozenset({"crypto_box_keypair"})),
        (r"^foo$", frozenset({"foo"})),
        (r".*bar", frozenset({"bar"})),
        # A SUBPATTERN's own result is one candidate among the sequence's
        # others, not concatenated with the literal run beside it - "abc"
        # and "def" tie at length 3, and the earlier contributor wins ties.
        (r"(abc)def", frozenset({"abc"})),
    ],
)
def test_required_literal_matches_expected(pattern, expected):
    assert required_literals(pattern) == expected


@pytest.mark.parametrize(
    "pattern",
    [
        r"[A-Za-z0-9._-]+",  # pure character class, no literal
        r"a?b?c?",  # every component optional
        r".+",
    ],
)
def test_no_literal_derived_when_none_is_guaranteed(pattern):
    assert required_literals(pattern) is None


def test_optional_group_does_not_contribute_its_own_text():
    # The "_ex" inside (?:_ex)? is never guaranteed present - only the
    # unconditional "RSA_generate_key" prefix is.
    result = required_literals(r"\bRSA_generate_key(?:_ex)?\s*\(")
    assert result == frozenset({"RSA_generate_key"})
    assert "_ex" not in result


def test_alternation_where_every_branch_has_a_literal_unions_them():
    result = required_literals(r"\bfoo_one\(|\bbar_two\(")
    assert result == frozenset({"foo_one(", "bar_two("})


def test_alternation_where_one_branch_has_no_literal_derives_nothing():
    # The second branch (`.*`) could match without "needle" ever appearing.
    result = required_literals(r"needle|.*")
    assert result is None


def test_shared_prefix_before_a_branch_is_still_a_valid_candidate():
    # Both branches start with the same "EC_KEY_" prefix before diverging;
    # that shared prefix is a sound (if less tight than per-branch names)
    # requirement, and it's longer than either branch's own best literal
    # once the trailing "\s*\(" is accounted for, so it wins.
    result = required_literals(r"\bEC_KEY_new\s*\(|\bEC_KEY_generate_key\s*\(")
    assert result == frozenset({"EC_KEY_"})


def test_malformed_pattern_fails_closed_not_with_an_exception():
    assert required_literals("(unbalanced[") is None


# --- 2. Sweep every real rule's pattern -----------------------------------

def test_every_registered_rule_pattern_is_handled_without_raising():
    for rule in ALL_RULES:
        required_literals(rule.pattern)  # must not raise for any real rule


def _known_cases():
    """(rule_id, snippet) pairs from the two rule-addition test files that
    expose their cases as an importable list, rather than inline literals
    scattered through separate test functions."""
    from tests.test_c_rule_additions import CASES as c_cases
    from tests.test_js_rule_additions import CASES as js_cases

    for rule_id, _extension, snippet in c_cases:
        yield rule_id, snippet
    for rule_id, snippet in js_cases:
        yield rule_id, snippet


@pytest.mark.parametrize(
    "rule_id,snippet",
    list(_known_cases()),
    ids=[c[0] for c in _known_cases()],
)
def test_derived_literal_is_present_in_a_known_matching_snippet(rule_id, snippet):
    rules_by_id = {r.id: r for r in ALL_RULES}
    rule = rules_by_id[rule_id]
    literals = required_literals(rule.pattern)
    if literals is None:
        pytest.skip(f"{rule_id} derives no literal filter - nothing to check")
    assert any(candidate in snippet for candidate in literals), (
        f"required_literals({rule.pattern!r}) = {literals!r}, none of which "
        f"appear in the snippet known to match {rule_id!r}: {snippet!r}"
    )


# --- 3. Full end-to-end equivalence over tests/fixtures/ ------------------

def _finding_keys(result):
    return sorted((str(f.file), f.line, f.rule_id) for f in result.findings)


def test_fixtures_scan_is_identical_with_literal_filter_forced_off(monkeypatch):
    with_filter = scan_path(FIXTURES)

    # Force every rule's filter off so scanner.py falls back to its old,
    # unconditional finditer behavior - same code path as before this
    # optimization existed. models.py imports required_literals by name
    # (`from ._regex_literal import required_literals`), so the name to
    # patch is models.required_literals, not _regex_literal's own - the
    # cached_property calls whatever models.py's own module-level name
    # currently points to, not a fresh lookup into _regex_literal.
    monkeypatch.setattr("pqc_scanner.models.required_literals", lambda pattern: None)
    for rule in ALL_RULES:
        if "literal_filter" in rule.__dict__:
            del rule.__dict__["literal_filter"]  # drop the cached_property's cache
    without_filter = scan_path(FIXTURES)

    assert _finding_keys(with_filter) == _finding_keys(without_filter)
    assert with_filter.skipped_large_files == without_filter.skipped_large_files
    assert with_filter.truncated_findings == without_filter.truncated_findings

    # Clean up the cache we just blew away so later tests in the same
    # process see the real filter again.
    for rule in ALL_RULES:
        rule.__dict__.pop("literal_filter", None)
