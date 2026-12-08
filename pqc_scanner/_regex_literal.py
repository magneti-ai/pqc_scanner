"""Best-effort extraction of a literal substring that is *provably*
required to appear verbatim in any text a given regex pattern can match -
used by scanner.py as a cheap `in` check before handing a file's text to a
rule's full compiled regex. Every rule in this project's rule files is a
`\\b`-anchored API name or keyword, optionally wrapped in whitespace/
punctuation and simple `(?:...)` grouping/alternation - no lookaround,
backreferences, or inline flags appear anywhere in rules/*.py (verified by
grep when this was written). That constrained grammar is what makes a
hand-rolled, deliberately conservative walk of re's own parse tree safe
here: every node type this module does not explicitly recognize makes it
give up (return None) rather than guess, and the whole thing is wrapped in
a blanket try/except as a second line of defense - the worst this can ever
do is skip the optimization, never skip a real match. See
required_literals()'s docstring for the derivation rules themselves.
"""
from __future__ import annotations

from typing import Optional

try:
    from re import _parser as _parser_module  # Python 3.11+: public-ish rename
except ImportError:  # pragma: no cover - only hit on Python 3.10
    import sre_parse as _parser_module  # type: ignore[import-not-found]

# A derived literal shorter than this is kept out of the final result: an
# `in` check against a 1-2 character literal filters out so few files that
# it isn't worth the (tiny but nonzero) extra work on every file scanned.
_MIN_LITERAL_LENGTH = 3


def required_literals(pattern: str) -> Optional[frozenset[str]]:
    """Return a frozenset of literal strings such that *at least one* of
    them is guaranteed to appear verbatim in any text `pattern` matches -
    or None if no such guarantee could be derived (not an error: plenty of
    real patterns here are legitimately unanchored by any literal, e.g. a
    bare character class, and plenty more just use regex syntax this
    deliberately small walker doesn't bother handling).

    Derivation rules, applied to re's own parsed node sequence:
    - A run of consecutive LITERAL nodes becomes one candidate string (the
      concatenation reads a longer, more selective substring than checking
      each character separately would).
    - AT (\\b, ^, $) is zero-width and skipped; it neither contributes nor
      invalidates a candidate.
    - A quantified node (MAX_REPEAT/MIN_REPEAT) only contributes its
      sub-pattern's candidates when its minimum repeat count is >= 1 - an
      optional (`?`, `*`) group might not be present at all, so nothing
      inside it can be guaranteed.
    - A SUBPATTERN (capturing or named group) recurses into its own
      sub-sequence and contributes whatever that sequence derives.
    - Within one sequence, *any single* contributing node already proves
      the whole sequence matched text contains one of its candidates
      (every node's matched text is part of the larger match) - so the
      sequence's result is simply the best (longest-minimum-length) single
      contributor found, not a merge of all of them.
    - A BRANCH (top-level `|` alternation) requires *every* branch to
      independently derive a non-None candidate set - if even one branch
      has no guaranteed literal, the whole alternation doesn't either,
      since that branch could match without any candidate being present.
      When every branch does derive one, the branch's result is the union
      of all of them (whichever branch actually matched, its own
      candidates - a subset of the union - are guaranteed present).
    - Anything else (IN/character classes, ANY, and whatever this module
      doesn't explicitly list) contributes nothing, but does not poison an
      otherwise-valid sequence result - it just isn't used as a candidate.
    """
    try:
        parsed = _parser_module.parse(pattern)
        candidates = _sequence_literal(list(parsed.data))
    except Exception:
        return None
    if not candidates:
        return None
    filtered = frozenset(s for s in candidates if len(s) >= _MIN_LITERAL_LENGTH)
    return filtered or None


def _sequence_literal(seq) -> Optional[frozenset[str]]:
    best: Optional[frozenset[str]] = None
    run: list[str] = []

    def flush() -> None:
        nonlocal best, run
        if run:
            _consider("".join(run))
            run = []

    def _consider(candidate_or_set) -> None:
        nonlocal best
        if candidate_or_set is None:
            return
        candidates = (
            candidate_or_set
            if isinstance(candidate_or_set, frozenset)
            else frozenset({candidate_or_set})
        )
        if not candidates:
            return
        if best is None or min(len(s) for s in candidates) > min(len(s) for s in best):
            best = candidates

    for op, av in seq:
        if op == _parser_module.LITERAL:
            run.append(chr(av))
            continue
        # Any non-literal node ends the current literal run before being
        # handled on its own, so adjacent literals merge but nothing
        # spanning a gap (a class, group, or repeat) pretends to be one
        # contiguous substring.
        flush()
        if op == _parser_module.AT:
            continue
        elif op == _parser_module.SUBPATTERN:
            sub_seq = av[-1]
            _consider(_sequence_literal(list(sub_seq)))
        elif op in (_parser_module.MAX_REPEAT, _parser_module.MIN_REPEAT):
            min_count, _max_count, sub_seq = av
            if min_count >= 1:
                _consider(_sequence_literal(list(sub_seq)))
        elif op == _parser_module.BRANCH:
            _, branches = av
            branch_results = [_sequence_literal(list(b)) for b in branches]
            if branches and all(r is not None for r in branch_results):
                union: set[str] = set()
                for r in branch_results:
                    union |= r
                _consider(frozenset(union))
        # IN (character class), ANY ('.'), and anything else this walker
        # doesn't recognize contributes nothing - safe by construction,
        # since `best` only ever holds something this function actually
        # proved.
    flush()
    return best
