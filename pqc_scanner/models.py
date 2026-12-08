"""Shared data model. Every rule file, the scanner engine, and every report
renderer import from here and nowhere else for these types."""
from __future__ import annotations

import functools
import re
from dataclasses import dataclass, field
from enum import Enum
from pathlib import Path
from typing import Optional

from ._regex_literal import required_literals


class Category(str, Enum):
    CLASSICAL_NOT_PQ_SAFE = "classical_not_pq_safe"
    PQC_READY = "pqc_ready"
    SYMMETRIC_OK = "symmetric_ok"
    HASH_INFO = "hash_info"
    INFO = "info"  # pure metadata, not a quantum-risk judgment (e.g. a version string)


# Category display order: CLASSICAL_NOT_PQ_SAFE leads, because the whole
# point of this tool's output is to put those findings in front of the
# reader first. Single source of truth for cli.py, report/terminal.py, and
# report/html.py, which each used to define their own identical copy of
# this list - nothing but a comment in each kept the three in sync, so
# adding/reordering a category only had to be missed in one of them to
# make the CLI's JSON sort order silently disagree with what the terminal/
# HTML reports show.
CATEGORY_ORDER: tuple[Category, ...] = (
    Category.CLASSICAL_NOT_PQ_SAFE,
    Category.PQC_READY,
    Category.SYMMETRIC_OK,
    Category.HASH_INFO,
)

# Category.INFO (pure metadata, e.g. an OpenSSL version string) is only
# ever produced by EndpointFinding, never by the local-scan Finding/Rule
# pipeline - so it's appended here rather than folded into CATEGORY_ORDER
# itself, same split the three call sites above already made independently.
ENDPOINT_CATEGORY_ORDER: tuple[Category, ...] = CATEGORY_ORDER + (Category.INFO,)


@dataclass(frozen=True)
class Rule:
    id: str
    language: str
    pattern: str
    algorithm: str
    category: Category
    note: str

    @functools.cached_property
    def compiled(self) -> re.Pattern:
        """`pattern` compiled once, on first use, and reused for every file
        scanner.py matches it against afterwards - across a large/
        multi-language scan, calling re.finditer(rule.pattern, ...)
        directly instead relies on the stdlib re module's own internal
        compiled-pattern cache (bounded size) to avoid recompiling the same
        pattern repeatedly, which stops holding once enough distinct
        patterns are in rotation at once - this project registers 1000+
        Rules across 9 language files, comfortably past that bound. A
        cached_property works here despite Rule being a frozen dataclass:
        it writes directly into the instance's __dict__, bypassing frozen's
        overridden __setattr__."""
        return re.compile(self.pattern, re.MULTILINE)

    @functools.cached_property
    def literal_filter(self) -> Optional[frozenset[str]]:
        """A cheap pre-check for scanner.py: when this is not None, at
        least one of its strings is guaranteed to appear verbatim in any
        text `compiled` can match, so a file whose text contains none of
        them can skip straight past this rule without running the full
        regex at all. None means no such guarantee could be derived -
        scanner.py then falls back to always running the regex, exactly
        as if this didn't exist. See _regex_literal.required_literals for
        how (and how conservatively) that guarantee is derived."""
        return required_literals(self.pattern)


@dataclass
class Finding:
    file: Path
    line: int
    snippet: str
    language: str
    algorithm: str
    category: Category
    note: str
    rule_id: str


def _counts(findings: list) -> dict[Category, int]:
    counts = {c: 0 for c in Category}
    for f in findings:
        counts[f.category] += 1
    return counts


def _score(counts: dict[Category, int]) -> Optional[float]:
    """0-100 quantum readiness score. None if no relevant crypto was found."""
    risky = counts[Category.CLASSICAL_NOT_PQ_SAFE]
    ready = counts[Category.PQC_READY]
    relevant = risky + ready
    if relevant == 0:
        return None
    return round(100 * ready / relevant, 1)


def _grade(score: Optional[float]) -> str:
    if score is None:
        return "N/A"
    if score >= 90:
        return "A"
    if score >= 75:
        return "B"
    if score >= 50:
        return "C"
    if score >= 25:
        return "D"
    return "F"


@dataclass
class ScanResult:
    findings: list[Finding] = field(default_factory=list)
    root: Optional[Path] = None
    # Files skipped outright for being over scanner.py's MAX_FILE_SIZE_BYTES
    # cap (minified bundles, generated data files with a source extension,
    # ...) - these produce no Findings at all, so without this count a scan
    # that silently skipped a huge file would look identical to one that
    # read it and found nothing.
    skipped_large_files: int = 0
    # Matches suppressed by scanner.py's per-(file, rule) cap once a single
    # rule has already produced MAX_FINDINGS_PER_RULE_PER_FILE findings from
    # one file (a templated/loop-generated file calling the same risky API
    # hundreds of times) - counted so the report can say "there's more here
    # than what's listed" instead of just truncating silently.
    truncated_findings: int = 0

    @property
    def counts(self) -> dict[Category, int]:
        return _counts(self.findings)

    @property
    def score(self) -> Optional[float]:
        return _score(self.counts)

    @property
    def grade(self) -> str:
        return _grade(self.score)


@dataclass
class EndpointFinding:
    """A finding from probing a live endpoint rather than reading source.

    `source` identifies where this came from on the remote end, e.g.
    "openssl_version", "sshd_config", or "tls:443" - there is no file/line,
    since nothing here came from a source file."""

    host: str
    port: Optional[int]
    source: str
    algorithm: str
    category: Category
    note: str
    rule_id: str


# remediation_for() below answers "what do I migrate this to?" for a
# classical finding - the one thing the per-rule `note` field never says.
# It's a keyword classifier over the finding's own `algorithm`/`note` text
# rather than a structured lookup, because no rule file tags a classical
# algorithm with how it's used (signing vs. key exchange) - that
# information, when it exists at all, is only present as incidental words
# in those two free-text fields (e.g. "RSASSA", "OAEP", "sign"). That makes
# this inherently a best-effort heuristic, not an authoritative mapping: an
# algorithm name that could plausibly be either (bare "RSA" with no other
# signal) gets a combined answer instead of a guess. Order matters - each
# tuple is checked in sequence and the first match wins, so more specific
# keyword sets (ECDSA, Ed25519) must come before the more generic ones they
# could otherwise be shadowed by (bare "DSA").
_REMEDIATION_RULES: tuple[tuple[frozenset, str], ...] = (
    (
        frozenset({"ecdh", "x25519", "x448", "diffie-hellman", "diffiehellman", "dhe"}),
        "Replace with ML-KEM (Kyber) for key establishment.",
    ),
    (
        frozenset({"ecdsa", "ed25519", "ed448", "eddsa"}),
        "Replace with ML-DSA (Dilithium) or SLH-DSA (SPHINCS+) for signing.",
    ),
    (
        frozenset({"dsa"}),
        "Replace with ML-DSA (Dilithium).",
    ),
    (
        frozenset({"rsassa", "pss", "signature", "signing"}),
        "Replace with ML-DSA (Dilithium) for signing.",
    ),
    (
        frozenset({"rsaes", "oaep", "encrypt", "decrypt", "wrap", "unwrap"}),
        "Replace with ML-KEM (Kyber) for key establishment.",
    ),
    (
        frozenset({"rsa"}),
        "Replace with ML-DSA for signing or ML-KEM for key exchange, depending "
        "on how this key is used.",
    ),
)

_FALLBACK_REMEDIATION = (
    "Replace with a NIST-standardized post-quantum algorithm (ML-KEM for key "
    "exchange, ML-DSA or SLH-DSA for signing), chosen by how this algorithm "
    "is used here."
)


def remediation_for(finding) -> Optional[str]:
    """Best-effort "migrate to..." recommendation for a Finding or
    EndpointFinding. None for anything that isn't
    Category.CLASSICAL_NOT_PQ_SAFE - PQC-ready, symmetric, hash, and info
    findings have nothing to migrate to."""
    if finding.category != Category.CLASSICAL_NOT_PQ_SAFE:
        return None
    haystack = f"{finding.algorithm} {finding.note}".lower()
    for keywords, text in _REMEDIATION_RULES:
        if any(keyword in haystack for keyword in keywords):
            return text
    return _FALLBACK_REMEDIATION


def grade_caveat(result) -> Optional[str]:
    """"A grade is a ratio of what the scanner found, not a safety
    certification" - the README's own words for what this tool's A-F
    grade does and doesn't mean - plus the sample size behind it (a grade
    computed from a handful of findings warrants less confidence than one
    computed from hundreds, and a bare letter grade can't tell a reader
    that on its own).

    Before this, that caveat existed only in the README; the HTML/
    terminal reports showed a confident colored letter grade with no
    hedge next to it at all, even though a report is what actually gets
    forwarded to a manager or auditor - not the README. Every renderer
    now calls this and places the result next to the grade itself, not
    just in a closing footnote.

    Takes a ScanResult or EndpointScanResult (both expose `.score` and
    `.counts`). None when there's no score to caveat - an N/A grade
    already says "nothing found" as plainly as this would."""
    if result.score is None:
        return None
    counts = result.counts
    risky = counts[Category.CLASSICAL_NOT_PQ_SAFE]
    ready = counts[Category.PQC_READY]
    relevant = risky + ready
    return (
        "A grade is a ratio of what the scanner found, not a safety "
        f"certification - based on {relevant} relevant finding"
        f"{'s' if relevant != 1 else ''} here ({risky} classical, {ready} PQC-ready)."
    )


@dataclass
class EndpointScanResult:
    host: str
    findings: list[EndpointFinding] = field(default_factory=list)
    errors: list[str] = field(default_factory=list)

    @property
    def counts(self) -> dict[Category, int]:
        return _counts(self.findings)

    @property
    def score(self) -> Optional[float]:
        return _score(self.counts)

    @property
    def grade(self) -> str:
        return _grade(self.score)
