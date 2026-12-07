"""Shared data model. Every rule file, the scanner engine, and every report
renderer import from here and nowhere else for these types."""
from __future__ import annotations

from dataclasses import dataclass, field
from enum import Enum
from pathlib import Path
from typing import Optional


class Category(str, Enum):
    CLASSICAL_NOT_PQ_SAFE = "classical_not_pq_safe"
    PQC_READY = "pqc_ready"
    SYMMETRIC_OK = "symmetric_ok"
    HASH_INFO = "hash_info"
    INFO = "info"  # pure metadata, not a quantum-risk judgment (e.g. a version string)


@dataclass(frozen=True)
class Rule:
    id: str
    language: str
    pattern: str
    algorithm: str
    category: Category
    note: str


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
