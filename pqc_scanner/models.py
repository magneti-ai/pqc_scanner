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


@dataclass
class ScanResult:
    findings: list[Finding] = field(default_factory=list)
    root: Optional[Path] = None

    @property
    def counts(self) -> dict[Category, int]:
        counts = {c: 0 for c in Category}
        for f in self.findings:
            counts[f.category] += 1
        return counts

    @property
    def score(self) -> Optional[float]:
        """0-100 quantum readiness score. None if no relevant crypto was found."""
        counts = self.counts
        risky = counts[Category.CLASSICAL_NOT_PQ_SAFE]
        ready = counts[Category.PQC_READY]
        relevant = risky + ready
        if relevant == 0:
            return None
        return round(100 * ready / relevant, 1)

    @property
    def grade(self) -> str:
        score = self.score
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
