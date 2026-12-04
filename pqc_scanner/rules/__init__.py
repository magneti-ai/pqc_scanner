"""Rule registry. Each per-language rule module defines RULES: list[Rule]
and calls register(RULES) at import time. pqc_scanner/__init__.py imports
every language module so this list is fully populated by the time the
scanner or CLI runs."""
from __future__ import annotations

from ..models import Category, Rule  # noqa: F401

ALL_RULES: list[Rule] = []


def register(rules: list[Rule]) -> None:
    ALL_RULES.extend(rules)
