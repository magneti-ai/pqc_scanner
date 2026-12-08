"""Core scanning engine: walks a directory tree, matches every registered
Rule's pattern against each supported source file, and collects the
results into a ScanResult."""
from __future__ import annotations

import os
from pathlib import Path

from .models import Finding, ScanResult
from .rules import ALL_RULES

SUPPORTED_EXTENSIONS = {
    ".py": "python",
    ".js": "js",
    ".jsx": "js",
    ".ts": "js",
    ".tsx": "js",
    ".go": "go",
    ".java": "java",
    ".kt": "kotlin",
    ".kts": "kotlin",
    ".rs": "rust",
    ".c": "c",
    ".h": "c",
    ".cpp": "c",
    ".cc": "c",
    ".cxx": "c",
    ".hpp": "c",
    ".hh": "c",
    ".cs": "csharp",
    ".tf": "terraform",
}

SUPPORTED_FILENAMES = {
    # Extensionless manifests whose dependency lines some rules are written
    # to double-match (e.g. Rust's `^\s*rsa\s*=\s*"..."` patterns) - without
    # this, Cargo.toml is skipped by the path.suffix lookup entirely and
    # those dependency-only declarations never contribute to a scan.
    "Cargo.toml": "rust",
}

IGNORED_DIRS = {
    ".git",
    "node_modules",
    "venv",
    ".venv",
    "__pycache__",
    "target",
    "vendor",
    "dist",
    "build",
    ".tox",
}

# Files bigger than this are skipped outright rather than read and scanned.
# A minified JS bundle, a generated protobuf/schema file, or any other huge
# data file that happens to carry a supported source extension produces
# noise, not signal, for a quantum-readiness scan - and running every rule's
# regex over tens of MB of text is slow and memory-heavy for no benefit.
# Checked via path.stat().st_size before read_text(), not after, so the
# whole file is never loaded into memory just to find out it's too big.
MAX_FILE_SIZE_BYTES = 2 * 1024 * 1024  # 2 MB

# Once a single rule has matched this many times in one file, further
# matches of that (file, rule) pair are counted but not added as Findings.
# A templated/loop-generated file that calls the same risky API hundreds of
# times would otherwise produce hundreds of near-duplicate rows that no
# report renderer collapses or paginates - past this point the reader
# already has the point, and more rows only bury it.
MAX_FINDINGS_PER_RULE_PER_FILE = 25


def _iter_source_files(root: Path):
    """Yield (path, language) for every supported source file under root,
    skipping any directory named in IGNORED_DIRS.

    Walks with os.walk(..., followlinks=False) rather than Path.rglob("*"):
    rglob had no way to opt out of following directory symlinks until
    Python 3.13 (the recurse_symlinks parameter), and this project supports
    3.10+. A crafted repo (or, via endpoint.py's mirror_source, a
    compromised scp source) containing a self-referential directory
    symlink would make an unconditional recursive walk loop forever on
    those older, still-supported versions - os.walk's own followlinks
    parameter has existed since Python 2 and sidesteps that version gap
    entirely, independent of whatever rglob happens to default to.

    IGNORED_DIRS is pruned from os.walk's dirnames *before* it descends
    into them (rather than filtering their files out after walking them
    anyway), checked against directory names relative to root - otherwise
    scanning e.g. `/home/ci/build/myrepo` or `~/code/build-tool` would
    match "build" in an ancestor directory above root and silently skip
    every file in the entire scan (0 findings, grade N/A, no warning). That
    can't happen here: os.walk only ever descends into directories inside
    root, never above it."""
    root_resolved = root.resolve()
    for dirpath, dirnames, filenames in os.walk(root, followlinks=False):
        dirnames[:] = [d for d in dirnames if d not in IGNORED_DIRS]
        for filename in filenames:
            path = Path(dirpath) / filename
            # A symlink - the file itself, or any directory above it under
            # root - can resolve to a path outside root (e.g. a cloned repo
            # shipping a symlink to /etc/passwd or a sibling checkout).
            # Following it would read and report on a file never meant to
            # be part of this scan, leaking its path and a content snippet
            # into the report. Skip anything whose resolved path escapes
            # root - the same guard endpoint.py's mirror_source() already
            # applies to SSH-mirrored trees.
            try:
                resolved = path.resolve()
            except OSError:
                continue
            try:
                resolved.relative_to(root_resolved)
            except ValueError:
                continue
            language = SUPPORTED_EXTENSIONS.get(path.suffix) or SUPPORTED_FILENAMES.get(
                path.name
            )
            if language is None:
                continue
            yield path, language


def scan_path(root: Path) -> ScanResult:
    """Recursively scan `root` for cryptographic patterns and return a
    ScanResult containing every Finding."""
    root = Path(root)
    findings: list[Finding] = []
    skipped_large_files = 0
    truncated_findings = 0

    rules_by_language: dict[str, list] = {}
    for rule in ALL_RULES:
        rules_by_language.setdefault(rule.language, []).append(rule)

    for path, language in _iter_source_files(root):
        rules = rules_by_language.get(language)
        if not rules:
            continue
        try:
            if path.stat().st_size > MAX_FILE_SIZE_BYTES:
                skipped_large_files += 1
                continue
        except OSError:
            continue
        try:
            text = path.read_text(encoding="utf-8", errors="ignore")
        except OSError:
            continue
        if not text:
            continue
        lines = text.split("\n")
        for rule in rules:
            # rule.literal_filter is a plain `in` check for a substring
            # rule.compiled's own match is provably required to contain
            # (see _regex_literal.py) - skipping straight to the next rule
            # when it's absent is correctness-preserving (never a false
            # negative) and, for the common case of a file that doesn't
            # mention a given rule's API at all, far cheaper than running
            # the full regex only to find nothing.
            literals = rule.literal_filter
            if literals is not None and not any(literal in text for literal in literals):
                continue
            matches_for_rule = 0
            for match in rule.compiled.finditer(text):
                matches_for_rule += 1
                if matches_for_rule > MAX_FINDINGS_PER_RULE_PER_FILE:
                    truncated_findings += 1
                    continue
                line_no = text[: match.start()].count("\n") + 1
                snippet = lines[line_no - 1].strip() if line_no - 1 < len(lines) else ""
                findings.append(
                    Finding(
                        file=path,
                        line=line_no,
                        snippet=snippet,
                        language=language,
                        algorithm=rule.algorithm,
                        category=rule.category,
                        note=rule.note,
                        rule_id=rule.id,
                    )
                )

    return ScanResult(
        findings=findings,
        root=root,
        skipped_large_files=skipped_large_files,
        truncated_findings=truncated_findings,
    )
