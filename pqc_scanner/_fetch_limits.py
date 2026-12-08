"""Shared size cap for an untrusted fetch - a GitHub clone or an SSH-
mirrored source tree - before its contents are handed to scan_path().

scanner.py's own MAX_FILE_SIZE_BYTES only bounds the *scan* step over data
already on disk; it says nothing about the *fetch* step that puts it
there. A compromised/malicious SSH target, or an attacker-controlled
"arbitrary GitHub repo" URL with a huge working tree, is bounded today
only by cloned_repo's/mirror_source's own timeout, not by bytes
transferred - plenty of disk and bandwidth can still be consumed before
that timeout trips."""
from __future__ import annotations

import os
from pathlib import Path

# Comfortably covers any real source tree this tool is meant to scan
# (scanner.py already skips any individual file over 2MB, so a legitimate
# repo rarely needs anywhere near this much), while still catching a tree
# built to exhaust disk/bandwidth rather than to be read as source code.
MAX_FETCH_SIZE_BYTES = 500 * 1024 * 1024  # 500 MB


def fetch_size_bytes(root: Path) -> int:
    """Total size in bytes of every regular file under root. Does not
    follow symlinks - a symlink into something huge or sensitive should
    neither inflate this total nor be read to find out its size."""
    total = 0
    for dirpath, _dirnames, filenames in os.walk(root, followlinks=False):
        for name in filenames:
            path = Path(dirpath) / name
            try:
                if path.is_symlink():
                    continue
                total += path.stat().st_size
            except OSError:
                continue
    return total
