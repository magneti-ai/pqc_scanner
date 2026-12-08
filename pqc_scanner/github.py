"""Helpers for scanning a remote GitHub repository: detect a GitHub URL and
shallow-clone it into a temporary directory for the duration of a scan."""
from __future__ import annotations

import contextlib
import subprocess
import tempfile
from pathlib import Path

from ._fetch_limits import MAX_FETCH_SIZE_BYTES, fetch_size_bytes

GITHUB_URL_PREFIXES = (
    "https://github.com/",
    "http://github.com/",
    "git@github.com:",
)


def is_github_url(s: str) -> bool:
    """Return True if `s` looks like a GitHub repository URL."""
    return s.startswith(GITHUB_URL_PREFIXES)


@contextlib.contextmanager
def cloned_repo(url: str, *, timeout: int = 300):
    """Shallow-clone `url` into a temporary directory and yield its Path.

    The temporary directory (and its contents) is removed automatically
    when the context manager exits."""
    with tempfile.TemporaryDirectory() as tmpdir:
        try:
            subprocess.run(
                ["git", "clone", "--depth", "1", "--", url, tmpdir],
                check=True,
                capture_output=True,
                timeout=timeout,
            )
        except subprocess.TimeoutExpired as exc:
            raise RuntimeError(
                f"Timed out cloning {url!r} after {timeout}s"
            ) from exc
        except subprocess.CalledProcessError as exc:
            stderr = exc.stderr.decode(errors="ignore") if exc.stderr else ""
            raise RuntimeError(f"Failed to clone {url!r}: {stderr.strip()}") from exc

        size = fetch_size_bytes(Path(tmpdir))
        if size > MAX_FETCH_SIZE_BYTES:
            raise RuntimeError(
                f"Refusing to scan {url!r}: cloned tree is "
                f"{size / (1024 * 1024):.0f}MB, over the "
                f"{MAX_FETCH_SIZE_BYTES // (1024 * 1024)}MB cap on an untrusted fetch"
            )
        yield Path(tmpdir)
