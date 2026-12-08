"""Regression tests for the untrusted-fetch size cap added to
github.py's cloned_repo and endpoint.py's mirror_source: scanner.py's own
MAX_FILE_SIZE_BYTES only bounds the *scan* step over data already on
disk, not the *fetch* step (git clone / scp -r) that puts it there - a
compromised SSH target or an attacker-controlled GitHub URL with a huge
working tree was bounded only by a timeout before this, not by bytes
transferred."""
from __future__ import annotations

import subprocess
from pathlib import Path

import pytest

from pqc_scanner import _fetch_limits
from pqc_scanner.endpoint import EndpointConnectionError, mirror_source
from pqc_scanner.github import cloned_repo


def _fake_subprocess_writing(size_bytes: int, filename: str = "big.bin"):
    def fake_run(args, **kwargs):
        local_dir = Path(args[-1])
        local_dir.mkdir(parents=True, exist_ok=True)
        (local_dir / filename).write_bytes(b"x" * size_bytes)
        return subprocess.CompletedProcess(args, 0, stdout=b"", stderr=b"")

    return fake_run


def test_cloned_repo_allows_a_tree_under_the_cap(monkeypatch):
    monkeypatch.setattr(subprocess, "run", _fake_subprocess_writing(100))

    with cloned_repo("https://github.com/some-org/some-repo") as path:
        assert (path / "big.bin").exists()


def test_cloned_repo_refuses_a_tree_over_the_cap(monkeypatch):
    monkeypatch.setattr(subprocess, "run", _fake_subprocess_writing(10_000))
    monkeypatch.setattr("pqc_scanner.github.MAX_FETCH_SIZE_BYTES", 1024)

    with pytest.raises(RuntimeError, match="over the"):
        with cloned_repo("https://github.com/some-org/some-repo"):
            pass


def test_mirror_source_allows_a_tree_under_the_cap(monkeypatch):
    monkeypatch.setattr(subprocess, "run", _fake_subprocess_writing(100))

    with mirror_source("example.com", "/remote/path") as path:
        assert (path / "big.bin").exists()


def test_mirror_source_refuses_a_tree_over_the_cap(monkeypatch):
    monkeypatch.setattr(subprocess, "run", _fake_subprocess_writing(10_000))
    monkeypatch.setattr("pqc_scanner.endpoint.MAX_FETCH_SIZE_BYTES", 1024)

    with pytest.raises(EndpointConnectionError, match="over the"):
        with mirror_source("example.com", "/remote/path"):
            pass


def test_fetch_size_bytes_sums_regular_files_and_skips_symlinks(tmp_path):
    (tmp_path / "a.txt").write_bytes(b"12345")
    sub = tmp_path / "sub"
    sub.mkdir()
    (sub / "b.txt").write_bytes(b"1234567890")
    (tmp_path / "link.txt").symlink_to(tmp_path / "a.txt")

    assert _fetch_limits.fetch_size_bytes(tmp_path) == 15
