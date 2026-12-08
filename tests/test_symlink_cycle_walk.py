"""Regression tests for scanner.py's _iter_source_files and endpoint.py's
mirror_source: both now walk with os.walk(..., followlinks=False) instead
of Path.rglob("*"), specifically so a self-referential directory symlink
cycle can't make the walk loop forever - rglob had no way to opt out of
following directory symlinks until Python 3.13 (recurse_symlinks), and
this project supports 3.10+. See the matching comments in both functions
for the full rationale.

Neither test can force the pre-fix hang directly on whatever interpreter
runs this suite (3.13+ already defaults rglob to not following symlinks,
so the bug is only reachable on 3.10-3.12) - what they verify instead is
the invariant the fix guarantees regardless of interpreter version: a
symlink cycle under the scanned/mirrored tree doesn't hang or crash the
walk, and the existing escape-outside-root guard still fires correctly
once the walk itself is version-independent."""
from __future__ import annotations

import subprocess
from pathlib import Path

from pqc_scanner.endpoint import mirror_source
from pqc_scanner.scanner import scan_path


def test_scan_path_does_not_hang_on_a_symlink_cycle(tmp_path):
    cycle_dir = tmp_path / "cycle"
    cycle_dir.mkdir()
    (cycle_dir / "self.py").write_text("import rsa\nrsa.generate_private_key()\n")
    (cycle_dir / "loop").symlink_to(cycle_dir, target_is_directory=True)

    result = scan_path(tmp_path)

    assert any(f.file.name == "self.py" for f in result.findings)


def test_scan_path_still_excludes_a_symlink_that_escapes_root(tmp_path):
    outside = tmp_path.parent / "outside_secret.py"
    outside.write_text("import rsa\nrsa.generate_private_key()\n")
    try:
        root = tmp_path / "root"
        root.mkdir()
        (root / "escape.py").symlink_to(outside)

        result = scan_path(root)

        assert result.findings == []
    finally:
        outside.unlink(missing_ok=True)


def test_mirror_source_does_not_hang_on_a_symlink_cycle(monkeypatch):
    def fake_scp(args, **kwargs):
        local_dir = Path(args[-1])
        cycle_dir = local_dir / "cycle"
        cycle_dir.mkdir()
        (cycle_dir / "loop").symlink_to(cycle_dir, target_is_directory=True)
        return subprocess.CompletedProcess(args, 0, stdout=b"", stderr=b"")

    monkeypatch.setattr(subprocess, "run", fake_scp)

    with mirror_source("example.com", "/remote/path") as local_path:
        assert (local_path / "cycle").is_dir()


def test_mirror_source_still_unlinks_a_symlink_that_escapes_the_mirror(monkeypatch, tmp_path):
    outside = tmp_path / "outside_secret"
    outside.write_text("secret")

    def fake_scp(args, **kwargs):
        local_dir = Path(args[-1])
        (local_dir / "escape").symlink_to(outside)
        return subprocess.CompletedProcess(args, 0, stdout=b"", stderr=b"")

    monkeypatch.setattr(subprocess, "run", fake_scp)

    with mirror_source("example.com", "/remote/path") as local_path:
        assert not (local_path / "escape").exists()
