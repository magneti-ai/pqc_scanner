"""Regression tests for scanner.py's two readability/safety caps:
MAX_FILE_SIZE_BYTES (skip a file outright rather than read+regex a huge one)
and MAX_FINDINGS_PER_RULE_PER_FILE (stop adding near-duplicate rows once one
rule has matched a lot of times in one file). Both caps surface their count
on ScanResult rather than silently dropping data."""
import tempfile
from pathlib import Path

from pqc_scanner.cli import _json_payload
from pqc_scanner.models import Category
from pqc_scanner.scanner import MAX_FILE_SIZE_BYTES, MAX_FINDINGS_PER_RULE_PER_FILE, scan_path


def test_oversized_file_is_skipped_and_counted():
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)
        big = root / "generated.py"
        # Padding, not a crypto call - if the cap worked, this file is never
        # even read_text()'d, so its content doesn't matter either way.
        big.write_text("# " + ("x" * (MAX_FILE_SIZE_BYTES + 1)))

        result = scan_path(root)

        assert result.findings == []
        assert result.skipped_large_files == 1
        assert result.truncated_findings == 0


def test_file_under_the_size_cap_is_still_scanned_normally():
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)
        small = root / "auth.py"
        small.write_text("rsa.generate_private_key()\n")

        result = scan_path(root)

        assert len(result.findings) == 1
        assert result.findings[0].category == Category.CLASSICAL_NOT_PQ_SAFE
        assert result.skipped_large_files == 0
        assert result.truncated_findings == 0


def test_repeated_matches_in_one_file_are_capped_and_counted():
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)
        repetitive = root / "templated.py"
        total_calls = MAX_FINDINGS_PER_RULE_PER_FILE + 15
        repetitive.write_text("rsa.generate_private_key()\n" * total_calls)

        result = scan_path(root)

        assert len(result.findings) == MAX_FINDINGS_PER_RULE_PER_FILE
        assert result.truncated_findings == total_calls - MAX_FINDINGS_PER_RULE_PER_FILE
        assert result.skipped_large_files == 0

        payload = _json_payload(result)
        assert payload["truncated_findings"] == total_calls - MAX_FINDINGS_PER_RULE_PER_FILE
        assert payload["skipped_large_files"] == 0


def test_caps_default_to_zero_for_a_normal_scan():
    """The existing fixtures tree is small and has no pathologically
    repetitive file, so both new counters must stay at zero - a regression
    here would mean the caps are firing on ordinary, well-behaved input."""
    fixtures = Path(__file__).parent / "fixtures"
    result = scan_path(fixtures)
    assert result.skipped_large_files == 0
    assert result.truncated_findings == 0
