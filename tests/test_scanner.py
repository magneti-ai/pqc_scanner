from pathlib import Path

from pqc_scanner.cli import _json_payload
from pqc_scanner.models import Category
from pqc_scanner.scanner import scan_path

FIXTURES = Path(__file__).parent / "fixtures"
LANGUAGE_DIRS = ["python", "js", "go", "java", "kotlin", "rust", "c", "csharp", "terraform"]


def test_fixtures_total_counts():
    result = scan_path(FIXTURES)
    counts = result.counts
    assert counts[Category.CLASSICAL_NOT_PQ_SAFE] == 11
    assert counts[Category.PQC_READY] == 11
    assert counts[Category.SYMMETRIC_OK] == 12
    assert counts[Category.HASH_INFO] == 13
    assert len(result.findings) == 47


def test_fixtures_score_and_grade():
    result = scan_path(FIXTURES)
    assert result.score == 50.0
    assert result.grade == "C"


def test_every_language_fixture_has_a_classical_and_a_pqc_finding():
    for lang_dir in LANGUAGE_DIRS:
        result = scan_path(FIXTURES / lang_dir)
        categories = {f.category for f in result.findings}
        assert Category.CLASSICAL_NOT_PQ_SAFE in categories, f"{lang_dir} fixture: no classical finding"
        assert Category.PQC_READY in categories, f"{lang_dir} fixture: no PQC-ready finding"


def test_no_duplicate_rule_ids():
    from pqc_scanner.rules import ALL_RULES

    ids = [r.id for r in ALL_RULES]
    assert len(ids) == len(set(ids)), "duplicate rule ids found across language rule modules"


def test_line_numbers_point_at_the_matched_line():
    result = scan_path(FIXTURES / "python")
    for finding in result.findings:
        text = finding.file.read_text()
        lines = text.split("\n")
        assert finding.snippet.strip() == lines[finding.line - 1].strip()


def test_empty_directory_has_no_score():
    import tempfile

    with tempfile.TemporaryDirectory() as tmp:
        result = scan_path(Path(tmp))
        assert result.findings == []
        assert result.score is None
        assert result.grade == "N/A"


def test_ignored_dir_name_in_an_ancestor_path_does_not_exclude_the_scan():
    """A scan root that merely lives under a directory named like one of
    IGNORED_DIRS (e.g. /tmp/.../build/myrepo) must not have every file
    inside it skipped - only directories named that *within* the scanned
    tree should be excluded. Regression test for a bug where IGNORED_DIRS
    was checked against the full path instead of root-relative parts."""
    import shutil
    import tempfile

    with tempfile.TemporaryDirectory() as tmp:
        # Put the scan root itself under a dir literally named "build",
        # one of IGNORED_DIRS's entries - this is the ancestor-path case.
        root = Path(tmp) / "build" / "myrepo"
        root.mkdir(parents=True)
        shutil.copy(FIXTURES / "python" / "mixed_crypto.py", root / "mixed_crypto.py")

        result = scan_path(root)
        assert result.findings != []
        assert Category.CLASSICAL_NOT_PQ_SAFE in {f.category for f in result.findings}

        # But a directory named "build" *inside* the scanned tree should
        # still be excluded as before.
        nested_ignored = root / "build"
        nested_ignored.mkdir()
        shutil.copy(FIXTURES / "python" / "mixed_crypto.py", nested_ignored / "mixed_crypto.py")

        result_with_nested = scan_path(root)
        assert len(result_with_nested.findings) == len(result.findings)


def test_json_payload_relativizes_paths_and_is_deterministically_sorted():
    """Regression test: the JSON format (marketed for scripting/CI) used to
    serialize absolute local file paths, which leak the scanning machine's
    username/directory layout, and relied on filesystem-dependent rglob
    order instead of a stable sort - unlike the terminal/HTML renderers."""
    result = scan_path(FIXTURES)
    payload = _json_payload(result)

    assert payload["findings"], "expected the fixtures dir to produce findings"
    for f in payload["findings"]:
        assert not Path(f["file"]).is_absolute(), f"leaked absolute path: {f['file']}"

    # Sorted by (category rank, file, line) - classical findings first,
    # and non-decreasing (file, line) within a category.
    category_rank = {
        "classical_not_pq_safe": 0,
        "pqc_ready": 1,
        "symmetric_ok": 2,
        "hash_info": 3,
    }
    ranks = [category_rank[f["category"]] for f in payload["findings"]]
    assert ranks == sorted(ranks)

    # Re-running against the same fixtures must produce byte-identical
    # findings order (determinism independent of filesystem iteration order).
    payload_again = _json_payload(scan_path(FIXTURES))
    assert payload["findings"] == payload_again["findings"]
