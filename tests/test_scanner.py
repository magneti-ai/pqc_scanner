from pathlib import Path

from pqc_scanner.models import Category
from pqc_scanner.scanner import scan_path

FIXTURES = Path(__file__).parent / "fixtures"
LANGUAGE_DIRS = ["python", "js", "go", "java", "rust", "c", "csharp"]


def test_fixtures_total_counts():
    result = scan_path(FIXTURES)
    counts = result.counts
    assert counts[Category.CLASSICAL_NOT_PQ_SAFE] == 8
    assert counts[Category.PQC_READY] == 9
    assert counts[Category.SYMMETRIC_OK] == 11
    assert counts[Category.HASH_INFO] == 12
    assert len(result.findings) == 40


def test_fixtures_score_and_grade():
    result = scan_path(FIXTURES)
    assert result.score == 52.9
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
