"""Tests for models.grade_caveat and its use in both report renderers.

Before this, the "a grade is a ratio, not a safety certification"
caveat - and the fact that small finding counts carry less statistical
weight than large ones - existed only in the README. A report that gets
forwarded on its own (to a manager, an auditor, a customer) never carried
either; this is what puts both next to the grade itself in every format."""
from __future__ import annotations

from pathlib import Path

from pqc_scanner.models import Category, Finding, ScanResult, grade_caveat
from pqc_scanner.report import html, terminal


def _finding(category: Category) -> Finding:
    return Finding(
        file=Path("a.py"),
        line=1,
        snippet="x",
        language="python",
        algorithm="X",
        category=category,
        note="note",
        rule_id="r",
    )


def test_grade_caveat_is_none_for_an_na_score():
    result = ScanResult(findings=[], root=None)
    assert grade_caveat(result) is None


def test_grade_caveat_reports_the_sample_size_and_split():
    result = ScanResult(
        findings=[
            _finding(Category.CLASSICAL_NOT_PQ_SAFE),
            _finding(Category.CLASSICAL_NOT_PQ_SAFE),
            _finding(Category.PQC_READY),
        ],
        root=None,
    )
    caveat = grade_caveat(result)
    assert caveat is not None
    assert "not a safety certification" in caveat
    assert "3 relevant findings" in caveat
    assert "2 classical" in caveat
    assert "1 PQC-ready" in caveat


def test_terminal_report_shows_the_caveat_next_to_the_grade(capsys):
    result = ScanResult(
        findings=[_finding(Category.CLASSICAL_NOT_PQ_SAFE), _finding(Category.PQC_READY)],
        root=None,
    )
    terminal.render(result)
    out = capsys.readouterr().out
    assert "not a safety certification" in out


def test_terminal_report_na_scan_has_no_caveat(capsys):
    result = ScanResult(findings=[], root=None)
    terminal.render(result)
    out = capsys.readouterr().out
    assert "not a safety certification" not in out


def test_html_report_shows_the_caveat_next_to_the_grade():
    result = ScanResult(
        findings=[_finding(Category.CLASSICAL_NOT_PQ_SAFE), _finding(Category.PQC_READY)],
        root=None,
    )
    out = html.render(result)
    assert 'class="grade-caveat"' in out
    assert "not a safety certification" in out


def test_html_report_na_scan_has_no_caveat_element():
    result = ScanResult(findings=[], root=None)
    out = html.render(result)
    assert 'class="grade-caveat"' not in out
