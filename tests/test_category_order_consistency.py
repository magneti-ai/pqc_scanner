"""cli.py, report/terminal.py, and report/html.py each used to define their
own copy of the category display order, kept in sync by nothing but a
comment in each. Now all three import models.CATEGORY_ORDER/
ENDPOINT_CATEGORY_ORDER directly - this test exists so that if anyone ever
reintroduces a local override in one of them, it fails loudly instead of
silently drifting."""
from __future__ import annotations

from pqc_scanner import cli
from pqc_scanner.models import CATEGORY_ORDER, ENDPOINT_CATEGORY_ORDER
from pqc_scanner.report import html, terminal


def test_cli_category_rank_matches_the_shared_order():
    assert list(cli._CATEGORY_RANK) == list(CATEGORY_ORDER)
    assert list(cli._ENDPOINT_CATEGORY_RANK) == list(ENDPOINT_CATEGORY_ORDER)


def test_terminal_module_uses_the_shared_order():
    assert terminal.CATEGORY_ORDER is CATEGORY_ORDER
    assert terminal.ENDPOINT_CATEGORY_ORDER is ENDPOINT_CATEGORY_ORDER


def test_html_module_uses_the_shared_order():
    assert html.CATEGORY_ORDER is CATEGORY_ORDER
    assert html.ENDPOINT_CATEGORY_ORDER is ENDPOINT_CATEGORY_ORDER
