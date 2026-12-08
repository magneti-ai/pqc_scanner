"""Regression test for a confirmed bug in the default (non-tty/piped)
terminal render path: rich's column-shrink algorithm could collapse the
findings table's Line column to zero width - not just truncate it, drop
it entirely, header and all - once real content (e.g. a file path longer
than the couple of short fixture names used elsewhere in these tests)
pushed the table's demanded layout width past the previous, independently
guessed `_MIN_CONSOLE_WIDTH` floor (108). See the derivation comment above
`_table_natural_width` in report/terminal.py for the fix: the floor is now
computed from the table's own worst-case column-width bounds instead of
guessed."""
from __future__ import annotations

from pathlib import Path

from pqc_scanner.models import Category, Finding, ScanResult
from pqc_scanner.report import terminal


def test_line_column_survives_a_realistic_long_file_path(capsys):
    # Long enough to reproduce the original bug (a short fixture-style path
    # like "a.py" did not) - mirrors a real nested project path.
    finding = Finding(
        file=Path("tests/fixtures/csharp/MixedCryptoExample.cs"),
        line=42,
        snippet="var rsa = RSA.Create();",
        language="csharp",
        algorithm="RSA (System.Security.Cryptography)",
        category=Category.CLASSICAL_NOT_PQ_SAFE,
        note="RSA key generation here relies on the difficulty of factoring.",
        rule_id="csharp-rsa-create",
    )
    result = ScanResult(findings=[finding], root=None)

    terminal.render(result)
    out = capsys.readouterr().out

    assert "Line" in out
    assert "42" in out
