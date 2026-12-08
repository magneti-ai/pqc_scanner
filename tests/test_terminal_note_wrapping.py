"""Regression test: the terminal findings table's Note column used to
hard-truncate with a single-line ellipsis (overflow="ellipsis", no_wrap=True),
which cut off PR #18's own "-> Migrate: ..." remediation line - the one
piece of guidance most worth reading intact - on any note long enough to
exceed _NOTE_MAX_WIDTH. The column now wraps (overflow="fold") instead of
truncating, so the full note and remediation line both survive, just across
more lines."""
from __future__ import annotations

import io
import re
from pathlib import Path

from rich.console import Console

from pqc_scanner.models import Category, Finding, ScanResult
from pqc_scanner.report import terminal


def _rendered(result) -> str:
    buf = io.StringIO()
    captured_console = Console(file=buf, width=120, force_terminal=False)
    real_console_cls = terminal.Console
    terminal.Console = lambda *args, **kwargs: captured_console
    try:
        terminal.render(result)
    finally:
        terminal.Console = real_console_cls
    return buf.getvalue()


def test_long_remediation_line_is_not_truncated():
    finding = Finding(
        file=Path("key_utils.py"),
        line=1,
        snippet="key = rsa.generate_private_key(public_exponent=65537, key_size=2048)",
        language="python",
        algorithm="RSA",
        category=Category.CLASSICAL_NOT_PQ_SAFE,
        note="RSA key generation.",
        rule_id="py-rsa-keygen",
    )
    result = ScanResult(findings=[finding], root=None)

    out = _rendered(result)
    # Strip rich's box-drawing border characters (U+2500-U+257F) before
    # collapsing whitespace, since each wrapped line is its own bordered
    # table row and a bare \s+ collapse would still leave "...╮\n│..."
    # between wrapped fragments.
    no_borders = re.sub(r"[─-╿]", " ", out)
    collapsed = re.sub(r"\s+", " ", no_borders)

    assert (
        "Replace with ML-DSA for signing or ML-KEM for key exchange, "
        "depending on how this key is used."
    ) in collapsed
    assert "…" not in out  # the old ellipsis-truncation behavior
