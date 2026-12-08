"""Regression tests for pqc_scanner.report.terminal's sanitization of
attacker-influenced text: a scanned file's path (can be anything in a
cloned/mirrored repo), and a live-probed host's raw command output or
error text (e.g. `openssl version` stdout, ssh/scp stderr - the host may
be misconfigured or compromised, per endpoint.py's own docstring).

Without this, two independent problems reach a real terminal: rich parses
`[...]` bracket syntax as markup on a plain str cell (a crafted filename
can render a real, clickable OSC-8 hyperlink), and raw ANSI/OSC escape
bytes pass through unmodified regardless of markup (a value containing a
literal ESC byte can rewrite the terminal title). See the module comment
above `_UNSAFE_CONTROL_CHARS_RE` in report/terminal.py for the full
rationale."""
from __future__ import annotations

import io
from pathlib import Path

from rich.console import Console

from pqc_scanner.models import (
    Category,
    EndpointFinding,
    EndpointScanResult,
    Finding,
    ScanResult,
)
from pqc_scanner.report import terminal

ESC = "\x1b"


def _rendered(render_fn, result) -> str:
    """Call one of terminal.py's render functions with its Console
    redirected to an in-memory buffer, and return what it wrote."""
    buf = io.StringIO()
    captured_console = Console(file=buf, width=120, force_terminal=True)
    real_console_cls = terminal.Console
    terminal.Console = lambda *args, **kwargs: captured_console
    try:
        render_fn(result)
    finally:
        terminal.Console = real_console_cls
    return buf.getvalue()


def _classical_finding(**overrides) -> Finding:
    defaults = dict(
        file=Path("ok.py"),
        line=1,
        snippet="rsa.generate_private_key()",
        language="python",
        algorithm="RSA (cryptography)",
        category=Category.CLASSICAL_NOT_PQ_SAFE,
        note="Classical key generation.",
        rule_id="py-rsa-keygen",
    )
    defaults.update(overrides)
    return Finding(**defaults)


def test_crafted_file_path_does_not_become_a_clickable_hyperlink():
    malicious_path = Path("evil[link=file:///etc/passwd]CLICK[/link]name.py")
    result = ScanResult(findings=[_classical_finding(file=malicious_path)], root=None)

    out = _rendered(terminal.render, result)

    assert "]8;" not in out  # OSC-8 hyperlink start sequence
    assert "link=file" in out  # the brackets survive as inert, literal text


def test_raw_escape_byte_in_file_path_is_stripped():
    # Rich's own SGR color codes also use ESC, so assert the *specific*
    # malicious OSC title-change sequence is gone, not that ESC is absent
    # from the whole (colorized) output - and that the attacker's text
    # survives as inert literal content rather than being swallowed.
    malicious_path = Path(f"pwned{ESC}]0;HACKED-TITLE\x07name.py")
    result = ScanResult(findings=[_classical_finding(file=malicious_path)], root=None)

    out = _rendered(terminal.render, result)

    assert f"{ESC}]0;HACKED-TITLE" not in out
    assert "HACKED-TITLE" in out


def test_raw_escape_byte_in_endpoint_algorithm_is_stripped():
    # Mirrors collect_openssl_version in endpoint.py: `algorithm` there is
    # the live host's raw, unfiltered `openssl version` stdout.
    finding = EndpointFinding(
        host="example.com",
        port=22,
        source="openssl_version",
        algorithm=f"OpenSSL 3.0.0{ESC}]0;HACKED-TITLE\x07",
        category=Category.INFO,
        note="info",
        rule_id="endpoint-openssl-version",
    )
    result = EndpointScanResult(host="example.com", findings=[finding])

    out = _rendered(terminal.render_endpoint, result)

    assert f"{ESC}]0;HACKED-TITLE" not in out
    assert "HACKED-TITLE" in out


def test_raw_escape_byte_in_endpoint_error_text_is_stripped():
    result = EndpointScanResult(
        host="example.com",
        errors=[f"ssh example.com:22 failed: {ESC}]0;HACKED-TITLE\x07pwned"],
    )

    out = _rendered(terminal.render_endpoint, result)

    assert f"{ESC}]0;HACKED-TITLE" not in out
    assert "HACKED-TITLE" in out
