"""Tests for pqc_scanner.report.html.render - the HTML renderer for a local
ScanResult (as opposed to render_endpoint()'s live-host EndpointScanResult)."""
from __future__ import annotations

from pathlib import Path

from pqc_scanner.models import Category, Finding, ScanResult
from pqc_scanner.report.html import render


def _result() -> ScanResult:
    return ScanResult(
        findings=[
            Finding(
                file=Path("src/auth/session.py"),
                line=42,
                snippet="rsa.generate_private_key(public_exponent=65537, key_size=2048)",
                language="python",
                algorithm="RSA-2048",
                category=Category.CLASSICAL_NOT_PQ_SAFE,
                note="Broken by Shor's algorithm.",
                rule_id="py-rsa-keygen",
            ),
        ],
        root=Path("."),
    )


def test_render_returns_a_complete_standalone_document():
    out = render(_result(), repo_name="demo-repo")

    assert out.startswith("<!doctype html>")
    assert "</html>" in out
    assert "<style>" in out


def test_render_has_no_external_network_dependency():
    # The report is marketed as "standalone" - opened offline, air-gapped,
    # or behind a proxy that blocks third-party domains, it must still look
    # right. A CDN font (or any other external http(s) resource) would
    # silently degrade in exactly those environments, so lock in that none
    # exists rather than relying on someone noticing a stray <link> later.
    out = render(_result(), repo_name="demo-repo")

    assert "fonts.googleapis.com" not in out
    assert "http://" not in out
    assert "https://" not in out
