"""Tests for pqc_scanner.report.html.render_endpoint - the HTML renderer for
a live-host EndpointScanResult (as opposed to render()'s local-codebase
ScanResult). Hand-builds a few EndpointScanResult fixtures and asserts the
rendered HTML actually contains the expected content (host, algorithm
strings, category labels, error text), not just that it doesn't crash."""
from __future__ import annotations

from pqc_scanner.models import Category, EndpointFinding, EndpointScanResult
from pqc_scanner.report.html import render_endpoint


def test_mixed_classical_and_pqc_findings_render_host_and_algorithms():
    result = EndpointScanResult(
        host="ssh://deploy@edge-01.example.com",
        findings=[
            EndpointFinding(
                host="edge-01.example.com",
                port=22,
                source="sshd_config",
                algorithm="diffie-hellman-group14-sha256",
                category=Category.CLASSICAL_NOT_PQ_SAFE,
                note="Classical Diffie-Hellman key exchange, broken by Shor's algorithm.",
                rule_id="ssh-dh-group14",
            ),
            EndpointFinding(
                host="edge-01.example.com",
                port=22,
                source="sshd_config",
                algorithm="sntrup761x25519-sha512",
                category=Category.PQC_READY,
                note="Post-quantum hybrid key exchange.",
                rule_id="ssh-sntrup761",
            ),
            EndpointFinding(
                host="edge-01.example.com",
                port=443,
                source="tls:443",
                algorithm="X25519MLKEM768",
                category=Category.PQC_READY,
                note="Post-quantum hybrid TLS 1.3 group.",
                rule_id="tls-mlkem768",
            ),
        ],
    )

    out = render_endpoint(result)

    assert "ssh://deploy@edge-01.example.com" in out
    assert "diffie-hellman-group14-sha256" in out
    assert "sntrup761x25519-sha512" in out
    assert "X25519MLKEM768" in out
    assert "sshd_config" in out
    assert "tls:443" in out
    assert "443" in out
    # category labels/groupings show up
    assert "Classical, not PQ-safe" in out
    assert "PQC-ready" in out
    # score is computable: 1 classical, 2 pqc-ready => 66.7
    assert result.score == 66.7
    assert "66.7" in out
    assert "GRADE" in out


def test_all_info_result_has_no_classical_or_pqc_and_gets_na_grade():
    result = EndpointScanResult(
        host="metadata-only.example.com",
        findings=[
            EndpointFinding(
                host="metadata-only.example.com",
                port=None,
                source="openssl_version",
                algorithm="OpenSSL 3.2.1 30 Jan 2024",
                category=Category.INFO,
                note="OpenSSL version string, informational only.",
                rule_id="openssl-version",
            ),
        ],
    )

    out = render_endpoint(result)

    assert "metadata-only.example.com" in out
    assert "OpenSSL 3.2.1 30 Jan 2024" in out
    assert "openssl_version" in out
    # no relevant classical/pqc crypto -> ungraded
    assert result.score is None
    assert result.grade == "N/A"
    assert "N/A" in out
    # INFO is surfaced distinctly, not as a risk/good judgment
    assert "Info" in out
    assert "metadata, not a risk judgment" in out
    # a port-less finding renders a placeholder rather than "None"
    assert "None" not in out


def test_errors_are_rendered_visibly():
    result = EndpointScanResult(
        host="locked-down.example.com",
        findings=[
            EndpointFinding(
                host="locked-down.example.com",
                port=22,
                source="ssh_-Q_kex",
                algorithm="curve25519-sha256",
                category=Category.CLASSICAL_NOT_PQ_SAFE,
                note="Client-advertised classical key exchange.",
                rule_id="ssh-curve25519",
            ),
        ],
        errors=[
            "sshd -T failed: Permission denied (publickey)",
            "tls:8443 check timed out after 10s",
        ],
    )

    out = render_endpoint(result)

    assert "Checks that did not run" in out
    assert "sshd -T failed: Permission denied (publickey)" in out
    assert "tls:8443 check timed out after 10s" in out


def test_empty_result_renders_cleanly_with_no_findings_message():
    result = EndpointScanResult(host="quiet-box.example.com", findings=[])

    out = render_endpoint(result)

    assert "quiet-box.example.com" in out
    assert "N/A" in out
    assert "No cryptography-relevant findings were collected from this host." in out
    # no errors panel when there are no errors
    assert "Checks that did not run" not in out


def test_render_endpoint_returns_a_complete_standalone_document():
    result = EndpointScanResult(host="doc-check.example.com", findings=[])
    out = render_endpoint(result)

    assert out.startswith("<!doctype html>")
    assert "</html>" in out
    assert "<style>" in out


def test_render_endpoint_has_no_external_network_dependency():
    # The report is marketed as "standalone" - opened offline, air-gapped,
    # or behind a proxy that blocks third-party domains, it must still look
    # right. A CDN font (or any other external http(s) resource) would
    # silently degrade in exactly those environments, so lock in that none
    # exists rather than relying on someone noticing a stray <link> later.
    result = EndpointScanResult(host="doc-check.example.com", findings=[])
    out = render_endpoint(result)

    assert "fonts.googleapis.com" not in out
    assert "http://" not in out
    assert "https://" not in out
