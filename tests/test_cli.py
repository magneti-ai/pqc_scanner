"""Tests for pqc_scanner.cli: the --fail-under CI-gating exit code and the
run metadata (tool_version/generated_at/target) stamped onto JSON reports."""
from __future__ import annotations

import json
from pathlib import Path

from click.testing import CliRunner

from pqc_scanner import __version__
from pqc_scanner.cli import _endpoint_json_payload, _json_payload, main
from pqc_scanner.models import CATEGORY_ORDER, Category, EndpointFinding, EndpointScanResult
from pqc_scanner.scanner import scan_path

FIXTURES = Path(__file__).parent / "fixtures"

# Known from test_scanner.py: scanning the full fixtures tree always scores
# 52.9 (grade C) - used below to exercise --fail-under on both sides of a
# real score without hand-building a ScanResult.
FIXTURES_SCORE = 52.9


def test_fail_under_omitted_always_exits_zero(tmp_path):
    out = tmp_path / "out.json"
    runner = CliRunner()
    result = runner.invoke(main, [str(FIXTURES), "--format", "json", "--out", str(out)])
    assert result.exit_code == 0


def test_fail_under_below_threshold_exits_nonzero(tmp_path):
    out = tmp_path / "out.json"
    runner = CliRunner()
    result = runner.invoke(
        main,
        [str(FIXTURES), "--format", "json", "--out", str(out), "--fail-under", "90"],
    )
    assert result.exit_code != 0
    assert "below --fail-under" in result.output
    # The report is still written - the gate adds an exit code, it
    # doesn't replace the report.
    assert out.exists()


def test_fail_under_at_or_above_score_exits_zero(tmp_path):
    out = tmp_path / "out.json"
    runner = CliRunner()
    result = runner.invoke(
        main,
        [str(FIXTURES), "--format", "json", "--out", str(out), "--fail-under", "10"],
    )
    assert result.exit_code == 0


def test_fail_under_with_terminal_format_still_gates():
    runner = CliRunner()
    result = runner.invoke(main, [str(FIXTURES), "--fail-under", "90"])
    assert result.exit_code != 0


def test_bare_dirname_that_exists_locally_is_scanned_not_treated_as_ssh_target(
    tmp_path, monkeypatch
):
    # "myproject" (no slash, no scheme) satisfies is_ssh_target's bare-host
    # form - but when a local directory of that exact name exists, scanning
    # it is the correct call, not refusing with the live-remote-host guard.
    (tmp_path / "myproject").mkdir()
    (tmp_path / "myproject" / "key.py").write_text("rsa.generate_private_key()\n")
    monkeypatch.chdir(tmp_path)

    runner = CliRunner()
    result = runner.invoke(main, ["myproject"])

    assert result.exit_code == 0
    assert "looks like a live remote host" not in result.output


def test_bare_name_with_no_matching_local_path_still_guarded_as_ssh_target(
    tmp_path, monkeypatch
):
    # Same bare-host form, but nothing local exists with that name - must
    # still hit the live-remote-host authorization guard as before.
    monkeypatch.chdir(tmp_path)

    runner = CliRunner()
    result = runner.invoke(main, ["totally-nonexistent-host-name"])

    assert result.exit_code != 0
    assert "looks like a live remote host" in result.output


def test_terminal_output_includes_the_same_disclaimer_as_html():
    runner = CliRunner()
    result = runner.invoke(main, [str(FIXTURES)])
    assert result.exit_code == 0
    assert "not a cryptographic audit" in result.output


def test_fail_under_never_fails_an_na_scan():
    import tempfile

    runner = CliRunner()
    with tempfile.TemporaryDirectory() as tmp:
        result = runner.invoke(main, [tmp, "--fail-under", "90"])
        assert result.exit_code == 0


def test_json_payload_includes_run_metadata():
    result = scan_path(FIXTURES)
    payload = _json_payload(result, target=str(FIXTURES))

    assert payload["tool_version"] == __version__
    assert payload["target"] == str(FIXTURES)
    # generated_at must be a real, parseable UTC ISO-8601 timestamp.
    from datetime import datetime

    parsed = datetime.fromisoformat(payload["generated_at"])
    assert parsed.tzinfo is not None


def test_json_payload_target_defaults_to_none_for_backward_compatibility():
    result = scan_path(FIXTURES)
    payload = _json_payload(result)
    assert payload["target"] is None
    assert payload["tool_version"] == __version__


def test_json_payload_counts_matches_findings_breakdown():
    result = scan_path(FIXTURES)
    payload = _json_payload(result)

    assert set(payload["counts"]) == {category.value for category in CATEGORY_ORDER}
    assert sum(payload["counts"].values()) == len(payload["findings"])
    for category in CATEGORY_ORDER:
        expected = sum(1 for f in payload["findings"] if f["category"] == category.value)
        assert payload["counts"][category.value] == expected


def test_endpoint_json_payload_includes_run_metadata():
    result = EndpointScanResult(
        host="edge-01.example.com",
        findings=[
            EndpointFinding(
                host="edge-01.example.com",
                port=22,
                source="sshd_config",
                algorithm="diffie-hellman-group14-sha256",
                category=Category.CLASSICAL_NOT_PQ_SAFE,
                note="note",
                rule_id="ssh-dh-group14",
            )
        ],
    )
    payload = _endpoint_json_payload(result, target="ssh://user@edge-01.example.com")

    assert payload["tool_version"] == __version__
    assert payload["target"] == "ssh://user@edge-01.example.com"
    assert payload["host"] == "edge-01.example.com"
    assert "generated_at" in payload
    assert payload["counts"][Category.CLASSICAL_NOT_PQ_SAFE.value] == 1
    assert payload["counts"][Category.PQC_READY.value] == 0


def test_cli_writes_target_into_json_report(tmp_path):
    out = tmp_path / "out.json"
    runner = CliRunner()
    result = runner.invoke(main, [str(FIXTURES), "--format", "json", "--out", str(out)])
    assert result.exit_code == 0

    payload = json.loads(out.read_text())
    assert payload["target"] == str(FIXTURES)
    assert payload["tool_version"] == __version__
    assert "generated_at" in payload
