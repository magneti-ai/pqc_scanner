import builtins
from unittest.mock import MagicMock, patch

import pytest

from pqc_scanner.endpoint_winrm import (
    WinRMConnectionError,
    collect_openssl_version,
    collect_tls_cipher_suites,
    collect_tls_ecc_curves,
    collect_winrm_endpoint_findings,
    is_winrm_target,
    parse_winrm_target,
    run_remote_powershell,
)
from pqc_scanner.models import Category


# --- is_winrm_target / parse_winrm_target ---


def test_is_winrm_target_recognizes_winrm_url():
    assert is_winrm_target("winrm://user@host.example.com:5986")
    assert is_winrm_target("winrm://host.example.com")


def test_is_winrm_target_rejects_bare_form_local_path_and_other_schemes():
    # Unlike is_ssh_target, the bare user@host form is NOT recognized here -
    # that form already belongs to SSH.
    assert not is_winrm_target("user@host.example.com")
    assert not is_winrm_target("host.example.com")
    assert not is_winrm_target("./my-project")
    assert not is_winrm_target("/tmp/some/path")
    assert not is_winrm_target("ssh://user@host.example.com")
    assert not is_winrm_target("https://github.com/some-org/some-repo")
    assert not is_winrm_target(".")


def test_parse_winrm_target_url_form_with_defaults():
    user, host, port = parse_winrm_target("winrm://host.example.com")
    assert user is None
    assert host == "host.example.com"
    assert port == 5986


def test_parse_winrm_target_url_form_with_user_and_port():
    user, host, port = parse_winrm_target("winrm://deploy@host.example.com:5985/")
    assert user == "deploy"
    assert host == "host.example.com"
    assert port == 5985


def test_parse_winrm_target_rejects_non_winrm_string():
    with pytest.raises(ValueError):
        parse_winrm_target("ssh://host.example.com")


def test_is_winrm_target_rejects_injection_shaped_username():
    # Same charset restriction as endpoint.py's _BARE_TARGET_RE (see its
    # comment for why): a user group outside [A-Za-z0-9._-] must not parse,
    # even though this module goes through pywinrm's HTTP auth tuple rather
    # than argv today.
    assert not is_winrm_target("winrm://-oProxyCommand=evil@host.example.com")


def test_parse_winrm_target_rejects_injection_shaped_username():
    with pytest.raises(ValueError):
        parse_winrm_target("winrm://-oProxyCommand=evil@host.example.com")


def test_target_parsing_and_module_import_work_without_the_winrm_extra_installed():
    # `winrm` (the `pqc-scan[winrm]` extra) must not be a module-level import
    # in pqc_scanner.endpoint_winrm - that would force everyone who only
    # scans local dirs/GitHub repos/ssh:// targets to install it too.
    # pqc_scanner.endpoint_winrm is already imported (it has no winrm import
    # of its own at module level, by construction), so merely reaching this
    # test proves that half; this additionally fakes 'winrm' being
    # unimportable and confirms target parsing still works and that actually
    # trying to talk to a host fails with a plain ImportError, without
    # reloading the module (a reload would leave a second module object
    # around and break other tests' `patch("pqc_scanner.endpoint_winrm....")`
    # targeting, since those resolve against whatever object is currently in
    # sys.modules).
    real_import = builtins.__import__

    def fake_import(name, *args, **kwargs):
        if name == "winrm" or name.startswith("winrm."):
            raise ImportError(f"No module named {name!r}")
        return real_import(name, *args, **kwargs)

    with patch("builtins.__import__", side_effect=fake_import):
        assert is_winrm_target("winrm://user@host.example.com")
        assert parse_winrm_target("winrm://host.example.com") == (
            None,
            "host.example.com",
            5986,
        )
        with pytest.raises(ImportError):
            run_remote_powershell("host.example.com", "echo hi", password="s3cret")


# --- run_remote_powershell ---
#
# `winrm.Session` is patched on the real `winrm` module (not
# `pqc_scanner.endpoint_winrm.winrm`) because the import is now deferred to
# inside run_remote_powershell - there is no module-level `winrm` attribute
# on pqc_scanner.endpoint_winrm to patch. The lazy `import winrm` inside the
# function re-binds the same (already-patched) module object from sys.modules.


def _session_with_result(stdout=b"", stderr=b"", status_code=0):
    session = MagicMock()
    session.run_ps.return_value = MagicMock(std_out=stdout, std_err=stderr, status_code=status_code)
    return session


def test_run_remote_powershell_success_strips_and_decodes_stdout():
    session = _session_with_result(stdout=b"  hello \n")
    with patch("winrm.Session", return_value=session) as mock_session_cls:
        output = run_remote_powershell(
            "host.example.com", "echo hello", user="deploy", password="s3cret", port=5986
        )
    assert output == "hello"
    target = mock_session_cls.call_args.args[0]
    assert target == "https://host.example.com:5986/wsman"
    assert mock_session_cls.call_args.kwargs["auth"] == ("deploy", "s3cret")


def test_run_remote_powershell_reads_password_from_env_var(monkeypatch):
    monkeypatch.setenv("WINRM_PASSWORD", "env-secret")
    session = _session_with_result(stdout=b"ok")
    with patch("winrm.Session", return_value=session) as mock_session_cls:
        run_remote_powershell("host.example.com", "echo ok")
    assert mock_session_cls.call_args.kwargs["auth"][1] == "env-secret"


def test_run_remote_powershell_raises_when_no_password_available(monkeypatch):
    monkeypatch.delenv("WINRM_PASSWORD", raising=False)
    with pytest.raises(WinRMConnectionError, match="No WinRM password"):
        run_remote_powershell("host.example.com", "echo hi")


def test_run_remote_powershell_nonzero_status_raises_with_stderr():
    session = _session_with_result(stderr=b"Access is denied.", status_code=1)
    with patch("winrm.Session", return_value=session):
        with pytest.raises(WinRMConnectionError, match="Access is denied"):
            run_remote_powershell("host.example.com", "whoami", password="s3cret")


def test_run_remote_powershell_transport_exception_raises_connection_error():
    session = MagicMock()
    session.run_ps.side_effect = Exception("connection refused")
    with patch("winrm.Session", return_value=session):
        with pytest.raises(WinRMConnectionError, match="connection refused"):
            run_remote_powershell("host.example.com", "whoami", password="s3cret")


def test_run_remote_powershell_redacts_password_from_transport_exception():
    # If the underlying transport exception's text ever echoed back
    # connection/auth details, the resolved password must not reach the
    # WinRMConnectionError message - that message lands verbatim in
    # EndpointScanResult.errors, which gets written into shareable reports.
    session = MagicMock()
    session.run_ps.side_effect = Exception("auth failed for user with password s3cr3t-pw!")
    with patch("winrm.Session", return_value=session):
        with pytest.raises(WinRMConnectionError) as exc_info:
            run_remote_powershell("host.example.com", "whoami", password="s3cr3t-pw!")
    assert "s3cr3t-pw!" not in str(exc_info.value)
    assert "[REDACTED]" in str(exc_info.value)


def test_run_remote_powershell_redacts_password_from_nonzero_status_stderr():
    session = _session_with_result(stderr=b"Access denied for password s3cr3t-pw!", status_code=1)
    with patch("winrm.Session", return_value=session):
        with pytest.raises(WinRMConnectionError) as exc_info:
            run_remote_powershell("host.example.com", "whoami", password="s3cr3t-pw!")
    assert "s3cr3t-pw!" not in str(exc_info.value)
    assert "[REDACTED]" in str(exc_info.value)


# --- collect_tls_cipher_suites ---


def test_collect_tls_cipher_suites_classifies_classical_suites():
    output = "TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384\nTLS_RSA_WITH_AES_128_CBC_SHA"
    with patch(
        "pqc_scanner.endpoint_winrm.run_remote_powershell", return_value=output
    ):
        findings = collect_tls_cipher_suites("host.example.com", password="s3cret")

    assert len(findings) == 2
    by_algo = {f.algorithm: f.category for f in findings}
    assert by_algo["TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384"] == Category.CLASSICAL_NOT_PQ_SAFE
    assert by_algo["TLS_RSA_WITH_AES_128_CBC_SHA"] == Category.CLASSICAL_NOT_PQ_SAFE
    assert all(f.source == "get_tlsciphersuite" for f in findings)


def test_collect_tls_cipher_suites_does_not_classify_tls13_suite_as_pqc_ready():
    # TLS 1.3 suite names carry no key-exchange info at all - see the
    # module's research notes. This must not be misclassified as PQ-ready.
    output = "TLS_AES_256_GCM_SHA384"
    with patch(
        "pqc_scanner.endpoint_winrm.run_remote_powershell", return_value=output
    ):
        findings = collect_tls_cipher_suites("host.example.com", password="s3cret")
    assert findings == []


# --- collect_openssl_version ---


def test_collect_openssl_version_reports_info_finding():
    with patch(
        "pqc_scanner.endpoint_winrm.run_remote_powershell",
        return_value="OpenSSL 3.2.1 30 Jan 2024",
    ):
        findings = collect_openssl_version("host.example.com", password="s3cret")
    assert len(findings) == 1
    finding = findings[0]
    assert finding.source == "openssl_version"
    assert finding.category == Category.INFO
    assert finding.algorithm == "OpenSSL 3.2.1 30 Jan 2024"


def test_collect_openssl_version_command_not_found_raises_readable_non_alarming_error():
    not_found = WinRMConnectionError(
        "winrm host.example.com:5986 failed ('openssl version'): "
        "'openssl' is not recognized as the name of a cmdlet, function, script file, "
        "or operable program."
    )
    with patch(
        "pqc_scanner.endpoint_winrm.run_remote_powershell", side_effect=not_found
    ):
        with pytest.raises(WinRMConnectionError, match="no bundled openssl found"):
            collect_openssl_version("host.example.com", password="s3cret")


def test_collect_openssl_version_other_failure_propagates_unchanged():
    conn_err = WinRMConnectionError("winrm host.example.com:5986 failed: Access is denied.")
    with patch(
        "pqc_scanner.endpoint_winrm.run_remote_powershell", side_effect=conn_err
    ):
        with pytest.raises(WinRMConnectionError, match="Access is denied"):
            collect_openssl_version("host.example.com", password="s3cret")


# --- collect_winrm_endpoint_findings ---


def test_collect_winrm_endpoint_findings_records_errors_per_collector():
    def fake_run_remote_powershell(host, command, **kwargs):
        if "Get-TlsCipherSuite" in command:
            raise WinRMConnectionError("Access is denied.")
        if command == "openssl version":
            raise WinRMConnectionError(
                "'openssl' is not recognized as the name of a cmdlet, function, "
                "script file, or operable program."
            )
        if command == "Get-TlsEccCurve":
            raise WinRMConnectionError("Access is denied.")
        raise AssertionError(f"unexpected command: {command}")

    with patch(
        "pqc_scanner.endpoint_winrm.run_remote_powershell",
        side_effect=fake_run_remote_powershell,
    ):
        result = collect_winrm_endpoint_findings("host.example.com", password="s3cret")

    assert result.host == "host.example.com"
    assert result.findings == []
    assert len(result.errors) == 3
    assert any("tls_cipher_suites" in e for e in result.errors)
    assert any("openssl_version" in e and "no bundled openssl found" in e for e in result.errors)
    assert any("tls_ecc_curves" in e for e in result.errors)


def test_collect_winrm_endpoint_findings_assembles_findings_from_all_collectors():
    def fake_run_remote_powershell(host, command, **kwargs):
        if "Get-TlsCipherSuite" in command:
            return "TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384"
        if command == "openssl version":
            return "OpenSSL 3.2.1 30 Jan 2024"
        if command == "Get-TlsEccCurve":
            return "NistP256\nX25519_MLKEM768"
        raise AssertionError(f"unexpected command: {command}")

    with patch(
        "pqc_scanner.endpoint_winrm.run_remote_powershell",
        side_effect=fake_run_remote_powershell,
    ):
        result = collect_winrm_endpoint_findings("host.example.com", password="s3cret")

    assert result.errors == []
    sources = {f.source for f in result.findings}
    assert sources == {"get_tlsciphersuite", "openssl_version", "get_tlsecccurve"}
    by_source = {f.source: f for f in result.findings if f.source == "get_tlsecccurve"}


def test_collect_tls_ecc_curves_classifies_classical_and_pqc_hybrid_groups():
    with patch(
        "pqc_scanner.endpoint_winrm.run_remote_powershell",
        return_value="NistP256\nNistP384\nX25519_MLKEM768\nSecP384r1_MLKEM1024\n",
    ):
        findings = collect_tls_ecc_curves("host.example.com", password="s3cret")

    by_algorithm = {f.algorithm: f.category for f in findings}
    assert by_algorithm["NistP256"] == Category.CLASSICAL_NOT_PQ_SAFE
    assert by_algorithm["NistP384"] == Category.CLASSICAL_NOT_PQ_SAFE
    assert by_algorithm["X25519_MLKEM768"] == Category.PQC_READY
    assert by_algorithm["SecP384r1_MLKEM1024"] == Category.PQC_READY
    assert all(f.source == "get_tlsecccurve" for f in findings)
