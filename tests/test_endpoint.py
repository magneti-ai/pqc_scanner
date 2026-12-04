import subprocess
from unittest.mock import patch

import pytest

from pqc_scanner.endpoint import (
    EndpointConnectionError,
    collect_openssl_version,
    collect_ssh_kex_algorithms,
    collect_tls_cipher,
    is_ssh_target,
    parse_ssh_target,
    run_remote,
)
from pqc_scanner.models import Category


# --- is_ssh_target / parse_ssh_target ---


def test_is_ssh_target_recognizes_ssh_url():
    assert is_ssh_target("ssh://user@host.example.com:2222/")
    assert is_ssh_target("ssh://host.example.com")


def test_is_ssh_target_recognizes_bare_forms():
    assert is_ssh_target("user@host.example.com")
    assert is_ssh_target("user@host.example.com:2222")
    assert is_ssh_target("host.example.com")


def test_is_ssh_target_rejects_local_path_and_github_url():
    assert not is_ssh_target("./my-project")
    assert not is_ssh_target("/tmp/some/path")
    assert not is_ssh_target("https://github.com/some-org/some-repo")
    assert not is_ssh_target(".")


def test_parse_ssh_target_url_form():
    user, host, port = parse_ssh_target("ssh://deploy@example.com:2222/")
    assert user == "deploy"
    assert host == "example.com"
    assert port == 2222


def test_parse_ssh_target_bare_form_with_defaults():
    user, host, port = parse_ssh_target("example.com")
    assert user is None
    assert host == "example.com"
    assert port == 22


def test_parse_ssh_target_bare_form_with_user_and_port():
    user, host, port = parse_ssh_target("deploy@example.com:2200")
    assert user == "deploy"
    assert host == "example.com"
    assert port == 2200


# --- run_remote ---


def _completed(stdout=b"", stderr=b"", returncode=0):
    return subprocess.CompletedProcess(args=["ssh"], returncode=returncode, stdout=stdout, stderr=stderr)


def test_run_remote_success_strips_and_decodes_stdout():
    with patch("pqc_scanner.endpoint.subprocess.run", return_value=_completed(stdout=b"  hello \n")) as mock_run:
        output = run_remote("example.com", "echo hello", user="deploy", port=2222, timeout=5)
    assert output == "hello"
    args = mock_run.call_args.args[0]
    assert args[0] == "ssh"
    assert "deploy@example.com" in args
    assert "-p" in args and "2222" in args


def test_run_remote_nonzero_exit_raises_with_stderr():
    with patch(
        "pqc_scanner.endpoint.subprocess.run",
        return_value=_completed(returncode=1, stderr=b"permission denied"),
    ):
        with pytest.raises(EndpointConnectionError, match="permission denied"):
            run_remote("example.com", "some command")


def test_run_remote_timeout_raises_endpoint_connection_error():
    with patch(
        "pqc_scanner.endpoint.subprocess.run",
        side_effect=subprocess.TimeoutExpired(cmd="ssh", timeout=15),
    ):
        with pytest.raises(EndpointConnectionError, match="Timed out"):
            run_remote("example.com", "some command", timeout=15)


# --- collect_openssl_version ---


def test_collect_openssl_version_reports_info_finding():
    with patch("pqc_scanner.endpoint.run_remote", return_value="OpenSSL 3.2.1 30 Jan 2024"):
        findings = collect_openssl_version("example.com")
    assert len(findings) == 1
    finding = findings[0]
    assert finding.source == "openssl_version"
    assert finding.category == Category.INFO
    assert finding.algorithm == "OpenSSL 3.2.1 30 Jan 2024"


# --- collect_ssh_kex_algorithms ---


def test_collect_ssh_kex_algorithms_classifies_via_sshd_t():
    sshd_output = (
        "kexalgorithms "
        "sntrup761x25519-sha512,mlkem768x25519-sha256,curve25519-sha256,"
        "diffie-hellman-group14-sha256"
    )
    with patch("pqc_scanner.endpoint.run_remote", return_value=sshd_output):
        findings = collect_ssh_kex_algorithms("example.com")

    by_algo = {f.algorithm: f.category for f in findings}
    assert by_algo["sntrup761x25519-sha512"] == Category.PQC_READY
    assert by_algo["mlkem768x25519-sha256"] == Category.PQC_READY
    assert by_algo["curve25519-sha256"] == Category.CLASSICAL_NOT_PQ_SAFE
    assert by_algo["diffie-hellman-group14-sha256"] == Category.CLASSICAL_NOT_PQ_SAFE
    assert all(f.source == "sshd_config" for f in findings)


def test_collect_ssh_kex_algorithms_falls_back_to_ssh_q_kex_on_permission_failure():
    q_kex_output = "curve25519-sha256\nsntrup761x25519-sha512\necdh-sha2-nistp256\n"

    def fake_run_remote(host, command, **kwargs):
        if command == "sshd -T":
            raise EndpointConnectionError("Permission denied (publickey)")
        assert command == "ssh -Q kex"
        return q_kex_output

    with patch("pqc_scanner.endpoint.run_remote", side_effect=fake_run_remote):
        findings = collect_ssh_kex_algorithms("example.com")

    assert findings, "expected fallback findings from ssh -Q kex"
    assert all(f.source == "ssh_-Q_kex" for f in findings)
    assert all("client" in f.note.lower() for f in findings)
    by_algo = {f.algorithm: f.category for f in findings}
    assert by_algo["sntrup761x25519-sha512"] == Category.PQC_READY
    assert by_algo["curve25519-sha256"] == Category.CLASSICAL_NOT_PQ_SAFE
    assert by_algo["ecdh-sha2-nistp256"] == Category.CLASSICAL_NOT_PQ_SAFE


# --- collect_tls_cipher ---


def test_collect_tls_cipher_classifies_pqc_hybrid_group():
    output = b"CONNECTED(00000003)\nNegotiated TLS1.3 group: X25519MLKEM768\n"
    with patch(
        "pqc_scanner.endpoint.subprocess.run",
        return_value=_completed(stdout=output),
    ):
        findings = collect_tls_cipher("example.com", 443)
    assert len(findings) == 1
    assert findings[0].algorithm == "X25519MLKEM768"
    assert findings[0].category == Category.PQC_READY
    assert findings[0].source == "tls:443"


def test_collect_tls_cipher_classifies_classical_group():
    output = b"CONNECTED(00000003)\nNegotiated TLS1.3 group: x25519\n"
    with patch(
        "pqc_scanner.endpoint.subprocess.run",
        return_value=_completed(stdout=output),
    ):
        findings = collect_tls_cipher("example.com", 443)
    assert len(findings) == 1
    assert findings[0].algorithm == "x25519"
    assert findings[0].category == Category.CLASSICAL_NOT_PQ_SAFE


def test_collect_tls_cipher_timeout_raises_endpoint_connection_error():
    with patch(
        "pqc_scanner.endpoint.subprocess.run",
        side_effect=subprocess.TimeoutExpired(cmd="openssl", timeout=10),
    ):
        with pytest.raises(EndpointConnectionError, match="Timed out"):
            collect_tls_cipher("example.com", 443)
