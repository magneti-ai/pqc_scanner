"""Helpers for scanning a live remote endpoint over SSH: detect an SSH
target, mirror its source tree for `scan_path`, and probe its actual
cryptographic posture (OpenSSL version, negotiated SSH KEX algorithms, TLS
groups on any listening service).

This module assumes the caller has already confirmed the user is
authorized to connect to and probe the target host - nothing in here
enforces that; `run_remote` will happily connect to whatever host/user it
is given.
"""
from __future__ import annotations

import contextlib
import os
import re
import subprocess
import tempfile
from pathlib import Path
from typing import Optional

from ._fetch_limits import MAX_FETCH_SIZE_BYTES, fetch_size_bytes
from .models import Category, EndpointFinding, EndpointScanResult

SSH_URL_PREFIX = "ssh://"

# user@host[:port] - host may be a hostname, dotted IPv4, or bracketed IPv6.
# The user part is restricted to a conservative username charset (letters,
# digits, dot, underscore, hyphen) rather than merely "not @, /, whitespace":
# a looser charset would let a target string like
# "-oProxyCommand=...;id@victim.com" through, which `ssh`/`scp` would then
# parse as an option rather than a username when it lands as a bare argv
# token - i.e. local argument injection, not just a malformed username.
_BARE_TARGET_RE = re.compile(
    r"^(?:(?P<user>[A-Za-z0-9._-]+)@)?(?P<host>\[[0-9a-fA-F:]+\]|[A-Za-z0-9._-]+)(?::(?P<port>\d+))?$"
)


def is_ssh_target(s: str) -> bool:
    """Return True if `s` looks like an SSH target: `ssh://user@host[:port]`
    or the bare `user@host[:port]` / `host` form.

    Conservative on purpose - a plain local path (has a `/`, or is `.`/`..`
    relative) or a URL for another scheme (e.g. a GitHub URL) returns False.
    """
    if s.startswith(SSH_URL_PREFIX):
        return True
    if "://" in s:
        return False
    if "/" in s or "\\" in s:
        return False
    if s in (".", ".."):
        return False
    return bool(_BARE_TARGET_RE.match(s))


def parse_ssh_target(s: str) -> tuple[Optional[str], str, int]:
    """Parse an SSH target into (user, host, port), defaulting port to 22
    and user to None when not given. Accepts both the `ssh://` and bare
    `user@host[:port]` forms."""
    if s.startswith(SSH_URL_PREFIX):
        rest = s[len(SSH_URL_PREFIX) :]
        rest = rest.split("/", 1)[0]  # drop any trailing /path
    else:
        rest = s

    match = _BARE_TARGET_RE.match(rest)
    if not match:
        raise ValueError(f"Not a valid SSH target: {s!r}")

    user = match.group("user")
    host = match.group("host")
    port = int(match.group("port")) if match.group("port") else 22
    return user, host, port


class EndpointConnectionError(Exception):
    pass


def _ssh_destination(host: str, user: Optional[str]) -> str:
    return f"{user}@{host}" if user else host


def run_remote(
    host: str,
    command: str,
    *,
    user: Optional[str] = None,
    port: int = 22,
    timeout: int = 15,
) -> str:
    """Run `command` on the remote host over SSH, shelling out to the
    system `ssh` binary (same philosophy as this project using the system
    `git` binary rather than a Python git library - reuse the user's
    existing SSH config, agent, and known_hosts rather than reimplementing
    any of it).

    This is the only function in this module that invokes ssh directly;
    every collector below goes through it.

    Returns decoded, stripped stdout. Raises EndpointConnectionError with
    the captured stderr on a nonzero exit or a timeout."""
    destination = _ssh_destination(host, user)
    args = [
        "ssh",
        "-o",
        "BatchMode=yes",
        "-o",
        f"ConnectTimeout={timeout}",
        "-p",
        str(port),
        # Ends option parsing: even if `destination` somehow started with a
        # "-" (defense in depth on top of _BARE_TARGET_RE's charset
        # restriction), ssh cannot reinterpret it as a flag.
        "--",
        destination,
        command,
    ]
    try:
        result = subprocess.run(args, capture_output=True, timeout=timeout)
    except subprocess.TimeoutExpired as exc:
        raise EndpointConnectionError(
            f"Timed out connecting to {destination}:{port} after {timeout}s"
        ) from exc

    if result.returncode != 0:
        stderr = result.stderr.decode(errors="ignore").strip() if result.stderr else ""
        raise EndpointConnectionError(
            f"ssh {destination}:{port} failed ({command!r}): {stderr}"
        )

    return result.stdout.decode(errors="ignore").strip()


@contextlib.contextmanager
def mirror_source(
    host: str,
    remote_path: str,
    *,
    user: Optional[str] = None,
    port: int = 22,
    timeout: int = 120,
):
    """Copy `remote_path` from the remote host into a local temporary
    directory and yield its Path, cleaning up automatically on exit.

    Uses `scp -r` rather than rsync: scp ships with every OpenSSH install
    this project already depends on for `run_remote`, where rsync is a
    separate package that may not be present on either end. We don't need
    rsync's incremental-sync behavior here - this is a one-shot mirror for
    a single scan, not a repeated sync - so the simpler, more-portable tool
    wins.

    Note on trust: `remote_path` is scp'd recursively from a host this tool
    is explicitly scanning, which may be misconfigured or compromised.
    Legacy scp (pre-OpenSSH-9.0 default protocol) has had real filename-based
    path-traversal CVEs (e.g. CVE-2019-6111); this function targets an
    OpenSSH 9.0+ client, whose default SFTP-based transfer isn't vulnerable
    to that class of bug. As a second layer, any symlink that ends up
    pointing outside the destination tmpdir is stripped below, so a later
    `scan_path()` walk over the mirrored tree can't follow it out of the
    sandboxed directory.

    The mirrored tree is handed to the existing `scan_path()` engine
    unchanged by the caller; this function only does the copy."""
    destination = _ssh_destination(host, user)
    with tempfile.TemporaryDirectory() as tmpdir:
        args = [
            "scp",
            "-r",
            "-o",
            "BatchMode=yes",
            "-P",
            str(port),
            "--",
            f"{destination}:{remote_path}",
            tmpdir,
        ]
        try:
            subprocess.run(args, check=True, capture_output=True, timeout=timeout)
        except subprocess.TimeoutExpired as exc:
            raise EndpointConnectionError(
                f"Timed out mirroring {remote_path!r} from {destination}:{port} "
                f"after {timeout}s"
            ) from exc
        except subprocess.CalledProcessError as exc:
            stderr = exc.stderr.decode(errors="ignore") if exc.stderr else ""
            raise EndpointConnectionError(
                f"Failed to mirror {remote_path!r} from {destination}:{port}: {stderr.strip()}"
            ) from exc

        tmp_root = Path(tmpdir).resolve()
        # os.walk(..., followlinks=False) rather than Path.rglob("*"): see
        # the matching comment on scanner.py's _iter_source_files for why -
        # this walks a tree scp'd from the very host this tool is
        # scanning, which its own docstring already treats as potentially
        # compromised, so a self-referential directory symlink here isn't
        # a hypothetical. followlinks=False also means a symlinked
        # directory is never descended into, so only the symlink entry
        # itself is ever visited here - exactly what's being unlinked
        # below, never its target's contents.
        for dirpath, dirnames, filenames in os.walk(tmp_root, followlinks=False):
            for name in dirnames + filenames:
                entry = Path(dirpath) / name
                if entry.is_symlink():
                    target = entry.resolve(strict=False)
                    try:
                        target.relative_to(tmp_root)
                    except ValueError:
                        entry.unlink()

        size = fetch_size_bytes(tmp_root)
        if size > MAX_FETCH_SIZE_BYTES:
            raise EndpointConnectionError(
                f"Refusing to scan {remote_path!r} mirrored from "
                f"{destination}:{port}: tree is {size / (1024 * 1024):.0f}MB, "
                f"over the {MAX_FETCH_SIZE_BYTES // (1024 * 1024)}MB cap on an "
                "untrusted fetch"
            )
        yield Path(tmpdir)


# --- SSH KEX algorithm classification ---
#
# Verified against OpenSSH's own naming (openssh.org/pq.html, OpenSSH 9.9 and
# 10.0 release notes, RFC 9941):
#   - sntrup761x25519-sha512 (and its original @openssh.com-suffixed name)
#     has been OpenSSH's default hybrid PQ KEX since 9.0 (2022).
#   - mlkem768x25519-sha256 landed in OpenSSH 9.9 (2024) and became the
#     default in 10.0 - it pairs the standardized ML-KEM-768 with X25519.
# Everything else below is a classical EC/FFDHE-based KEX with no PQ
# component, broken by Shor's algorithm on a sufficiently large quantum
# computer.
_CLASSICAL_KEX = {
    "curve25519-sha256",
    "curve25519-sha256@libssh.org",
    "ecdh-sha2-nistp256",
    "ecdh-sha2-nistp384",
    "ecdh-sha2-nistp521",
    "diffie-hellman-group1-sha1",
    "diffie-hellman-group14-sha1",
    "diffie-hellman-group14-sha256",
    "diffie-hellman-group16-sha512",
    "diffie-hellman-group18-sha512",
    "diffie-hellman-group-exchange-sha1",
    "diffie-hellman-group-exchange-sha256",
}

_PQC_READY_KEX = {
    "sntrup761x25519-sha512",
    "sntrup761x25519-sha512@openssh.com",
    "mlkem768x25519-sha256",
}

# --- TLS group classification ---
#
# Verified against OpenSSL 3.5+ (which ships X25519MLKEM768 and
# SecP256r1MLKEM768/SecP384r1MLKEM1024 per the TLS "ML-KEM" hybrid key
# exchange draft) and the earlier Chrome/BoringSSL/Cloudflare PQC rollout
# (X25519Kyber768Draft00 - superseded by X25519MLKEM768 but still seen
# negotiated by not-yet-updated clients, so still worth recognizing).
_CLASSICAL_TLS_GROUPS = {
    "x25519",
    "secp256r1",
    "prime256v1",
    "secp384r1",
    "secp521r1",
    "ffdhe2048",
    "ffdhe3072",
    "ffdhe4096",
}

_PQC_READY_TLS_GROUPS = {
    "x25519mlkem768",
    "secp256r1mlkem768",
    "secp384r1mlkem1024",
    "x25519kyber768draft00",
}


def _classify_kex(name: str) -> Optional[Category]:
    if name in _PQC_READY_KEX:
        return Category.PQC_READY
    if name in _CLASSICAL_KEX:
        return Category.CLASSICAL_NOT_PQ_SAFE
    return None


def _classify_tls_group(name: str) -> Optional[Category]:
    key = name.lower()
    if key in _PQC_READY_TLS_GROUPS:
        return Category.PQC_READY
    if key in _CLASSICAL_TLS_GROUPS:
        return Category.CLASSICAL_NOT_PQ_SAFE
    return None


def collect_openssl_version(
    host: str, *, user: Optional[str] = None, port: int = 22
) -> list[EndpointFinding]:
    """Run `openssl version` on the remote host. Purely informational -
    the version string alone doesn't determine PQ-safety, the algorithms
    actually negotiated do (see collect_ssh_kex_algorithms /
    collect_tls_cipher for that)."""
    version = run_remote(host, "openssl version", user=user, port=port)
    return [
        EndpointFinding(
            host=host,
            port=port,
            source="openssl_version",
            algorithm=version,
            category=Category.INFO,
            note=(
                "The OpenSSL version alone doesn't tell you whether this host is "
                "quantum-safe - it only tells you what's possible. Whether it "
                "actually is depends on which algorithms get negotiated, not "
                "which ones the library supports."
            ),
            rule_id="endpoint-openssl-version",
        )
    ]


def collect_ssh_kex_algorithms(
    host: str, *, user: Optional[str] = None, port: int = 22
) -> list[EndpointFinding]:
    """Determine the SSH server's key exchange algorithms.

    Tries `sshd -T` first (run on the remote host via run_remote) - this
    reads sshd_config and reports what the server actually offers, but
    requires read access to that file, which an unprivileged account may
    not have. If that fails, falls back to `ssh -Q kex`, which only lists
    what the local client binary *supports* - not what any particular
    server actually offers - and is noted as a degraded result."""
    findings: list[EndpointFinding] = []
    try:
        output = run_remote(host, "sshd -T", user=user, port=port)
        kex_line = next(
            (line for line in output.splitlines() if line.lower().startswith("kexalgorithms")),
            None,
        )
        if kex_line is None:
            raise EndpointConnectionError("`sshd -T` output had no kexalgorithms line")
        algorithms = kex_line.split(None, 1)[1].split(",")
        source = "sshd_config"
        note_suffix = "This is the server's actual negotiated configuration (via `sshd -T`)."
    except EndpointConnectionError:
        output = run_remote(host, "ssh -Q kex", user=user, port=port)
        algorithms = [line.strip() for line in output.splitlines() if line.strip()]
        source = "ssh_-Q_kex"
        note_suffix = (
            "Degraded result: this came from `ssh -Q kex` because `sshd -T` was not "
            "available (likely a permissions issue reading sshd_config). It only shows "
            "which algorithms the local ssh client binary supports, not which ones the "
            "remote server actually offers - treat it as an upper bound, not ground truth."
        )

    for name in algorithms:
        name = name.strip()
        if not name:
            continue
        category = _classify_kex(name)
        if category is None:
            continue
        note = {
            Category.PQC_READY: (
                "A post-quantum hybrid KEX (pairs a PQ algorithm with a classical "
                "one, so it stays safe even if one side turns out to be broken). "
            ),
            Category.CLASSICAL_NOT_PQ_SAFE: (
                "A classical EC/DH-based key exchange with no post-quantum "
                "component - broken by Shor's algorithm on a sufficiently "
                "capable quantum computer. "
            ),
        }[category] + note_suffix
        findings.append(
            EndpointFinding(
                host=host,
                port=port,
                source=source,
                algorithm=name,
                category=category,
                note=note,
                rule_id="endpoint-ssh-kex",
            )
        )

    return findings


def collect_tls_cipher(host: str, tls_port: int, *, timeout: int = 10) -> list[EndpointFinding]:
    """Probe whatever TLS service is listening on `host:tls_port` directly
    (not over the SSH connection - this may or may not be the same service
    as the SSH host) and classify the negotiated group.

    Runs locally via `openssl s_client`, following the same local-subprocess
    error-handling pattern as the rest of this module."""
    args = [
        "openssl",
        "s_client",
        "-connect",
        f"{host}:{tls_port}",
        "-brief",
    ]
    try:
        result = subprocess.run(
            args,
            input=b"",
            capture_output=True,
            timeout=timeout,
        )
    except subprocess.TimeoutExpired as exc:
        raise EndpointConnectionError(
            f"Timed out probing TLS on {host}:{tls_port} after {timeout}s"
        ) from exc

    output = (result.stdout + result.stderr).decode(errors="ignore")

    group_match = re.search(r"(?im)^\s*(?:Negotiated TLS1\.3 group|Server Temp Key):\s*(\S+)", output)
    if group_match is None:
        raise EndpointConnectionError(
            f"Could not find a negotiated group in openssl s_client output for {host}:{tls_port}"
        )

    group = group_match.group(1)
    category = _classify_tls_group(group)
    if category is None:
        return []

    note = (
        "Post-quantum hybrid TLS 1.3 key exchange - stays safe even if one half breaks."
        if category == Category.PQC_READY
        else "Classical elliptic-curve/finite-field key exchange, broken by Shor's "
        "algorithm on a sufficiently capable quantum computer."
    )
    return [
        EndpointFinding(
            host=host,
            port=tls_port,
            source=f"tls:{tls_port}",
            algorithm=group,
            category=category,
            note=note,
            rule_id="endpoint-tls-group",
        )
    ]


def collect_endpoint_findings(
    host: str,
    *,
    user: Optional[str] = None,
    port: int = 22,
    tls_ports: Optional[list[int]] = None,
) -> EndpointScanResult:
    """Run every live-posture collector against `host` and assemble an
    EndpointScanResult. A failure in any single collector is caught and
    recorded as a readable string in `.errors` instead of aborting the
    whole scan."""
    result = EndpointScanResult(host=host)

    try:
        result.findings.extend(collect_openssl_version(host, user=user, port=port))
    except EndpointConnectionError as exc:
        result.errors.append(f"openssl_version: {exc}")

    try:
        result.findings.extend(collect_ssh_kex_algorithms(host, user=user, port=port))
    except EndpointConnectionError as exc:
        result.errors.append(f"ssh_kex_algorithms: {exc}")

    for tls_port in tls_ports or []:
        try:
            result.findings.extend(collect_tls_cipher(host, tls_port))
        except EndpointConnectionError as exc:
            result.errors.append(f"tls_cipher:{tls_port}: {exc}")

    return result
