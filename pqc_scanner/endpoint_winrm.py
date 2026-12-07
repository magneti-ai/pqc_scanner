"""Helpers for scanning a live remote Windows endpoint over WinRM: detect a
WinRM target and probe its actual cryptographic posture (bundled OpenSSL
version if any, and the TLS cipher suites Schannel is configured with).

This is the Windows counterpart to endpoint.py's SSH-based scanning. It is
intentionally a separate module rather than an extension of endpoint.py:
WinRM is not SSH, there is no system `ssh`/`scp`-equivalent binary to shell
out to on a non-Windows dev machine, and - unlike SSH's agent/known_hosts
based auth - WinRM realistically needs an explicit password or a configured
Windows credential. We use the `pywinrm` library for the actual wire
protocol (WS-Management/SOAP over HTTP(S)) rather than reimplementing that,
the same way endpoint.py leans on the system `ssh`/`scp` binaries instead of
a Python SSH library - there is just no equivalent "always there" system
binary for WinRM to shell out to here, so a library is the right tool.

This module assumes the caller has already confirmed the user is authorized
to connect to and probe the target host - nothing in here enforces that;
`run_remote_powershell` will happily connect to whatever host/user/password
it is given.

`pywinrm` itself is an optional dependency (the `winrm` extra, since most
scans - local dir, GitHub repo, ssh:// - never touch it): `import winrm` is
deferred to inside `run_remote_powershell`, the only function in this module
that talks to it, so `is_winrm_target`/`parse_winrm_target` (pure regex) and
importing this module at all keep working with no extra installed, and the
ImportError only surfaces for someone actually attempting a WinRM scan.
"""
from __future__ import annotations

import os
import re
from typing import Optional

from .models import Category, EndpointFinding, EndpointScanResult

WINRM_URL_PREFIX = "winrm://"

# user@host[:port] - host may be a hostname, dotted IPv4, or bracketed IPv6.
# Same shape as endpoint.py's _BARE_TARGET_RE, duplicated here rather than
# imported so this module stays self-contained and doesn't reach into
# endpoint.py's internals. The user charset also matches endpoint.py's:
# restricted to letters/digits/dot/underscore/hyphen rather than merely
# "not @, /, whitespace". This module never shells out (pywinrm talks
# WS-Management/SOAP over HTTP, not argv), so the argument-injection this
# guarded against in endpoint.py doesn't apply here today - but keeping the
# same restricted charset avoids an unexplained asymmetry with the module
# this one is explicitly modeled on, and means a future refactor that *did*
# shell out wouldn't silently reintroduce that class of bug.
_BARE_TARGET_RE = re.compile(
    r"^(?:(?P<user>[A-Za-z0-9._-]+)@)?(?P<host>\[[0-9a-fA-F:]+\]|[A-Za-z0-9._-]+)(?::(?P<port>\d+))?$"
)


def is_winrm_target(s: str) -> bool:
    """Return True if `s` looks like a WinRM target: `winrm://user@host[:port]`.

    Unlike `is_ssh_target`, this does not also recognize a bare
    `user@host[:port]` form - that bare form is already claimed by
    `is_ssh_target`, and WinRM has no equivalent "this is just how you name
    a remote host" convention that would make a bare hostname unambiguously
    mean WinRM rather than SSH. Conservative on purpose, same spirit as
    `is_ssh_target`/`is_github_url` - a plain local path, a URL for another
    scheme (`ssh://`, a GitHub URL, ...), or anything missing the
    `winrm://` prefix returns False."""
    if not s.startswith(WINRM_URL_PREFIX):
        return False
    rest = s[len(WINRM_URL_PREFIX) :]
    rest = rest.split("/", 1)[0]  # drop any trailing /path
    return bool(_BARE_TARGET_RE.match(rest))


def parse_winrm_target(s: str) -> tuple[Optional[str], str, int]:
    """Parse a WinRM target into (user, host, port), defaulting port to 5986
    (WinRM's standard HTTPS port) and user to None when not given. Only
    accepts the `winrm://` form - see `is_winrm_target`."""
    if not s.startswith(WINRM_URL_PREFIX):
        raise ValueError(f"Not a valid WinRM target: {s!r}")
    rest = s[len(WINRM_URL_PREFIX) :]
    rest = rest.split("/", 1)[0]  # drop any trailing /path

    match = _BARE_TARGET_RE.match(rest)
    if not match:
        raise ValueError(f"Not a valid WinRM target: {s!r}")

    user = match.group("user")
    host = match.group("host")
    port = int(match.group("port")) if match.group("port") else 5986
    return user, host, port


class WinRMConnectionError(Exception):
    pass


def _redact_password(text: str, password: Optional[str]) -> str:
    """Strip `password` out of `text` before it becomes part of an error
    message.

    `WinRMConnectionError` messages flow into `EndpointScanResult.errors`,
    which `cli.py` writes verbatim into JSON/HTML reports meant to be
    shared or archived. The password itself never appears in `command`
    (every caller in this module passes a fixed PowerShell string), but the
    *transport* exception text is opaque to us - pywinrm/requests/NTLM's own
    exception reprs could in principle echo back request/auth details - so
    this scrubs the known secret defensively rather than trusting that
    they never do. A short, empty, or whitespace-only password is skipped
    so this can't accidentally redact something generic like a single
    digit out of an unrelated error string."""
    if not password or not password.strip():
        return text
    return text.replace(password, "[REDACTED]")


def run_remote_powershell(
    host: str,
    command: str,
    *,
    user: Optional[str] = None,
    password: Optional[str] = None,
    port: int = 5986,
) -> str:
    """Run `command` as PowerShell on the remote host over WinRM, using
    `pywinrm`'s `Session` (which itself wraps `Protocol`, the lower-level
    WS-Management/SOAP client) - same philosophy as endpoint.py's
    run_remote shelling out to the system `ssh` binary, except there is no
    universal system WinRM binary on a non-Windows dev machine to shell out
    to, so a library is the right substitute here.

    This is the only function in this module that talks to pywinrm
    directly; every collector below goes through it.

    WinRM authentication is not agent-based like SSH's - it realistically
    needs an explicit password (or a configured Windows credential, which
    is out of scope here). If `password` isn't passed explicitly, this
    reads one from the `WINRM_PASSWORD` environment variable rather than
    inventing any kind of interactive credential-prompt flow. Raises
    WinRMConnectionError if no password can be resolved at all, on any
    WinRM/transport failure, or on a nonzero PowerShell exit - in each case
    with the captured stderr/exception detail attached.

    Returns decoded, stripped stdout.

    Raises ImportError if the optional `winrm` extra (`pip install
    "pqc-scan[winrm]"`) isn't installed - deferred to here rather than a
    module-level import so every other function in this module (target
    parsing in particular) works without it."""
    import winrm

    resolved_password = password if password is not None else os.environ.get("WINRM_PASSWORD")
    if resolved_password is None:
        raise WinRMConnectionError(
            f"No WinRM password available for {host}:{port} - pass password= explicitly "
            "or set the WINRM_PASSWORD environment variable."
        )

    target = f"https://{host}:{port}/wsman"
    session = winrm.Session(target, auth=(user or "", resolved_password), transport="ssl")

    try:
        result = session.run_ps(command)
    except Exception as exc:
        # pywinrm's own exception hierarchy (transport errors, auth errors,
        # timeouts, the underlying requests library's own exceptions, ...)
        # isn't something we want this module coupled to - fold all of it
        # into the one connection-error type this module raises. Redact the
        # password first - see _redact_password's docstring for why.
        message = _redact_password(str(exc), resolved_password)
        raise WinRMConnectionError(f"winrm {host}:{port} failed ({command!r}): {message}") from exc

    if result.status_code != 0:
        stderr = result.std_err.decode(errors="ignore").strip() if result.std_err else ""
        # stderr here is the remote PowerShell command's own output, not a
        # transport-layer message - it realistically can't echo back a
        # password this module never passed into `command`. Redacted anyway
        # for defense in depth: this is the one other place a WinRMConnectionError
        # message gets built, and a future caller that *did* interpolate
        # the password into a command string would otherwise leak it here.
        stderr = _redact_password(stderr, resolved_password)
        raise WinRMConnectionError(f"winrm {host}:{port} failed ({command!r}): {stderr}")

    return result.std_out.decode(errors="ignore").strip()


# --- TLS cipher suite classification ---
#
# Verified against Microsoft's own cmdlet reference
# (learn.microsoft.com/en-us/powershell/module/tls/get-tlsciphersuite,
# current as documented through the windowsserver2025-ps moniker -
# Get-TlsCipherSuite is not deprecated and still exists on Windows Server
# 2016 through 2025). It returns one object per cipher suite with fields
# including Name (e.g. "TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384"), Exchange
# (e.g. "ECDH"), Cipher, and Protocols - we select just Name here, one per
# line, to keep the remote-side output trivial to parse.
#
# Importantly, a cipher suite *name* only ever encodes key exchange for
# TLS 1.2-style suites (ECDHE/DHE/RSA baked right into the name). TLS 1.3
# suite names (e.g. "TLS_AES_256_GCM_SHA384") carry no key-exchange
# component at all, because TLS 1.3 negotiates the key-exchange group
# separately via the "supported groups" extension - a mechanism this
# cmdlet doesn't touch.
#
# That matters for PQ-readiness specifically: per Microsoft's own "Windows
# TLS 1.3 and Post-Quantum Crypto FAQ"
# (techcommunity.microsoft.com/blog/post-quantum-crypto-tech-blog/
# windows-tls-1-3-and-post-quantum-crypto-faq/4556389), Windows/Schannel
# *has* shipped post-quantum hybrid key-exchange groups - X25519_MLKEM768,
# SecP256r1_MLKEM768, SecP384r1_MLKEM1024 - via Windows 11 24H2/25H2
# (KB5089573) and Windows Server 2025 (KB5099536), with a pure ML-KEM-only
# option following (KB5120998). But that support lives entirely in the
# separate "Supported Groups" mechanism (`Get-TlsEccCurve` /
# `Enable-TlsEccCurve`, and it's off by default even where the update is
# installed) - not in cipher suite names or objects. So Get-TlsCipherSuite
# structurally cannot show PQ-readiness either way: there is no
# PQC_READY cipher-suite name to match today, on any Windows version, and
# that's a limitation of this specific cmdlet's data model, not evidence
# that Windows itself lacks PQ support. We say so plainly in the finding
# note below rather than inventing a match that doesn't exist.
_CLASSICAL_KEY_EXCHANGE_TOKENS = {"ECDHE", "DHE", "RSA"}

_CIPHER_SUITE_NOTE = (
    "Classical key exchange (ECDHE/DHE/RSA) baked into this TLS 1.2-style cipher suite "
    "name - broken by Shor's algorithm on a sufficiently capable quantum computer. Note: "
    "Windows/Schannel has shipped post-quantum hybrid key-exchange groups (e.g. "
    "X25519_MLKEM768) as of the 2026 updates (KB5089573 for Windows 11 24H2/25H2, "
    "KB5099536 for Windows Server 2025), but those live in the separate Supported Groups "
    "mechanism (Get-TlsEccCurve/Enable-TlsEccCurve) and are off by default - "
    "Get-TlsCipherSuite's cipher suite names never carry PQ key-exchange info either way "
    "(TLS 1.3 names like TLS_AES_256_GCM_SHA384 omit key exchange entirely), so this "
    "collector alone can never confirm PQ-readiness. A scan with no PQC_READY suites here "
    "is the expected outcome, not a sign that PQ support is absent."
)


def _classify_cipher_suite(name: str) -> Optional[Category]:
    """Classify a Windows TLS cipher suite *name* as returned by
    Get-TlsCipherSuite's Name field (e.g.
    "TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384").

    Only classical key exchange is detectable from the name - see the
    module-level comment above for why there is deliberately no
    PQC_READY branch here."""
    tokens = set(name.upper().split("_"))
    if tokens & _CLASSICAL_KEY_EXCHANGE_TOKENS:
        return Category.CLASSICAL_NOT_PQ_SAFE
    return None


def collect_tls_cipher_suites(
    host: str, *, user: Optional[str] = None, password: Optional[str] = None, port: int = 5986
) -> list[EndpointFinding]:
    """Run `Get-TlsCipherSuite` on the remote host and classify each cipher
    suite name's key exchange. See the module-level comment above
    `_classify_cipher_suite` for the research behind the classification
    (and why there is no PQC_READY case for this particular cmdlet)."""
    output = run_remote_powershell(
        host,
        "Get-TlsCipherSuite | ForEach-Object { $_.Name }",
        user=user,
        password=password,
        port=port,
    )
    findings: list[EndpointFinding] = []
    for name in output.splitlines():
        name = name.strip()
        if not name:
            continue
        category = _classify_cipher_suite(name)
        if category is None:
            continue
        findings.append(
            EndpointFinding(
                host=host,
                port=port,
                source="get_tlsciphersuite",
                algorithm=name,
                category=category,
                note=_CIPHER_SUITE_NOTE,
                rule_id="endpoint-winrm-tls-cipher-suite",
            )
        )
    return findings


def collect_openssl_version(
    host: str, *, user: Optional[str] = None, password: Optional[str] = None, port: int = 5986
) -> list[EndpointFinding]:
    """Run `openssl version` on the remote host via PowerShell. Purely
    informational, same caveat as endpoint.py's collect_openssl_version -
    the version string alone doesn't determine PQ-safety.

    Many Windows apps bundle their own OpenSSL rather than relying on
    Schannel, so there's a real chance none is present at all. That's a
    normal, common outcome - not a connection failure - so if PowerShell
    reports the command isn't recognized, this re-raises WinRMConnectionError
    with wording that says so plainly; `collect_winrm_endpoint_findings`
    still routes it into `.errors` the same way it does an actual
    connection failure (there is nowhere else for a collector's failure to
    go), but the message itself distinguishes "nothing bundled here" from
    "couldn't reach the host"."""
    try:
        output = run_remote_powershell(
            host, "openssl version", user=user, password=password, port=port
        )
    except WinRMConnectionError as exc:
        message = str(exc)
        if "is not recognized" in message or "CommandNotFoundException" in message:
            raise WinRMConnectionError(
                f"no bundled openssl found on {host} (common and expected - many Windows "
                "apps rely solely on Schannel rather than shipping their own OpenSSL; "
                "this is not a connection problem)"
            ) from exc
        raise

    return [
        EndpointFinding(
            host=host,
            port=port,
            source="openssl_version",
            algorithm=output,
            category=Category.INFO,
            note=(
                "The OpenSSL version alone doesn't tell you whether this host is "
                "quantum-safe - it only tells you what's possible. Whether it "
                "actually is depends on which algorithms get negotiated, not "
                "which ones the library supports."
            ),
            rule_id="endpoint-winrm-openssl-version",
        )
    ]


# --- TLS "Supported Groups" (ECC curve) classification ---
#
# This is the mechanism that actually can show PQ-readiness on Windows -
# see the long comment above _classify_cipher_suite for why
# Get-TlsCipherSuite structurally can't. Get-TlsEccCurve lists the curves
# Schannel is configured to offer for key exchange (both classical ECC and,
# where enabled, the new PQ hybrid groups). Per Microsoft's own "Windows
# TLS 1.3 and Post-Quantum Crypto FAQ", the three hybrid groups currently
# shippable are X25519_MLKEM768, SecP256r1_MLKEM768, and SecP384r1_MLKEM1024
# (off by default even on an updated system - enabled via
# `Enable-TlsEccCurve -Name "X25519_MLKEM768" -Position 0`).
#
# Not independently re-verified against a live host: Get-TlsEccCurve's
# exact output shape (whether it prints bare curve-name strings one per
# line, which is how Microsoft's own examples render it, or objects with a
# property to select). Written for the bare-string case since that's what
# the documented examples show; if a live run shows otherwise, this is the
# first place to look.
_CLASSICAL_ECC_CURVES = {"nistp256", "nistp384", "nistp521", "curve25519"}
_PQC_HYBRID_GROUPS = {"x25519_mlkem768", "secp256r1_mlkem768", "secp384r1_mlkem1024"}


def _classify_ecc_curve(name: str) -> Optional[Category]:
    key = name.strip().lower()
    if key in _PQC_HYBRID_GROUPS:
        return Category.PQC_READY
    if key in _CLASSICAL_ECC_CURVES:
        return Category.CLASSICAL_NOT_PQ_SAFE
    return None


def collect_tls_ecc_curves(
    host: str, *, user: Optional[str] = None, password: Optional[str] = None, port: int = 5986
) -> list[EndpointFinding]:
    """Run Get-TlsEccCurve on the remote host and classify each curve/group
    it lists. Unlike collect_tls_cipher_suites, this collector CAN show
    PQ-readiness, because the hybrid PQ groups live in this "Supported
    Groups" mechanism rather than in cipher suite names."""
    output = run_remote_powershell(host, "Get-TlsEccCurve", user=user, password=password, port=port)
    findings: list[EndpointFinding] = []
    for name in output.splitlines():
        name = name.strip()
        if not name:
            continue
        category = _classify_ecc_curve(name)
        if category is None:
            continue
        note = {
            Category.PQC_READY: (
                "A post-quantum hybrid key-exchange group (pairs a PQ algorithm with a "
                "classical one, so it stays safe even if one side turns out to be broken) "
                "- enabled via Get-TlsEccCurve/Enable-TlsEccCurve."
            ),
            Category.CLASSICAL_NOT_PQ_SAFE: (
                "A classical elliptic-curve group with no post-quantum component - "
                "broken by Shor's algorithm on a sufficiently capable quantum computer."
            ),
        }[category]
        findings.append(
            EndpointFinding(
                host=host,
                port=port,
                source="get_tlsecccurve",
                algorithm=name,
                category=category,
                note=note,
                rule_id="endpoint-winrm-tls-ecc-curve",
            )
        )
    return findings


def collect_winrm_endpoint_findings(
    host: str, *, user: Optional[str] = None, password: Optional[str] = None, port: int = 5986
) -> EndpointScanResult:
    """Run every live-posture collector against `host` over WinRM and
    assemble an EndpointScanResult. A failure in any single collector
    (including the expected-and-common "no bundled openssl" case) is
    caught and recorded as a readable string in `.errors` instead of
    aborting the whole scan - mirrors collect_endpoint_findings in
    endpoint.py exactly."""
    result = EndpointScanResult(host=host)

    try:
        result.findings.extend(
            collect_tls_cipher_suites(host, user=user, password=password, port=port)
        )
    except WinRMConnectionError as exc:
        result.errors.append(f"tls_cipher_suites: {exc}")

    try:
        result.findings.extend(
            collect_openssl_version(host, user=user, password=password, port=port)
        )
    except WinRMConnectionError as exc:
        result.errors.append(f"openssl_version: {exc}")

    try:
        result.findings.extend(
            collect_tls_ecc_curves(host, user=user, password=password, port=port)
        )
    except WinRMConnectionError as exc:
        result.errors.append(f"tls_ecc_curves: {exc}")

    return result
