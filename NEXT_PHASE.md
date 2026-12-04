# Next phase (planned, not started)

Two work streams, independent of each other, both deferred until token usage resets.

## 1. Remote endpoint scanning (SSH / WinRM)

Goal: `pqc-scan ssh user@host` connects to a live machine, assesses its crypto
posture, and returns a result - not just static source on disk.

**Scope split, source scan vs. live posture:**
- Source scan over SSH: mirror a remote source tree (sftp/rsync into a temp
  dir) and run the existing `scan_path()` engine on it unchanged. Cheap,
  reuses everything.
- Live posture scan (the actually new part): things you can only learn by
  asking the running system, not by reading its source -
  - `openssl version` + installed libssl/openssl package version (apt/dpkg,
    yum/rpm, depending on distro)
  - sshd's *negotiated* config: `sshd -T | grep -iE 'kex|hostkey|ciphers|macs'`
    (what the server actually offers, not what a client could ask for)
  - TLS posture of any listening service: cipher suites / protocol versions
    actually negotiated (`openssl s_client -connect host:port` against each
    open port, or equivalent)
- Windows side: WinRM (pywinrm) or OpenSSH-on-Windows, not literal RDP.
  `Get-TlsCipherSuite` (PowerShell) for Schannel config, plus whatever
  OpenSSL-bundling apps are installed (many Windows apps vendor their own
  libssl rather than using Schannel).

**New data shape needed:** live-posture findings (negotiated KEX algorithm,
TLS cipher suite, OpenSSL version string) don't fit `Finding` as it exists
(file + line number). Needs either a parallel `EndpointFinding` type or an
extension to `Finding` where `file` becomes optional and a `source` field
(hostname/port/service) takes its place. Decide this before writing any
collection code - retrofitting it later touches every report renderer.

**Non-negotiable design requirement:** this connects to and probes a machine
that isn't the one running the tool. Ship it with an explicit
`--i-am-authorized-to-scan-this-host` flag (or equivalent friction), not just
a README warning. No endpoint scan runs without it.

**Order of operations when resumed:**
1. Lock the `EndpointFinding` shape first (touches everything downstream).
2. SSH source-tree mirroring (reuses `scan_path`, low risk, do first).
3. SSH live-posture collection (sshd config, openssl version, s_client).
4. WinRM live-posture collection (parity with SSH side).
5. Report rendering for the new finding type (terminal + HTML).

## 2. More language coverage: C/C++, C#, and OpenSSL-at-the-API-level

Currently zero coverage for C/C++ despite that being where OpenSSL,
wolfSSL, mbedTLS, and libsodium actually get called directly. Needs research
before writing regexes, same as every other rule file - don't guess API
names.

**C/C++ (new `c_rules.py`, extensions `.c .h .cpp .cc .cxx .hpp`):**
- Classical: `RSA_generate_key`, `EC_KEY_new`/`EC_KEY_generate_key`,
  `DH_generate_key`, `DSA_generate_key` (raw OpenSSL API); `EVP_PKEY_CTX_new_id`
  with `EVP_PKEY_RSA`/`EVP_PKEY_EC`/`EVP_PKEY_DSA` (modern EVP API, more common
  than the raw calls now); libsodium's `crypto_box_keypair` (X25519) and
  `crypto_sign_keypair` (Ed25519); mbedTLS `mbedtls_rsa_gen_key`,
  `mbedtls_ecdsa_genkey`; wolfSSL `wc_MakeRsaKey`, `wc_ecc_make_key`.
- PQC: liboqs C API (`OQS_KEM_new`, `OQS_SIG_new`) - same library family as
  the Python/Go bindings already covered; OpenSSL 3.2+ via the oqs-provider
  project (`OSSL_PROVIDER_load(NULL, "oqsprovider")`); wolfSSL has Kyber/Dilithium
  support behind build flags worth checking the real macro/function names for.
- Research before writing rules: confirm exact function signatures against
  current OpenSSL 3.x, mbedTLS, and wolfSSL headers - API surface has shifted
  across major versions (EVP_PKEY API superseding the old per-algorithm one).

**C# (new `csharp_rules.py`, extension `.cs`):**
- Classical: `RSA.Create()`, `ECDsa.Create()`, `DSA.Create()`,
  `ECDiffieHellman.Create()` (`System.Security.Cryptography`).
- PQC: no mainstream .NET PQC support yet as far as this plan knows - check
  for a BouncyCastle.NET port of BC's `Org.BouncyCastle.Pqc.*` namespace
  (mirrors the Java rules already written) before assuming there's nothing
  to detect. Verify current state when resumed, don't assume from today.

**Why this isn't just "OpenSSL rules":** OpenSSL is already indirectly
covered one layer up for languages that wrap it (Python's `cryptography`
links libssl, Node's `crypto` module is backed by it, Ruby/PHP similarly) -
the actual gap is languages that call OpenSSL's C API *directly*, which is
only C/C++. Framing this as "add OpenSSL rules" would be the wrong scope;
framing it as "add C/C++ (and C#) language support" is the right one.
