# pqc-scanner

Scans a codebase for cryptography that quantum computers will eventually break, and grades it.

RSA, DSA, ECDSA, ECDH, and plain Diffie-Hellman all depend on factoring or discrete logs being hard. Shor's algorithm kills that assumption on a large enough quantum computer. Kyber (ML-KEM), Dilithium (ML-DSA), Falcon, and SPHINCS+ don't have this problem - they're built on math nobody knows how to speed up with a quantum computer. This tool tells you which camp your code is actually in.

It's regex over source files, nothing fancier. That's on purpose - a real audit needs a human, but most codebases don't even have a rough number for "how much of our crypto is quantum-safe." This gets you that number in under a minute.

## Install

```bash
cd pqc-scanner
python3 -m venv .venv
.venv/bin/pip install -e .
```

## Use

```bash
# scan a local directory
.venv/bin/pqc-scan ./my-project

# scan a GitHub repo directly (shallow-cloned to a temp dir, cleaned up after)
.venv/bin/pqc-scan https://github.com/some-org/some-repo

# write a shareable HTML report instead of printing to the terminal
.venv/bin/pqc-scan ./my-project --format html --out report.html

# machine-readable output for scripting or CI
.venv/bin/pqc-scan ./my-project --format json --out report.json

# probe a live host instead of source on disk - OpenSSL version, the SSH
# server's negotiated KEX algorithms, and (optionally) TLS group negotiation.
# Requires an explicit authorization flag - it refuses to connect without it.
.venv/bin/pqc-scan ssh://user@host --i-am-authorized-to-scan-this-host --tls-port 443

# same, but also mirror a path from the remote host and scan it with the
# normal source-code rules in the same command
.venv/bin/pqc-scan ssh://user@host --i-am-authorized-to-scan-this-host --remote-path /opt/myapp

# the Windows equivalent, over WinRM - checks OpenSSL (if bundled), Schannel's
# configured cipher suites, and Get-TlsEccCurve (where the post-quantum
# hybrid groups Windows has shipped actually show up)
export WINRM_PASSWORD=...
.venv/bin/pqc-scan winrm://user@host --i-am-authorized-to-scan-this-host
```

To view an HTML report, open the file directly in a browser, or serve it locally:

```bash
python3 -m http.server 8421 --directory .
# then open http://localhost:8421/report.html
```

## What it looks for

| Category | Meaning | Examples |
|---|---|---|
| `classical_not_pq_safe` | Broken by Shor's algorithm on a quantum computer | RSA, DSA, ECDSA, ECDH, plain DH (also ed25519/x25519 - strong classically, still quantum-vulnerable) |
| `pqc_ready` | Already post-quantum | Kyber/ML-KEM, Dilithium/ML-DSA, Falcon, SPHINCS+ |
| `symmetric_ok` | Fine against quantum attacks in practice | AES, ChaCha20 |
| `hash_info` | Informational only, not broken by Shor's algorithm | SHA-256, SHA-3, SHA-512 |

The score is `100 * pqc_ready / (pqc_ready + classical_not_pq_safe)`. Only the two categories actually in tension get compared - a repo that's pure symmetric/hash crypto has nothing to migrate, so it gets `N/A` instead of a grade.

| Grade | Score | What it means |
|---|---|---|
| A | 90-100 | Almost all the asymmetric crypto found is already post-quantum. Little left to migrate. |
| B | 75-89 | Mostly post-quantum, but a real chunk of classical crypto remains. |
| C | 50-74 | Roughly split between classical and post-quantum. Meaningful exposure either way. |
| D | 25-49 | Mostly still classical. Migration has barely started. |
| F | 0-24 | Almost entirely, or entirely, classical. No real post-quantum adoption detected. |
| N/A | - | No classical or post-quantum asymmetric crypto found at all - nothing to grade (the repo may still use plenty of symmetric/hash crypto, which isn't part of this score). |

A grade is a ratio of what the scanner found, not a safety certification. Grade A doesn't mean a codebase is immune to quantum attacks - it means that among the asymmetric crypto calls this regex recognized, nearly all of them are post-quantum algorithms rather than classical ones. It says nothing about symmetric/hash usage, and nothing about crypto written in a way the rules don't recognize yet (see "Known limits" below).

## 29 real repos, scanned

Didn't want to publish numbers against toy fixtures, so here's the scanner pointed at twenty-nine popular, real-world codebases:

| Repository | Stars | Grade | Score | Classical | PQC-ready | Symmetric | Hash |
|---|---|---|---|---|---|---|---|
| [golang/go](https://github.com/golang/go) | 139,778 | F | 24.8 | 288 | 95 | 69 | 178 |
| [kubernetes/kubernetes](https://github.com/kubernetes/kubernetes) | 129,220 | F | 0.9 | 224 | 2 | 47 | 119 |
| [elastic/elasticsearch](https://github.com/elastic/elasticsearch) | 78,945 | F | 0.0 | 15 | 0 | 1 | 15 |
| [moby/moby](https://github.com/moby/moby) | 72,343 | F | 0.0 | 2 | 0 | 0 | 18 |
| [ethereum/go-ethereum](https://github.com/ethereum/go-ethereum) | 51,494 | F | 0.0 | 93 | 0 | 20 | 53 |
| [hashicorp/terraform](https://github.com/hashicorp/terraform) | 50,500 | F | 0.0 | 4 | 0 | 0 | 17 |
| [curl/curl](https://github.com/curl/curl) | 43,819 | F | 0.0 | 2 | 0 | 0 | 7 |
| [tailscale/tailscale](https://github.com/tailscale/tailscale) | 40,247 | F | 10.1 | 170 | 19 | 4 | 87 |
| [hashicorp/vault](https://github.com/hashicorp/vault) | 36,595 | F | 2.7 | 430 | 12 | 18 | 108 |
| [apache/kafka](https://github.com/apache/kafka) | 34,409 | F | 0.0 | 3 | 0 | 0 | 3 |
| [openssl/openssl](https://github.com/openssl/openssl) | 31,626 | C | 71.8 | 57 | 145 | 110 | 66 |
| [openjdk/jdk](https://github.com/openjdk/jdk) | 23,605 | F | 12.8 | 150 | 22 | 58 | 23 |
| [postgres/postgres](https://github.com/postgres/postgres) | 23,072 | F | 0.0 | 1 | 0 | 11 | 6 |
| [dotnet/runtime](https://github.com/dotnet/runtime) | 18,481 | F | 6.2 | 541 | 36 | 130 | 86 |
| [paramiko/paramiko](https://github.com/paramiko/paramiko) | 9,924 | D | 36.4 | 7 | 4 | 4 | 0 |
| [rustls/rustls](https://github.com/rustls/rustls) | 7,894 | A | 100.0 | 0 | 70 | 0 | 8 |
| [pyca/cryptography](https://github.com/pyca/cryptography) | 7,871 | C | 57.5 | 244 | 330 | 154 | 652 |
| [cosmos/cosmos-sdk](https://github.com/cosmos/cosmos-sdk) | 7,096 | F | 0.0 | 18 | 0 | 0 | 55 |
| [signalapp/libsignal](https://github.com/signalapp/libsignal) | 6,208 | C | 61.1 | 7 | 11 | 12 | 230 |
| [bitcoinjs/bitcoinjs-lib](https://github.com/bitcoinjs/bitcoinjs-lib) | 6,004 | N/A | - | 0 | 0 | 0 | 0 |
| [openssh/openssh-portable](https://github.com/openssh/openssh-portable) | 4,132 | C | 57.1 | 9 | 12 | 1 | 13 |
| [bcgit/bc-java](https://github.com/bcgit/bc-java) | 2,718 | B | 89.0 | 392 | 3176 | 74 | 15 |
| [indutny/elliptic](https://github.com/indutny/elliptic) | 1,765 | N/A | - | 0 | 0 | 0 | 2 |
| [cloudflare/circl](https://github.com/cloudflare/circl) | 1,762 | D | 26.7 | 66 | 24 | 8 | 32 |
| [rosenpass/rosenpass](https://github.com/rosenpass/rosenpass) | 1,498 | C | 71.4 | 4 | 10 | 6 | 0 |
| [RustCrypto/RSA](https://github.com/RustCrypto/RSA) | 678 | F | 0.0 | 71 | 0 | 0 | 209 |
| [Yubico/java-webauthn-server](https://github.com/Yubico/java-webauthn-server) | 571 | D | 42.9 | 4 | 3 | 0 | 1 |
| [paulmillr/noble-post-quantum](https://github.com/paulmillr/noble-post-quantum) | 380 | A | 100.0 | 0 | 26 | 0 | 0 |
| [open-quantum-safe/liboqs-python](https://github.com/open-quantum-safe/liboqs-python) | 247 | A | 100.0 | 0 | 47 | 0 | 0 |

The headline hasn't changed from the first ten: Go's own standard library - 140k stars, what a sizable fraction of all backend infrastructure is written in - still comes back grade F. Kubernetes, built on that same standard library, scores 0.9. go-ethereum, bouncing on roughly half a trillion dollars of on-chain value, is a flat zero. Mass classical adoption is still the norm, not the exception. Most of the newest batch - elasticsearch, moby, terraform, curl, kafka, postgres - sit at or near zero for the same structural reason: they delegate their actual TLS/key-exchange work to a backend library or the runtime underneath them, rather than calling PQC-relevant APIs in their own source. A low score there says "this specific codebase's own code doesn't touch post-quantum crypto," not "this software can't support it."

### The scanner was wrong in eight places, so we fixed it

The first ten-repo run disclosed three cases where the scanner missed real post-quantum adoption under an unrecognized name (paramiko, libsignal, Yubico's webauthn-server). Running it against ten more repos turned up the same problem at a much bigger scale: **golang/go, openjdk/jdk, pyca/cryptography, kubernetes, vault, and cosmos-sdk all came back as false zero-PQC**, and this time it wasn't an obscure third-party crate name - it was three major language ecosystems shipping NIST-standardized ML-KEM/ML-DSA support natively, after our rules were written:

- Go 1.24 added `crypto/mlkem` to the standard library itself, plus `X25519MLKEM768` as the default hybrid key exchange in `crypto/tls`.
- JDK 24 registered `ML-KEM` and `ML-DSA` as standard JCA algorithm names (JEP 496/497) - no third-party provider needed anymore.
- The `cryptography` package added native `mlkem`/`mldsa` modules (47.0.0 and 49.0.0) - the same module paramiko's own `kex_mlkem.py` draws on.

That's a different kind of gap than a one-off crate name: it meant every consumer of these three ecosystems' own standard libraries was getting graded as if post-quantum crypto didn't exist for them. We verified the exact current API surface against primary sources and added real rules for all three, plus `aws-lc-rs`'s ML-KEM path (what rustls actually uses by default) and the `@noble/post-quantum` npm package. Re-scanning: paramiko, Yubico, pyca/cryptography, rustls, and noble-post-quantum all jumped to accurate, much better grades. **libsignal went from a disclosed gap to correctly detected too** - not because we added a rule for its actual crate (`libcrux-ml-kem`), but because Signal's own protocol code names its internal key-type enum `KeyType::MLKEM1024`, which the broadened pattern happened to catch anyway.

Scanning C and OpenSSH after adding C/C++ support turned up the same pattern a fourth and fifth time, and this round the gap was even more striking than the earlier ones - **openssl/openssl itself came back grade F (0 PQC hits) against the actual library this project's own C rules were modeled on**, and **openssh/openssh-portable, the project that coined the algorithm names our Go and Rust rules already detect, came back grade F too**:

- OpenSSL 3.5 added ML-KEM and ML-DSA as native, built-in `EVP_PKEY` types (`EVP_PKEY_ML_KEM_768`, algorithm name `"ML-KEM-768"`, and the ML-DSA equivalents) - no `oqs-provider` plugin needed anymore, confirmed by reading `crypto/ml_kem/ml_kem.c` and `crypto/ml_dsa/ml_dsa_params.c` directly.
- OpenSSH's own `myproposal.h` and `kexgen.c` define `mlkem768x25519-sha256` and `sntrup761x25519-sha512` as literal KEX algorithm strings - the exact names other implementations advertise when they claim PQC-hybrid SSH support, sitting right there in the code that invented them.

Added rules for both. openssl/openssl went from F/0.0 to **C/71.8** (145 PQC hits, sampled by hand - test suite macros instantiating ML-KEM-512/768/1024 and ML-DSA-44/65/87, and real `EVP_PKEY_CTX_new_from_name` calls, not noise). openssh-portable went from F/0.0 to **C/57.1**. Re-running the earlier batch, nodejs/node also jumped (it vendors a chunk of this surface) - still being verified by hand before we publish its new number here.

Two things that look like contradictions but aren't:

- **Kubernetes scores 0.9 despite running on a Go version that does hybrid-PQ TLS by default.** That's real - the scanner can only credit code that actually touches a PQC-relevant API, and k8s's own source barely references `mlkem`/`X25519MLKEM768` directly (2 hits). Inheriting safer defaults from your runtime isn't the same as your own code using them, and conflating the two would be a worse README than an honest one.
- **Tailscale scores 10.1, and its own docs say it isn't post-quantum yet - both are true.** The 19 PQC hits are all in Tailscale's control-plane HTTPS code (their `derper` relay, control server TLS tests), which inherits Go's default. Their docs are talking about the WireGuard tunnel's own crypto, a completely different code path, which is still classical. Checked the actual matched lines by hand before trusting this one.

What's still a real, unfixed gap: **cosmos-sdk's ML-DSA-65 account/validator keys don't show up (still 0 PQC)** - it's not using the JCA/stdlib/aws-lc-rs path any of today's new rules cover, and we haven't found the actual mechanism yet. And the original JS dependency-name gaps are unchanged: **bitcoinjs-lib** depends on `tiny-secp256k1`, not `elliptic`, and **elliptic** is the package itself, so it never imports itself by name - both still read as N/A/zero for reasons that have nothing to do with their actual crypto posture.

## Supported languages

Python, JavaScript/TypeScript, Go, Java, Rust, C/C++, C#. Detection rules live in `pqc_scanner/rules/<language>_rules.py` - each is a flat list of `Rule(id, language, pattern, algorithm, category, note)`. Adding a new pattern is adding one `Rule` to the right file; adding a new language is a new `*_rules.py` file plus one line in `SUPPORTED_EXTENSIONS` in `scanner.py`.

## Project layout

```
pqc_scanner/
  models.py         Rule / Finding / ScanResult / scoring, shared by everything else
  scanner.py         walks a directory, applies every matching Rule, builds a ScanResult
  github.py          shallow-clones a GitHub URL to a temp dir for scanning
  endpoint.py        SSH connectivity, target parsing, source mirroring, live-posture checks
  endpoint_winrm.py  the Windows/WinRM equivalent of endpoint.py
  cli.py             the pqc-scan command
  rules/             one file per language, each a list of Rule objects
  report/
    terminal.py      colorized console output (rich)
    html.py          standalone shareable HTML report, for both local and endpoint scans
tests/
  test_scanner.py
  test_endpoint.py
  test_endpoint_winrm.py
  test_html_endpoint.py
  fixtures/          sample files per language, used by the tests
```

## Known limits

- Regex, not AST. It'll catch the right API calls but won't survive unusual formatting, and it has no idea what the code does with a key once it's generated.
- Always exits 0 - no CI-gating flag yet. Wire one up yourself if you want a bad grade to fail a build.
- If a library isn't in the rule files, usage of it just doesn't show up. That's a coverage gap, not a verdict that the code is safe - cosmos-sdk's ML-DSA keys and the two JS dependency-name misses above are current real examples.
- WinRM endpoint scanning hasn't been tested against a real Windows host yet - only against mocked `pywinrm` calls. The classification logic and target parsing are unit-tested; the actual wire protocol isn't proven.
- `--remote-path` (mirror-and-scan over SSH) only works for ssh:// targets so far, not winrm:// ones.
