# pqc-scanner

Scans source code or a live host for cryptography that quantum computers will eventually break, and grades it. In other words: a cryptography bill of materials (CBOM) generator - a per-finding inventory of exactly which algorithms your code and infrastructure actually call, by file and line.

RSA, DSA, ECDSA, ECDH, and plain Diffie-Hellman all depend on factoring or discrete logs being hard. Shor's algorithm kills that assumption on a large enough quantum computer. Kyber (ML-KEM), Dilithium (ML-DSA), Falcon, and SPHINCS+ don't have this problem - they're built on math nobody knows how to speed up with a quantum computer. This tool tells you which camp your code is in.

The target can be a local directory, a GitHub repo URL, or a live endpoint over SSH or WinRM - a VM, a bare-metal server, or a container, as long as it's reachable and you have credentials. Source scanning is regex over files, nothing fancier. That's on purpose - a real audit needs a human, but most codebases don't even have a rough number for "how much of our crypto is quantum-safe." This gets you that number in under a minute.

See [example-report.html](example-report.html) for what a report actually looks like (open it directly in a browser - no server needed).

## Install

```bash
cd pqc-scanner
python3 -m venv .venv
.venv/bin/pip install -e .
```

Scanning a `winrm://` target needs the optional `winrm` extra (`pywinrm` and its dependencies, only pulled in if you actually probe a Windows endpoint):

```bash
.venv/bin/pip install -e ".[winrm]"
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

# fail a CI job once the quantum-readiness score drops below a threshold;
# the report is still written either way - this only adds an exit code
.venv/bin/pqc-scan ./my-project --format json --out report.json --fail-under 70

# probe a live host instead of source on disk - OpenSSL version, the SSH
# server's negotiated KEX algorithms, and (optionally) TLS group negotiation.
# Requires an explicit authorization flag - it refuses to connect without it.
.venv/bin/pqc-scan ssh://user@host --i-am-authorized-to-scan-this-host --tls-port 443

# same, but also mirror a path from the remote host and scan it with the
# normal source-code rules in the same command
.venv/bin/pqc-scan ssh://user@host --i-am-authorized-to-scan-this-host --remote-path /opt/myapp

# the Windows equivalent, over WinRM - checks OpenSSL (if bundled), Schannel's
# configured cipher suites, and Get-TlsEccCurve (where the post-quantum
# hybrid groups Windows has shipped show up)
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

The score is `100 * pqc_ready / (pqc_ready + classical_not_pq_safe)`. Only the two categories in tension get compared - a repo that's pure symmetric/hash crypto has nothing to migrate, so it gets `N/A` instead of a grade.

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

Go's standard library scores F (24.8). Kubernetes, built on it, scores F (0.9). go-ethereum scores F (0.0). Most of the other large codebases here - elasticsearch, moby, terraform, curl, kafka, postgres - also sit at or near zero, for the same reason: they delegate TLS and key exchange to a backend library or the runtime underneath them, instead of calling PQC-relevant APIs in their own source. A low score here means the codebase's own source doesn't call post-quantum APIs directly - not that the software is incapable of it, which depends on whatever it's linked against.

### Native post-quantum support across ecosystems

Several language ecosystems now ship ML-KEM/ML-DSA support directly in their standard library or default crypto provider, instead of through a third-party package. Detection rules cover:

- Go 1.24 added `crypto/mlkem` to the standard library, plus `X25519MLKEM768` as the default hybrid key exchange in `crypto/tls`.
- JDK 24 registered `ML-KEM` and `ML-DSA` as standard JCA algorithm names (JEP 496/497).
- The Python `cryptography` package added native `mlkem`/`mldsa` modules (47.0.0 and 49.0.0) - the same module paramiko's `kex_mlkem.py` draws on.
- `aws-lc-rs` exposes an ML-KEM key-exchange group (rustls's default crypto provider), and the `@noble/post-quantum` npm package covers the JS/TS ecosystem.
- OpenSSL 3.5 added ML-KEM and ML-DSA as native, built-in `EVP_PKEY` types (`EVP_PKEY_ML_KEM_768`, algorithm name `"ML-KEM-768"`, and the ML-DSA equivalents).
- OpenSSH's own `myproposal.h` and `kexgen.c` define `mlkem768x25519-sha256` and `sntrup761x25519-sha512` as the hybrid KEX algorithm names other SSH implementations advertise when they claim PQC support.

These rules cover paramiko, Yubico's webauthn-server, pyca/cryptography, rustls, noble-post-quantum, openssl/openssl, and openssh/openssh-portable. libsignal is detected too, through its internal key-type enum `KeyType::MLKEM1024`, even though its actual crate (`libcrux-ml-kem`) isn't referenced by name in any rule.

### Reading specific results

- **Kubernetes scores 0.9 despite running on a Go version that does hybrid-PQ TLS by default.** The scanner only credits code that calls a PQC-relevant API directly; k8s's own source references `mlkem`/`X25519MLKEM768` directly in just 2 places. A score reflects what a codebase's own code calls, not what its runtime defaults to.
- **Tailscale scores 10.1; its own docs describe the product as not post-quantum yet.** Its 19 PQC-category matches are in control-plane HTTPS code (the `derper` relay, control-server TLS), which uses Go's default hybrid key exchange. The WireGuard tunnel itself - what the docs refer to - is a separate code path using unrelated, classical cryptography.
- **cosmos-sdk's ML-DSA-65 account/validator keys are not detected.** The implementation doesn't go through the JCA/stdlib/aws-lc-rs path current rules cover; the actual mechanism hasn't been mapped yet.
- **bitcoinjs-lib and elliptic both read as N/A/zero.** bitcoinjs-lib depends on `tiny-secp256k1`, not `elliptic`; `elliptic` is the package itself and never imports itself by name. Neither result reflects anything about their actual crypto posture.

## Supported languages

Python, JavaScript/TypeScript, Go, Java, Kotlin, Rust, C/C++, C#, Terraform (`.tf`). Detection rules live in `pqc_scanner/rules/<language>_rules.py` - each is a flat list of `Rule(id, language, pattern, algorithm, category, note)`. Adding a new pattern is adding one `Rule` to the right file; adding a new language is a new `*_rules.py` file plus one line in `SUPPORTED_EXTENSIONS` in `scanner.py`.

Kotlin's rules (`.kt`/`.kts`) are derived from Java's rather than hand-duplicated: JCA calls (`KeyPairGenerator.getInstance("RSA")`, etc.) are textually identical between the two languages, so every Java rule applies to Kotlin unchanged except the one that requires Java's `new` keyword, which Kotlin doesn't have.

Terraform support flags AWS KMS `customer_master_key_spec`/`key_spec` declarations (classical RSA/ECC vs. post-quantum ML-DSA) directly in `.tf` files - real signal visible before a key is ever deployed, which the live-endpoint scan mode can't provide since it only inspects already-running hosts.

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

- Regex, not AST. It matches patterns against raw file text, with no idea whether a hit sits inside a comment, a string literal, or a test fixture demonstrating what *not* to do - any of those score identically to the same call in production code. It'll also catch the right API calls but won't survive unusual formatting (an aliased import, a wrapped/re-exported call), and it has no idea what the code does with a key once it's generated.
- Exits 0 by default. Pass `--fail-under <score>` if you want a bad grade to fail a CI build - see "Use" above.
- If a library isn't in the rule files, usage of it just doesn't show up. That's a coverage gap, not a verdict that the code is safe - cosmos-sdk's ML-DSA keys and the two JS dependency-name misses above are current real examples.
- WinRM endpoint scanning hasn't been tested against a real Windows host yet - only against mocked `pywinrm` calls. The classification logic and target parsing are unit-tested; the actual wire protocol isn't proven.
- `--remote-path` (mirror-and-scan over SSH) only works for ssh:// targets so far, not winrm:// ones.
