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

## 10 real repos, scanned

Didn't want to publish numbers against toy fixtures, so here's the scanner pointed at ten popular, real-world codebases:

| Repository | Stars | Grade | Score | Classical | PQC-ready | Symmetric | Hash |
|---|---|---|---|---|---|---|---|
| [ethereum/go-ethereum](https://github.com/ethereum/go-ethereum) | 51,494 | F | 0.0 | 93 | 0 | 20 | 53 |
| [paramiko/paramiko](https://github.com/paramiko/paramiko) | 9,924 | F | 0.0 | 7 | 0 | 4 | 0 |
| [signalapp/libsignal](https://github.com/signalapp/libsignal) | 6,208 | F | 0.0 | 7 | 0 | 12 | 230 |
| [bitcoinjs/bitcoinjs-lib](https://github.com/bitcoinjs/bitcoinjs-lib) | 6,004 | N/A | - | 0 | 0 | 0 | 0 |
| [bcgit/bc-java](https://github.com/bcgit/bc-java) | 2,718 | B | 88.5 | 392 | 3024 | 74 | 15 |
| [indutny/elliptic](https://github.com/indutny/elliptic) | 1,765 | N/A | - | 0 | 0 | 0 | 2 |
| [cloudflare/circl](https://github.com/cloudflare/circl) | 1,762 | F | 19.5 | 66 | 16 | 8 | 32 |
| [RustCrypto/RSA](https://github.com/RustCrypto/RSA) | 678 | F | 0.0 | 71 | 0 | 0 | 209 |
| [Yubico/java-webauthn-server](https://github.com/Yubico/java-webauthn-server) | 571 | F | 0.0 | 4 | 0 | 0 | 1 |
| [open-quantum-safe/liboqs-python](https://github.com/open-quantum-safe/liboqs-python) | 247 | A | 100.0 | 0 | 47 | 0 | 0 |

go-ethereum - 51k stars, the thing roughly half a trillion dollars of on-chain value runs on - comes back grade F: 93 classical calls, zero post-quantum. Not a cherry-picked result either - seven of these ten repos scored F. The two that didn't are a library built to be post-quantum from day one (liboqs-python, A) and Bouncy Castle, which ships nearly every NIST PQC algorithm anyway (B).

### Where the scanner itself got it wrong

Before writing any of this down, we checked the source by hand, repo by repo. Good thing we did - three of these F grades are wrong, because the codebases already added post-quantum crypto under a name our rules don't recognize yet:

- paramiko has a `kex_mlkem.py`, using the `cryptography` package's native ML-KEM support. Our Python rules only look for the `oqs` and `pqcrypto` libraries.
- libsignal pulls in `libcrux-ml-kem` for its PQXDH key exchange, right there in `rust/protocol/Cargo.toml`. Our Rust rules only recognize `pqcrypto-kyber`, `pqcrypto-dilithium`, and `oqs`.
- Yubico's webauthn-server calls `Signature.getInstance("ML-DSA-65")` directly through the standard JCA API. Our Java rules only catch Bouncy Castle's own PQC provider pattern.

Two more results - bitcoinjs-lib and elliptic, both N/A or all-zero - are a different kind of blind spot. bitcoinjs-lib depends on `tiny-secp256k1`, not `elliptic`, and our rule only knows the latter by name. elliptic is the package itself, so it never requires itself - you'd have to scan something that *depends* on it, not the library.

Detecting "is this post-quantum" by library name turns out to be harder than it sounds, mostly because the names keep changing and nobody's settled on one. Felt worth saying out loud rather than quietly shipping a table that's wrong in five places.

## Supported languages

Python, JavaScript/TypeScript, Go, Java, Rust. Detection rules live in `pqc_scanner/rules/<language>_rules.py` - each is a flat list of `Rule(id, language, pattern, algorithm, category, note)`. Adding a new pattern is adding one `Rule` to the right file; adding a new language is a new `*_rules.py` file plus one line in `SUPPORTED_EXTENSIONS` in `scanner.py`.

## Project layout

```
pqc_scanner/
  models.py        Rule / Finding / ScanResult / scoring, shared by everything else
  scanner.py        walks a directory, applies every matching Rule, builds a ScanResult
  github.py         shallow-clones a GitHub URL to a temp dir for scanning
  cli.py             the pqc-scan command
  rules/             one file per language, each a list of Rule objects
  report/
    terminal.py       colorized console output (rich)
    html.py            standalone shareable HTML report
tests/
  test_scanner.py
  fixtures/           sample files per language, used by the tests
```

## Known limits

- Regex, not AST. It'll catch the right API calls but won't survive unusual formatting, and it has no idea what the code does with a key once it's generated.
- Always exits 0 - no CI-gating flag yet. Wire one up yourself if you want a bad grade to fail a build.
- If a library isn't in the rule files, usage of it just doesn't show up. That's a coverage gap, not a verdict that the code is safe - see the section above for three real examples.
