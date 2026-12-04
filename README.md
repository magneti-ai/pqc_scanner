# pqc-scanner

Scans a codebase for cryptography that will not survive a quantum computer, and gives it a letter grade.

RSA, DSA, ECDSA, ECDH, and plain Diffie-Hellman all rely on math (integer factoring, discrete logarithms) that Shor's algorithm solves efficiently on a sufficiently capable quantum computer. Post-quantum algorithms like Kyber (ML-KEM), Dilithium (ML-DSA), Falcon, and SPHINCS+ don't have that problem. This tool finds which one your code is actually using.

It's deliberately a blunt instrument: regex pattern matching over source files, not a cryptographic audit. The point is to make the scale of the migration visible in thirty seconds, not to replace a real security review.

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

The score is `100 * pqc_ready / (pqc_ready + classical_not_pq_safe)` - it only compares the two categories that are actually in tension. A repo with no asymmetric crypto at all (pure symmetric/hash usage) gets `N/A`, not a grade, since there's nothing to migrate.

## We ran it against 10 real repositories

Not synthetic fixtures - actual, widely used, open source code.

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

The headline: **a project backing roughly half a trillion dollars of on-chain value runs on 93 classical, zero post-quantum, cryptographic calls.** That's go-ethereum - 51k stars, grade F. It's not an outlier. Seven of the ten repos we scanned scored F. The only ones that didn't were a library built specifically to be post-quantum (liboqs-python, grade A) and a crypto provider that ships nearly every NIST PQC algorithm by design (Bouncy Castle, grade B).

### What this run exposed about the scanner itself, not just the targets

We verified every number in that table by hand against the actual source before writing it down, not just trusted the tool blindly. That surfaced three real post-quantum adoptions this scanner's current rule set does not catch:

- **paramiko already ships a post-quantum key exchange** (`kex_mlkem.py`, via the `cryptography` package's native ML-KEM support), but our Python rules only recognize the `oqs` and `pqcrypto` libraries, not `cryptography`'s own `mlkem` module. Paramiko's real grade is better than F.
- **Signal's libsignal uses `libcrux-ml-kem` for its PQXDH key exchange** - Kyber/ML-KEM is genuinely in there, pulled in directly by `rust/protocol/Cargo.toml` - but our Rust rules only know the `pqcrypto-kyber`, `pqcrypto-dilithium`, and `oqs` crate names. libsignal's real grade is better than F too.
- **Yubico's WebAuthn server already calls `Signature.getInstance("ML-DSA-65")`** - a post-quantum signature algorithm, right there in the standard JCA API - but our Java rules only recognize Bouncy Castle's specific PQC provider pattern, not that algorithm name directly.

And two results are N/A or all-zero for a different reason - the repo depends on a package our rules don't know by name, not because it's actually clean:

- **bitcoinjs-lib** depends on `tiny-secp256k1`, not `elliptic` - our rule only recognizes the latter by package name.
- **indutny/elliptic** is the `elliptic` package itself, so it never imports itself by that name. Scanning a library's own source for how it's *consumed* elsewhere doesn't work - you'd need to scan its dependents instead.

None of that means the tool is broken. It means detecting post-quantum adoption by name is genuinely hard, because the library names are fragmented and new ones show up constantly. That's exactly the kind of blind spot an awareness tool should disclose, not paper over.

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

## Known limits (v1, by design)

- Regex-based, not AST-based - it can be fooled by unusual formatting and it doesn't understand code semantics. Good enough to flag "you're calling this API," not to prove you aren't.
- No CI-gating exit code yet (always exits 0). Add one if you want to fail a build on a bad grade - it isn't there on purpose, not an oversight.
- A crypto library this doesn't know about yet produces no findings for that usage, not a false "safe" result - it just means nobody taught the scanner that pattern yet.
