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
