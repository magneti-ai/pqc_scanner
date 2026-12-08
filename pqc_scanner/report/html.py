"""Render a ScanResult to a single self-contained HTML document. Imports
nothing from this package besides pqc_scanner.models, per the package
contract in __init__.py.

Visual identity (CSS custom properties, light/dark handling) is deliberately
kept in lockstep with blog/computing-on-ciphertext.html so the scanner's
report reads as the same product line as that post - except for fonts: this
report is marketed as "standalone," and a report reviewed offline, in an
air-gapped environment, or behind a proxy that blocks Google domains would
otherwise silently lose its typography. So the --font-* custom properties
below use only OS-native font stacks, never a web font pulled from a CDN,
even though that means they don't pixel-match the blog post's Google Fonts
choices."""
from __future__ import annotations

import html as _html
from pathlib import Path

from pqc_scanner.models import (
    Category,
    EndpointFinding,
    EndpointScanResult,
    Finding,
    ScanResult,
    grade_caveat,
    remediation_for,
)

# Category order: CLASSICAL_NOT_PQ_SAFE leads every grouping, because the
# whole point of this report is to put those findings in front of the reader
# first. Mirrors pqc_scanner/report/terminal.py.
_CATEGORY_ORDER = [
    Category.CLASSICAL_NOT_PQ_SAFE,
    Category.PQC_READY,
    Category.SYMMETRIC_OK,
    Category.HASH_INFO,
]

_CATEGORY_LABEL = {
    Category.CLASSICAL_NOT_PQ_SAFE: "Classical, not PQ-safe",
    Category.PQC_READY: "PQC-ready",
    Category.SYMMETRIC_OK: "Symmetric, OK",
    Category.HASH_INFO: "Hash, informational",
}

_CATEGORY_CSS_CLASS = {
    Category.CLASSICAL_NOT_PQ_SAFE: "risk",
    Category.PQC_READY: "good",
    Category.SYMMETRIC_OK: "neutral",
    Category.HASH_INFO: "muted",
}

_SNIPPET_MAX = 90

_GRADE_VERDICT = {
    "A": "This codebase is in good shape. Almost everything here already "
    "uses math a quantum computer can't shortcut, and the gaps left are "
    "narrow enough to close without a rewrite.",
    "B": "Most of the cryptography here is already quantum-resistant. "
    "What's left runs on algorithms with a known expiration date, and it's "
    "worth closing those out before they're the last thing standing.",
    "C": "This repo is roughly split down the middle: about half the "
    "cryptography here will survive a quantum computer, and half won't. "
    "That's not a passing grade, it's a coin flip.",
    "D": "Most of the cryptography in this repo will not survive a "
    "quantum computer. The handful of post-quantum algorithms in use are "
    "outnumbered by the classical ones a capable enough attacker breaks "
    "for free.",
    "F": "Almost none of the cryptography in this repo would survive a "
    "quantum computer capable of running Shor's algorithm at scale. This "
    "is a migration that needs to start now, not a backlog item.",
    "N/A": "No cryptography relevant to a post-quantum migration turned up "
    "in this scan. There's nothing here to grade yet.",
}

_CSS = """
:root {
  --bg: #F6F5F1;
  --bg-raised: #FFFFFF;
  --border: #DEDBD3;
  --fg: #1B1D22;
  --fg-muted: #5B5E66;
  --accent: #3454D1;
  --accent-ink: #FFFFFF;
  --code-bg: #ECEAE4;
  --good: #2E7D46;
  --warn: #B45309;
  --bad: #C23B22;
  --font-display: -apple-system, "Segoe UI", "Helvetica Neue", system-ui, sans-serif;
  --font-body: -apple-system, "Segoe UI", Roboto, "Helvetica Neue", system-ui, sans-serif;
  --font-mono: ui-monospace, "SF Mono", "Cascadia Code", "Segoe UI Mono", Consolas, "Liberation Mono", monospace;
  color-scheme: light;
}
@media (prefers-color-scheme: dark) {
  :root:not([data-theme="light"]) {
    --bg: #121318;
    --bg-raised: #1B1D24;
    --border: #2D2F38;
    --fg: #ECEDF0;
    --fg-muted: #A0A3AD;
    --accent: #7C93FF;
    --accent-ink: #11131A;
    --code-bg: #1E2028;
    --good: #4ADE80;
    --warn: #FBBF24;
    --bad: #FF6B6B;
    color-scheme: dark;
  }
}
:root[data-theme="dark"] {
  --bg: #121318;
  --bg-raised: #1B1D24;
  --border: #2D2F38;
  --fg: #ECEDF0;
  --fg-muted: #A0A3AD;
  --accent: #7C93FF;
  --accent-ink: #11131A;
  --code-bg: #1E2028;
  --good: #4ADE80;
  --warn: #FBBF24;
  --bad: #FF6B6B;
  color-scheme: dark;
}

* { box-sizing: border-box; }
html, body { margin: 0; padding: 0; }
body {
  background: var(--bg);
  color: var(--fg);
  font-family: var(--font-body);
  font-size: 17px;
  line-height: 1.6;
  padding: 56px 16px 80px;
}
.page { max-width: 760px; margin: 0 auto; }

.eyebrow {
  font-family: var(--font-mono);
  font-size: 12px;
  letter-spacing: 0.08em;
  color: var(--accent);
  text-transform: uppercase;
  margin: 0 0 14px;
  text-align: center;
}

.hero { text-align: center; padding: 8px 0 28px; }
.hero-score {
  font-family: var(--font-display);
  font-weight: 700;
  font-size: clamp(64px, 14vw, 116px);
  line-height: 1;
  letter-spacing: -0.02em;
}
.hero-grade {
  font-family: var(--font-mono);
  font-size: 22px;
  letter-spacing: 0.06em;
  margin-top: 8px;
  font-weight: 500;
}
.hero-score.good, .hero-grade.good { color: var(--good); }
.hero-score.warn, .hero-grade.warn { color: var(--warn); }
.hero-score.risk, .hero-grade.risk { color: var(--bad); }
.hero-score.muted, .hero-grade.muted { color: var(--fg-muted); }

.verdict {
  font-size: 19px;
  color: var(--fg-muted);
  line-height: 1.55;
  max-width: 600px;
  margin: 0 auto 44px;
  text-align: center;
  text-wrap: balance;
}

/* Sits directly under the verdict (negative margin pulls it up into the
   verdict's own bottom margin) rather than only at the very bottom of the
   report as a footnote - this is the one sentence this tool makes about
   what its own grade does and doesn't mean, and a report that gets
   forwarded on its own (to a manager, an auditor, a customer) should
   carry it next to the grade, not bury it under everything else. Absent
   entirely for an N/A score (nothing to caveat), in which case .verdict's
   own margin stands unchanged. */
.grade-caveat {
  font-size: 13px;
  color: var(--fg-muted);
  line-height: 1.5;
  max-width: 520px;
  margin: -32px auto 44px;
  text-align: center;
  opacity: 0.85;
}

.stat-row {
  display: grid;
  grid-template-columns: repeat(4, 1fr);
  gap: 1px;
  background: var(--border);
  border: 1px solid var(--border);
  border-radius: 10px;
  overflow: hidden;
  margin: 0 0 48px;
}
.stat {
  background: var(--bg-raised);
  padding: 20px 14px;
  text-align: center;
}
.stat-value {
  font-family: var(--font-display);
  font-weight: 700;
  font-size: 32px;
  line-height: 1;
}
.stat-value.risk { color: var(--bad); }
.stat-value.good { color: var(--good); }
.stat-value.neutral { color: var(--fg); }
.stat-value.muted { color: var(--fg-muted); }
.stat-label {
  font-family: var(--font-mono);
  font-size: 11px;
  letter-spacing: 0.03em;
  color: var(--fg-muted);
  text-transform: uppercase;
  margin-top: 8px;
  line-height: 1.4;
}

h2 {
  font-family: var(--font-display);
  font-weight: 600;
  font-size: 24px;
  letter-spacing: -0.005em;
  margin: 48px 0 18px;
}

.findings-group { margin: 0 0 36px; }
.group-header {
  display: flex;
  align-items: baseline;
  gap: 10px;
  margin-bottom: 10px;
  padding-bottom: 8px;
  border-bottom: 1px solid var(--border);
}
.group-title {
  font-family: var(--font-display);
  font-weight: 600;
  font-size: 17px;
}
.group-count {
  font-family: var(--font-mono);
  font-size: 12.5px;
  color: var(--fg-muted);
}

.chip {
  display: inline-block;
  font-family: var(--font-mono);
  font-size: 10.5px;
  letter-spacing: 0.04em;
  text-transform: uppercase;
  padding: 2px 8px;
  border-radius: 999px;
  margin-left: 4px;
}
.chip.risk { background: var(--bad); color: var(--accent-ink); }
.chip.good { background: var(--good); color: var(--accent-ink); }
.chip.neutral { background: var(--border); color: var(--fg-muted); }
.chip.muted { background: var(--border); color: var(--fg-muted); }

.finding-row {
  display: grid;
  grid-template-columns: 2fr 0.8fr 1.1fr 2.3fr;
  gap: 18px;
  padding: 14px 16px;
  border-bottom: 1px solid var(--border);
  border-left: 3px solid transparent;
  font-size: 14px;
  align-items: start;
}
.finding-row:last-child { border-bottom: none; }
.finding-row.risk {
  border-left-color: var(--bad);
  background: var(--bg-raised);
}
.finding-row.good { border-left-color: var(--good); }

.f-file {
  font-family: var(--font-mono);
  font-size: 13px;
  word-break: break-all;
  color: var(--fg);
}
.f-file .line { color: var(--fg-muted); }
.f-lang { color: var(--fg-muted); font-size: 13px; }
.f-algo {
  font-family: var(--font-mono);
  font-size: 13px;
  font-weight: 500;
}
.f-note { color: var(--fg-muted); font-size: 13.5px; line-height: 1.45; }
.f-remediation {
  display: block;
  margin-top: 6px;
  color: var(--accent);
  font-weight: 500;
}
.f-snippet {
  display: block;
  margin-top: 6px;
  font-family: var(--font-mono);
  font-size: 12px;
  background: var(--code-bg);
  padding: 4px 8px;
  border-radius: 5px;
  color: var(--fg-muted);
  overflow-wrap: anywhere;
}

.closing {
  margin-top: 56px;
  padding-top: 24px;
  border-top: 1px solid var(--border);
}
.closing p { margin: 0 0 14px; color: var(--fg-muted); font-size: 15.5px; max-width: 660px; }
.closing strong { color: var(--fg); font-weight: 600; }

.footnote-line {
  margin-top: 40px;
  padding-top: 20px;
  font-size: 13px;
  color: var(--fg-muted);
  font-family: var(--font-mono);
  text-align: center;
}

/* --- Endpoint-scan-specific additions below. Same tokens/fonts as above,
   new rules only for the shapes a local ScanResult report never needs:
   a host headline, a 5-way stat row (local scans never show
   Category.INFO), an "errors / checks that didn't run" panel, and a
   5-column finding row with an inline category chip. */

.host-title {
  font-family: var(--font-display);
  font-weight: 700;
  font-size: clamp(26px, 5vw, 38px);
  letter-spacing: -0.01em;
  text-align: center;
  margin: 0 0 28px;
  word-break: break-word;
}

.stat-row.cols-5 { grid-template-columns: repeat(5, 1fr); }
.stat-value.muted { color: var(--fg-muted); }

.errors-panel {
  margin: 0 0 40px;
  padding: 18px 20px;
  border: 1px solid var(--warn);
  border-radius: 10px;
  background: var(--bg-raised);
}
.errors-title {
  font-family: var(--font-mono);
  font-size: 12px;
  letter-spacing: 0.05em;
  text-transform: uppercase;
  color: var(--warn);
  font-weight: 600;
  margin: 0 0 10px;
}
.errors-panel ul { margin: 0; padding-left: 20px; }
.errors-panel li { color: var(--fg-muted); font-size: 14px; margin-bottom: 6px; }
.errors-panel li:last-child { margin-bottom: 0; }

.finding-row.endpoint {
  grid-template-columns: 1.6fr 0.6fr 1.2fr 1fr 2.2fr;
}
.finding-row.endpoint.muted { border-left-color: var(--border); }

.f-source {
  font-family: var(--font-mono);
  font-size: 13px;
  word-break: break-all;
  color: var(--fg);
}
.f-port { color: var(--fg-muted); font-size: 13px; }
.f-category { font-size: 13px; }

.empty-note {
  color: var(--fg-muted);
  font-size: 15px;
  padding: 16px 0 8px;
}
"""


def _grade_class(grade: str) -> str:
    if grade in ("A", "B"):
        return "good"
    if grade == "C":
        return "warn"
    if grade in ("D", "F"):
        return "risk"
    return "muted"


def _esc(value: object) -> str:
    return _html.escape(str(value))


def _truncate(text: str, limit: int) -> str:
    if len(text) <= limit:
        return text
    return text[: limit - 1].rstrip() + "…"


def _remediation_html(finding) -> str:
    """Rendered "migrate to..." line for a Finding/EndpointFinding, or "" if
    remediation_for() has nothing to say (anything that isn't a classical
    finding)."""
    text = remediation_for(finding)
    if not text:
        return ""
    return f'<span class="f-remediation">→ Migrate: {_esc(text)}</span>'


def _hero_html(result: ScanResult) -> str:
    grade = result.grade
    score = result.score
    css_class = _grade_class(grade)
    score_text = "N/A" if score is None else f"{score:.1f}"
    caveat = grade_caveat(result)
    caveat_html = f'\n  <p class="grade-caveat">{_esc(caveat)}</p>' if caveat else ""
    return f"""
  <div class="hero">
    <div class="hero-score {css_class}">{_esc(score_text)}</div>
    <div class="hero-grade {css_class}">GRADE {_esc(grade)}</div>
  </div>
  <p class="verdict">{_esc(_GRADE_VERDICT.get(grade, _GRADE_VERDICT["N/A"]))}</p>{caveat_html}
"""


def _stat_row_html(result: ScanResult) -> str:
    counts = result.counts
    cells = []
    for category in _CATEGORY_ORDER:
        css_class = _CATEGORY_CSS_CLASS[category]
        cells.append(
            f"""    <div class="stat">
      <div class="stat-value {css_class}">{counts[category]}</div>
      <div class="stat-label">{_esc(_CATEGORY_LABEL[category])}</div>
    </div>"""
        )
    return '  <div class="stat-row">\n' + "\n".join(cells) + "\n  </div>\n"


def _finding_row_html(finding: Finding, root: "Path | None" = None) -> str:
    css_class = _CATEGORY_CSS_CLASS.get(finding.category, "neutral")
    display_path = finding.file
    if root is not None:
        try:
            display_path = finding.file.relative_to(root)
        except ValueError:
            pass
    file_display = _esc(str(display_path))
    snippet = getattr(finding, "snippet", "") or ""
    snippet_html = ""
    if snippet.strip():
        snippet_html = f'<span class="f-snippet">{_esc(_truncate(snippet.strip(), _SNIPPET_MAX))}</span>'
    remediation_html = _remediation_html(finding)
    return f"""    <div class="finding-row {css_class}">
      <div class="f-file">{file_display}<span class="line">:{finding.line}</span></div>
      <div class="f-lang">{_esc(finding.language)}</div>
      <div class="f-algo">{_esc(finding.algorithm)}</div>
      <div class="f-note">{_esc(finding.note)}{remediation_html}{snippet_html}</div>
    </div>
"""


def _findings_html(result: ScanResult) -> str:
    if not result.findings:
        return ""

    by_category: dict[Category, list[Finding]] = {c: [] for c in _CATEGORY_ORDER}
    for finding in result.findings:
        by_category.setdefault(finding.category, []).append(finding)

    sections = ['  <h2>Findings</h2>']
    for category in _CATEGORY_ORDER:
        findings = sorted(by_category.get(category, []), key=lambda f: (str(f.file), f.line))
        if not findings:
            continue
        css_class = _CATEGORY_CSS_CLASS[category]
        chip = ' <span class="chip risk">at risk</span>' if category == Category.CLASSICAL_NOT_PQ_SAFE else ""
        rows = "".join(_finding_row_html(f, result.root) for f in findings)
        sections.append(
            f"""  <div class="findings-group">
    <div class="group-header">
      <span class="group-title">{_esc(_CATEGORY_LABEL[category])}</span>{chip}
      <span class="group-count">{len(findings)} finding{'s' if len(findings) != 1 else ''}</span>
    </div>
{rows}  </div>
"""
        )
    return "\n".join(sections)


_CLOSING_HTML = """
  <div class="closing">
    <h2>Why this matters now</h2>
    <p>Post-quantum cryptography swaps the hard math underneath RSA and elliptic curves - problems a quantum computer collapses in minutes - for lattice-based problems nobody has a quantum shortcut for. <strong>That's the whole migration: not better keys, different math.</strong></p>
    <p>The urgency isn't about when a quantum computer capable of breaking today's keys gets built. It's that encrypted traffic is being recorded right now, by anyone with the disk space, against the day one exists. That's <strong>harvest now, decrypt later</strong>: ciphertext captured today sits quietly until the key it depends on becomes breakable, and then it's all plaintext at once, retroactively.</p>
    <p>Anything that needs to stay confidential for years - not days - is already exposed to that bet. The fix isn't urgency theater about a date no one can credibly name. It's shipping algorithms that don't rely on math a quantum computer breaks at all.</p>
  </div>
"""


def _truncation_note_html(result: ScanResult) -> str:
    """An extra `.footnote-line` saying the report is incomplete, when it
    is - mirrors report/terminal.py's _truncation_note so both renderers
    agree on what "incomplete" means and when to say nothing at all."""
    parts = []
    if result.skipped_large_files:
        n = result.skipped_large_files
        parts.append(f"skipped {n} file{'s' if n != 1 else ''} over 2MB")
    if result.truncated_findings:
        n = result.truncated_findings
        parts.append(
            f"suppressed {n} duplicate finding{'s' if n != 1 else ''} from highly repetitive files"
        )
    if not parts:
        return ""
    return f'\n  <p class="footnote-line">{_esc("Note: " + "; ".join(parts) + ".")}</p>'


def render(result: ScanResult, repo_name: str = "") -> str:
    """Render a ScanResult to a complete, self-contained HTML document."""
    title_suffix = f" - {_esc(repo_name)}" if repo_name else ""
    eyebrow = _esc(repo_name) if repo_name else "pqc-scanner report"

    html = f"""<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>PQC Readiness Report{title_suffix}</title>
<style>
{_CSS}
</style>
</head>
<body>
<div class="page">
  <p class="eyebrow">{eyebrow}</p>
{_hero_html(result)}
{_stat_row_html(result)}
{_findings_html(result)}
{_CLOSING_HTML}
  <p class="footnote-line">Generated by pqc-scanner - scan results reflect static pattern matching, not a cryptographic audit.</p>{_truncation_note_html(result)}
</div>
</body>
</html>
"""
    return html


# ---------------------------------------------------------------------------
# Endpoint (live-host) scan rendering.
#
# EndpointScanResult/EndpointFinding come from probing a host over SSH
# instead of reading source files, so three things differ from the local
# ScanResult report above: findings carry source/port instead of file/line,
# Category.INFO shows up (pure metadata, e.g. an OpenSSL version string -
# never produced by the local-scan pipeline), and a scan can produce
# `.errors` for checks that didn't run at all. Visual logic here mirrors
# pqc_scanner/report/terminal.py's render_endpoint - same category order,
# same INFO-gets-no-urgency treatment, same "surface errors, don't drop
# them" principle - just as HTML/CSS instead of rich widgets. All other
# visual identity (CSS tokens, fonts, light/dark handling, hero/stat-row/
# closing shapes) is reused as-is from the local report above so the two
# read as one product.
# ---------------------------------------------------------------------------

# Category.INFO is only ever produced by endpoint findings, so it's added
# here rather than to _CATEGORY_ORDER/_CATEGORY_LABEL/_CATEGORY_CSS_CLASS
# above. Mapped to the "muted" css class - the same low-key treatment
# HASH_INFO already gets in the local report, and the same grey/dim
# treatment terminal.py gives both HASH_INFO and INFO (_ENDPOINT_CATEGORY_
# ROW_COLOR maps both to "grey58") - so INFO never reads with the
# red/green urgency of a risk judgment.
_ENDPOINT_CATEGORY_ORDER = _CATEGORY_ORDER + [Category.INFO]
_ENDPOINT_CATEGORY_LABEL = {**_CATEGORY_LABEL, Category.INFO: "Info (metadata)"}
_ENDPOINT_CATEGORY_CSS_CLASS = {**_CATEGORY_CSS_CLASS, Category.INFO: "muted"}

_ENDPOINT_GRADE_VERDICT = {
    "A": "This host is in good shape. Nearly everything negotiated or "
    "configured here already uses math a quantum computer can't "
    "shortcut, and the gaps left are narrow enough to close without "
    "re-architecting anything.",
    "B": "Most of what this host negotiates is already quantum-resistant. "
    "What's left runs on algorithms with a known expiration date, and "
    "it's worth closing those out before they're the last thing standing.",
    "C": "This host is roughly split down the middle: about half of what "
    "it negotiates will survive a quantum computer, and half won't. "
    "That's not a passing grade, it's a coin flip.",
    "D": "Most of what this host negotiates will not survive a quantum "
    "computer. The handful of post-quantum algorithms in use are "
    "outnumbered by the classical ones a capable enough attacker breaks "
    "for free.",
    "F": "Almost nothing this host negotiates would survive a quantum "
    "computer capable of running Shor's algorithm at scale. This is a "
    "migration that needs to start now, not a backlog item.",
    "N/A": "No cryptography relevant to a post-quantum migration turned "
    "up in this scan. There's nothing here to grade yet.",
}


def _endpoint_hero_html(result: EndpointScanResult) -> str:
    grade = result.grade
    score = result.score
    css_class = _grade_class(grade)
    score_text = "N/A" if score is None else f"{score:.1f}"
    caveat = grade_caveat(result)
    caveat_html = f'\n  <p class="grade-caveat">{_esc(caveat)}</p>' if caveat else ""
    return f"""
  <div class="hero">
    <div class="hero-score {css_class}">{_esc(score_text)}</div>
    <div class="hero-grade {css_class}">GRADE {_esc(grade)}</div>
  </div>
  <p class="verdict">{_esc(_ENDPOINT_GRADE_VERDICT.get(grade, _ENDPOINT_GRADE_VERDICT["N/A"]))}</p>{caveat_html}
"""


def _endpoint_stat_row_html(result: EndpointScanResult) -> str:
    counts = result.counts
    cells = []
    for category in _ENDPOINT_CATEGORY_ORDER:
        css_class = _ENDPOINT_CATEGORY_CSS_CLASS[category]
        cells.append(
            f"""    <div class="stat">
      <div class="stat-value {css_class}">{counts[category]}</div>
      <div class="stat-label">{_esc(_ENDPOINT_CATEGORY_LABEL[category])}</div>
    </div>"""
        )
    return '  <div class="stat-row cols-5">\n' + "\n".join(cells) + "\n  </div>\n"


def _endpoint_errors_html(result: EndpointScanResult) -> str:
    if not result.errors:
        return ""
    items = "\n".join(f"    <li>{_esc(err)}</li>" for err in result.errors)
    return f"""  <div class="errors-panel">
    <p class="errors-title">Checks that did not run</p>
    <ul>
{items}
    </ul>
  </div>
"""


def _endpoint_finding_row_html(finding: EndpointFinding) -> str:
    css_class = _ENDPOINT_CATEGORY_CSS_CLASS.get(finding.category, "neutral")
    port_display = str(finding.port) if finding.port is not None else "-"
    remediation_html = _remediation_html(finding)
    return f"""    <div class="finding-row endpoint {css_class}">
      <div class="f-source">{_esc(finding.source)}</div>
      <div class="f-port">{_esc(port_display)}</div>
      <div class="f-algo">{_esc(finding.algorithm)}</div>
      <div class="f-category"><span class="chip {css_class}">{_esc(_ENDPOINT_CATEGORY_LABEL[finding.category])}</span></div>
      <div class="f-note">{_esc(finding.note)}{remediation_html}</div>
    </div>
"""


def _endpoint_findings_html(result: EndpointScanResult) -> str:
    if not result.findings:
        return (
            '  <h2>Findings</h2>\n'
            '  <p class="empty-note">No cryptography-relevant findings were '
            "collected from this host.</p>\n"
        )

    by_category: dict[Category, list[EndpointFinding]] = {c: [] for c in _ENDPOINT_CATEGORY_ORDER}
    for finding in result.findings:
        by_category.setdefault(finding.category, []).append(finding)

    sections = ['  <h2>Findings</h2>']
    for category in _ENDPOINT_CATEGORY_ORDER:
        findings = sorted(
            by_category.get(category, []),
            key=lambda f: (f.source, f.port if f.port is not None else -1),
        )
        if not findings:
            continue
        css_class = _ENDPOINT_CATEGORY_CSS_CLASS[category]
        if category == Category.CLASSICAL_NOT_PQ_SAFE:
            chip = ' <span class="chip risk">at risk</span>'
        elif category == Category.INFO:
            chip = ' <span class="chip muted">metadata, not a risk judgment</span>'
        else:
            chip = ""
        rows = "".join(_endpoint_finding_row_html(f) for f in findings)
        sections.append(
            f"""  <div class="findings-group">
    <div class="group-header">
      <span class="group-title">{_esc(_ENDPOINT_CATEGORY_LABEL[category])}</span>{chip}
      <span class="group-count">{len(findings)} finding{'s' if len(findings) != 1 else ''}</span>
    </div>
{rows}  </div>
"""
        )
    return "\n".join(sections)


def render_endpoint(result: EndpointScanResult) -> str:
    """Render an EndpointScanResult to a complete, self-contained HTML
    document. Same contract shape as render() above: takes the result,
    returns a full HTML document string."""
    eyebrow = "pqc-scanner endpoint report"

    html = f"""<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>PQC Readiness Report - {_esc(result.host)}</title>
<style>
{_CSS}
</style>
</head>
<body>
<div class="page">
  <p class="eyebrow">{eyebrow}</p>
  <h1 class="host-title">{_esc(result.host)}</h1>
{_endpoint_hero_html(result)}
{_endpoint_stat_row_html(result)}
{_endpoint_errors_html(result)}
{_endpoint_findings_html(result)}
{_CLOSING_HTML}
  <p class="footnote-line">Generated by pqc-scanner - endpoint results reflect live protocol negotiation and configuration inspection, not a cryptographic audit.</p>
</div>
</body>
</html>
"""
    return html
