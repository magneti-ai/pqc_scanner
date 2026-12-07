"""Render a ScanResult to the console with rich. Imports nothing from this
package besides pqc_scanner.models, per the package contract in __init__.py."""
from __future__ import annotations

from typing import Optional

from rich.console import Console
from rich.panel import Panel
from rich.table import Table
from rich.text import Text

from pqc_scanner.models import Category, EndpointScanResult, ScanResult

# Grade -> rich color name, used for both the big grade text and the panel border.
_GRADE_COLOR = {
    "A": "green",
    "B": "green",
    "C": "yellow",
    "D": "red",
    "F": "red",
    "N/A": "grey58",
}

# Category display order: the classical-not-pq-safe findings are the whole
# point of this tool's marketing message, so they always lead.
_CATEGORY_ORDER = [
    Category.CLASSICAL_NOT_PQ_SAFE,
    Category.PQC_READY,
    Category.SYMMETRIC_OK,
    Category.HASH_INFO,
]

_CATEGORY_LABEL = {
    Category.CLASSICAL_NOT_PQ_SAFE: "classical (not PQ-safe)",
    Category.PQC_READY: "PQC-ready",
    Category.SYMMETRIC_OK: "symmetric (OK)",
    Category.HASH_INFO: "hash (info)",
}

# Short enough to always fit a fixed-width table column, unlike _CATEGORY_LABEL
# above (used in the summary panel, which wraps freely).
_CATEGORY_SHORT = {
    Category.CLASSICAL_NOT_PQ_SAFE: "classical",
    Category.PQC_READY: "pqc-ready",
    Category.SYMMETRIC_OK: "symmetric",
    Category.HASH_INFO: "hash",
}

_CATEGORY_ROW_COLOR = {
    Category.CLASSICAL_NOT_PQ_SAFE: "red",
    Category.PQC_READY: "green",
    Category.SYMMETRIC_OK: "cyan",
    Category.HASH_INFO: "grey58",
}

_NOTE_MAX_WIDTH = 60


# Below this, rich's column-shrink algorithm can zero out a column entirely
# past its stated min_width rather than violating some other column's floor
# instead (observed directly: Line/Language/Category collapsed to blank at
# 80 columns even with min_width set). Flooring the console width avoids
# asking rich to solve an infeasible layout at all; a narrower real terminal
# just wraps or scrolls the line, which is legible, unlike a blank column.
_MIN_CONSOLE_WIDTH = 108


def render(result: ScanResult) -> None:
    console = Console()
    if console.width < _MIN_CONSOLE_WIDTH:
        console = Console(width=_MIN_CONSOLE_WIDTH)
    console.print(_summary_panel(result))
    console.print()
    table = _findings_table(result)
    if table is not None:
        console.print(table)
    note = _truncation_note(result)
    if note is not None:
        console.print()
        console.print(note)


def _truncation_note(result: ScanResult) -> Optional[Text]:
    """A dim one-liner saying the report is incomplete, when it is - either
    because a file was too large to scan at all (skipped_large_files) or a
    single rule hit its per-file cap and stopped adding more near-duplicate
    rows (truncated_findings). Returns None when both are zero so callers
    can skip printing anything."""
    parts = []
    if result.skipped_large_files:
        n = result.skipped_large_files
        parts.append(f"skipped {n} file{'s' if n != 1 else ''} over 2MB")
    if result.truncated_findings:
        n = result.truncated_findings
        parts.append(f"suppressed {n} duplicate finding{'s' if n != 1 else ''} from highly repetitive files")
    if not parts:
        return None
    return Text("Note: " + "; ".join(parts) + ".", style="dim")


def _summary_panel(result: ScanResult) -> Panel:
    score = result.score
    grade = result.grade
    color = _GRADE_COLOR.get(grade, "grey58")

    headline = Text()
    if score is None:
        headline.append("N/A", style=f"bold {color}")
        headline.append("  no relevant cryptography found", style="dim")
    else:
        headline.append(f"{score:.1f}", style=f"bold {color}")
        headline.append("/100   ", style="dim")
        headline.append(f"grade {grade}", style=f"bold {color}")

    counts = result.counts
    counts_line = Text()
    for i, category in enumerate(_CATEGORY_ORDER):
        if i:
            counts_line.append("    ")
        counts_line.append(f"{_CATEGORY_LABEL[category]}: ", style="dim")
        counts_line.append(
            str(counts[category]), style=_CATEGORY_ROW_COLOR[category]
        )

    body = Text()
    body.append_text(headline)
    body.append("\n\n")
    body.append_text(counts_line)

    return Panel(
        body,
        title="[bold]pqc-scanner[/bold] quantum readiness",
        border_style=color,
        expand=False,
        padding=(1, 3),
    )


def _findings_table(result: ScanResult):
    if not result.findings:
        return None

    table = Table(
        title="Findings",
        show_lines=False,
        header_style="bold",
        expand=False,
    )
    # Line/Language/Algorithm/Category get a fixed width so rich can never
    # shrink them to nothing when the console is narrow (or not a real tty,
    # e.g. piped output) and demanded width exceeds what's available; only
    # File and Note are allowed to flex, and both fall back to an ellipsis.
    # min_width is the actual floor rich won't shrink below; width alone is
    # only a preference and still collapsed these columns to nothing once
    # the table's total demanded width exceeded a narrow console's width.
    table.add_column("File", style="cyan", max_width=28, overflow="ellipsis", no_wrap=True)
    table.add_column("Line", justify="right", min_width=4, no_wrap=True)
    table.add_column("Language", min_width=8, no_wrap=True)
    table.add_column("Algorithm", min_width=9, max_width=14, overflow="ellipsis", no_wrap=True)
    table.add_column("Category", min_width=9, no_wrap=True)
    table.add_column(
        "Note",
        max_width=_NOTE_MAX_WIDTH,
        overflow="ellipsis",
        no_wrap=True,
    )

    rank = {category: i for i, category in enumerate(_CATEGORY_ORDER)}
    rows = sorted(
        result.findings,
        key=lambda f: (rank.get(f.category, len(_CATEGORY_ORDER)), str(f.file), f.line),
    )

    for finding in rows:
        row_color = _CATEGORY_ROW_COLOR.get(finding.category, "white")
        try:
            display_path = finding.file.relative_to(result.root) if result.root else finding.file
        except ValueError:
            display_path = finding.file
        table.add_row(
            str(display_path),
            str(finding.line),
            finding.language,
            finding.algorithm,
            Text(_CATEGORY_SHORT.get(finding.category, finding.category.value), style=row_color),
            finding.note,
        )

    return table


# EndpointFinding can additionally carry Category.INFO (pure metadata, e.g.
# an OpenSSL version string) - that category is never produced by the
# local-scan Finding/Rule pipeline, so it's only added to these
# endpoint-specific copies rather than to _CATEGORY_ORDER et al. above.
_ENDPOINT_CATEGORY_ORDER = _CATEGORY_ORDER + [Category.INFO]
_ENDPOINT_CATEGORY_LABEL = {**_CATEGORY_LABEL, Category.INFO: "info"}
_ENDPOINT_CATEGORY_SHORT = {**_CATEGORY_SHORT, Category.INFO: "info"}
_ENDPOINT_CATEGORY_ROW_COLOR = {**_CATEGORY_ROW_COLOR, Category.INFO: "grey58"}


def render_endpoint(result: EndpointScanResult) -> None:
    console = Console()
    if console.width < _MIN_CONSOLE_WIDTH:
        console = Console(width=_MIN_CONSOLE_WIDTH)
    console.print(_endpoint_summary_panel(result))
    if result.errors:
        console.print()
        console.print(_endpoint_errors_panel(result))
    console.print()
    table = _endpoint_findings_table(result)
    if table is not None:
        console.print(table)


def _endpoint_summary_panel(result: EndpointScanResult) -> Panel:
    score = result.score
    grade = result.grade
    color = _GRADE_COLOR.get(grade, "grey58")

    headline = Text()
    if score is None:
        headline.append("N/A", style=f"bold {color}")
        headline.append("  no relevant cryptography found", style="dim")
    else:
        headline.append(f"{score:.1f}", style=f"bold {color}")
        headline.append("/100   ", style="dim")
        headline.append(f"grade {grade}", style=f"bold {color}")

    counts = result.counts
    counts_line = Text()
    for i, category in enumerate(_ENDPOINT_CATEGORY_ORDER):
        if i:
            counts_line.append("    ")
        counts_line.append(f"{_ENDPOINT_CATEGORY_LABEL[category]}: ", style="dim")
        counts_line.append(
            str(counts[category]), style=_ENDPOINT_CATEGORY_ROW_COLOR[category]
        )

    body = Text()
    body.append_text(headline)
    body.append("\n\n")
    body.append_text(counts_line)

    return Panel(
        body,
        title=f"[bold]pqc-scanner[/bold] quantum readiness — {result.host}",
        border_style=color,
        expand=False,
        padding=(1, 3),
    )


def _endpoint_errors_panel(result: EndpointScanResult) -> Panel:
    body = Text()
    for i, err in enumerate(result.errors):
        if i:
            body.append("\n")
        body.append(f"- {err}")

    return Panel(
        body,
        title="[bold]checks that did not run[/bold]",
        border_style="yellow",
        expand=False,
        padding=(1, 2),
    )


def _endpoint_findings_table(result: EndpointScanResult):
    if not result.findings:
        return None

    table = Table(
        title=f"Findings — {result.host}",
        show_lines=False,
        header_style="bold",
        expand=False,
    )
    # Same rationale as _findings_table above: Port/Algorithm/Category get a
    # floor via min_width so a narrow or non-tty console can't shrink them
    # to nothing; only Source and Note are allowed to flex, both with an
    # ellipsis fallback.
    table.add_column("Source", style="cyan", max_width=20, overflow="ellipsis", no_wrap=True)
    table.add_column("Port", justify="right", min_width=4, no_wrap=True)
    table.add_column("Algorithm", min_width=9, max_width=28, overflow="ellipsis", no_wrap=True)
    table.add_column("Category", min_width=9, no_wrap=True)
    table.add_column(
        "Note",
        max_width=_NOTE_MAX_WIDTH,
        overflow="ellipsis",
        no_wrap=True,
    )

    rank = {category: i for i, category in enumerate(_ENDPOINT_CATEGORY_ORDER)}
    rows = sorted(
        result.findings,
        key=lambda f: (rank.get(f.category, len(_ENDPOINT_CATEGORY_ORDER)), f.source),
    )

    for finding in rows:
        row_color = _ENDPOINT_CATEGORY_ROW_COLOR.get(finding.category, "white")
        table.add_row(
            finding.source,
            str(finding.port) if finding.port is not None else "-",
            finding.algorithm,
            Text(
                _ENDPOINT_CATEGORY_SHORT.get(finding.category, finding.category.value),
                style=row_color,
            ),
            finding.note,
        )

    return table
