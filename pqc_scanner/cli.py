"""Command-line entry point for pqc-scan."""
from __future__ import annotations

import json
from pathlib import Path

import click

from .github import cloned_repo, is_github_url
from .scanner import scan_path

DEFAULT_OUT = {
    "json": Path("pqc-report.json"),
    "html": Path("pqc-report.html"),
}


@click.command()
@click.argument("target")
@click.option(
    "--format",
    "fmt",
    type=click.Choice(["terminal", "json", "html"]),
    default="terminal",
    help="Output format.",
)
@click.option(
    "--out",
    "out",
    type=click.Path(path_type=Path),
    default=None,
    help="Output file path (used for json/html formats).",
)
def main(target: str, fmt: str, out: Path) -> None:
    """Scan TARGET (a local path or GitHub URL) for cryptography that will
    not survive a quantum computer."""
    if is_github_url(target):
        with cloned_repo(target) as tmp:
            result = scan_path(tmp)
    else:
        result = scan_path(Path(target))

    if fmt == "terminal":
        try:
            from .report import terminal as terminal_report

            terminal_report.render(result)
        except ImportError:
            _fallback_terminal(result)
        return

    if out is None:
        out = DEFAULT_OUT[fmt]

    if fmt == "html":
        try:
            from .report import html as html_report

            content = html_report.render(result, repo_name=target)
        except ImportError:
            content = _fallback_html(result)
        out.write_text(content, encoding="utf-8")
        click.echo(f"Wrote HTML report to {out}")
        return

    if fmt == "json":
        content = _render_json(result)
        out.write_text(content, encoding="utf-8")
        click.echo(f"Wrote JSON report to {out}")
        return


def _fallback_terminal(result) -> None:
    click.echo(f"Scanned {result.root}")
    click.echo(f"Findings: {len(result.findings)}")
    click.echo(f"Score: {result.score}")
    click.echo(f"Grade: {result.grade}")


def _fallback_html(result) -> str:
    lines = [
        "<!DOCTYPE html>",
        "<html><head><meta charset='utf-8'><title>pqc-scanner report</title></head><body>",
        f"<h1>pqc-scanner report</h1>",
        f"<p>Root: {result.root}</p>",
        f"<p>Score: {result.score} (grade {result.grade})</p>",
        "<pre>",
    ]
    for f in result.findings:
        lines.append(
            f"{f.file}:{f.line} [{f.category.value}] {f.algorithm} - {f.note} :: {f.snippet}"
        )
    lines.append("</pre></body></html>")
    return "\n".join(lines)


def _render_json(result) -> str:
    payload = {
        "score": result.score,
        "grade": result.grade,
        "findings": [
            {
                "file": str(f.file),
                "line": f.line,
                "snippet": f.snippet,
                "language": f.language,
                "algorithm": f.algorithm,
                "category": f.category.value,
                "note": f.note,
                "rule_id": f.rule_id,
            }
            for f in result.findings
        ],
    }
    return json.dumps(payload, indent=2)


if __name__ == "__main__":
    main()
