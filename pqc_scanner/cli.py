"""Command-line entry point for pqc-scan."""
from __future__ import annotations

import html
import json
from datetime import datetime, timezone
from pathlib import Path
from typing import Optional

import click

from . import __version__
from .endpoint import (
    EndpointConnectionError,
    collect_endpoint_findings,
    is_ssh_target,
    mirror_source,
    parse_ssh_target,
)
from .endpoint_winrm import (
    WinRMConnectionError,
    collect_winrm_endpoint_findings,
    is_winrm_target,
    parse_winrm_target,
)
from .github import cloned_repo, is_github_url
from .models import CATEGORY_ORDER, ENDPOINT_CATEGORY_ORDER, remediation_for
from .scanner import scan_path

DEFAULT_OUT = {
    "json": Path("pqc-report.json"),
    "html": Path("pqc-report.html"),
}

# Ranks derived from models.py's single shared ordering, so JSON output
# sorts findings the same deterministic way report/terminal.py and
# report/html.py do - important for the "JSON for scripting/CI" use case
# the README markets, where byte-identical diffs across runs/machines
# matter.
_CATEGORY_RANK = {category: i for i, category in enumerate(CATEGORY_ORDER)}
_ENDPOINT_CATEGORY_RANK = {category: i for i, category in enumerate(ENDPOINT_CATEGORY_ORDER)}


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
@click.option(
    "--i-am-authorized-to-scan-this-host",
    "authorized",
    is_flag=True,
    default=False,
    help=(
        "Required when TARGET is a remote ssh:// or winrm:// endpoint. "
        "Confirms you are authorized to connect to and probe that host; "
        "without it, pqc-scan refuses to run."
    ),
)
@click.option(
    "--tls-port",
    "tls_ports",
    type=int,
    multiple=True,
    default=(),
    help=(
        "TLS port on the remote host to probe for its negotiated key "
        "exchange group (repeatable, e.g. --tls-port 443 --tls-port 8443). "
        "Only used when TARGET is a remote ssh:// endpoint."
    ),
)
@click.option(
    "--password",
    "password",
    default=None,
    help=(
        "Password for a winrm:// target. Prefer the WINRM_PASSWORD "
        "environment variable instead - this flag ends up in your shell "
        "history and process list. Only used when TARGET is winrm://."
    ),
)
@click.option(
    "--remote-path",
    "remote_path",
    default=None,
    help=(
        "Also mirror this path from the remote host (via scp) and scan it "
        "with the normal source-code rules, in addition to the live "
        "endpoint checks. Only used when TARGET is a remote ssh:// endpoint."
    ),
)
@click.option(
    "--fail-under",
    "fail_under",
    type=float,
    default=None,
    help=(
        "Exit with a nonzero status if the quantum-readiness score falls "
        "below this threshold (0-100). The report is still rendered/written "
        "either way - this only adds an exit-code gate on top, for wiring "
        "pqc-scan into a CI pipeline. A scan with no relevant crypto at all "
        "(score N/A) never fails this gate. Omit to always exit 0 "
        "regardless of score."
    ),
)
def main(
    target: str,
    fmt: str,
    out: Path,
    authorized: bool,
    tls_ports: tuple[int, ...],
    password: Optional[str],
    remote_path: Optional[str],
    fail_under: Optional[float],
) -> None:
    """Scan TARGET (a local path, GitHub URL, or ssh://user@host /
    winrm://user@host endpoint) for cryptography that will not survive a
    quantum computer."""
    # is_ssh_target also recognizes the bare `host` form (no `ssh://`
    # prefix, no scheme at all) as a convenience, same as `ssh`/`scp`
    # themselves accept a bare hostname - but that form is indistinguishable
    # from an ordinary relative directory name with no slash in it (e.g.
    # running pqc-scan from inside a checkout and naming a subdirectory).
    # When that bare name is also a real path on disk, scanning what's
    # actually there is the far more likely intent than probing a remote
    # host that happens to share its name - an explicit `ssh://` prefix
    # still always wins, since that can only mean "remote".
    is_ambiguous_bare_target = (
        is_ssh_target(target) and "://" not in target and Path(target).exists()
    )
    if (is_ssh_target(target) or is_winrm_target(target)) and not is_ambiguous_bare_target:
        if not authorized:
            raise click.UsageError(
                f"Refusing to scan {target!r}: this looks like a live remote "
                "host, not a local path or GitHub URL. pqc-scan would "
                "connect to it and probe its cryptographic configuration, "
                "which means running it against a machine you don't own or "
                "don't have permission to scan may be unlawful. Re-run with "
                "--i-am-authorized-to-scan-this-host once you've confirmed "
                "you're authorized to scan this host."
            )

        if remote_path and not is_ssh_target(target):
            raise click.UsageError(
                "--remote-path only applies to ssh:// targets, not "
                "winrm:// ones; drop the flag or switch TARGET to ssh://."
            )

        source_result = None
        if is_ssh_target(target):
            user, host, port = parse_ssh_target(target)
            try:
                endpoint_result = collect_endpoint_findings(
                    host, user=user, port=port, tls_ports=list(tls_ports)
                )
                if remote_path:
                    with mirror_source(host, remote_path, user=user, port=port) as local_path:
                        source_result = scan_path(local_path)
            except EndpointConnectionError as exc:
                raise click.ClickException(str(exc)) from exc
        else:
            user, host, port = parse_winrm_target(target)
            try:
                endpoint_result = collect_winrm_endpoint_findings(
                    host, user=user, password=password, port=port
                )
            except WinRMConnectionError as exc:
                raise click.ClickException(str(exc)) from exc
            except ImportError as exc:
                raise click.ClickException(
                    "WinRM scanning requires the optional 'winrm' extra. Install it with: "
                    "pip install 'pqc-scan[winrm]'"
                ) from exc

        if fmt == "terminal":
            try:
                from .report import terminal as terminal_report

                terminal_report.render_endpoint(endpoint_result)
                if source_result is not None:
                    click.echo()
                    terminal_report.render(source_result)
            except ImportError:
                _fallback_terminal_endpoint(endpoint_result)
            _apply_fail_under(endpoint_result.score, fail_under)
            return

        if out is None:
            out = DEFAULT_OUT[fmt]

        if fmt == "html":
            try:
                from .report import html as html_report

                content = html_report.render_endpoint(endpoint_result)
            except ImportError:
                content = _fallback_html_endpoint(endpoint_result)
            out.write_text(content, encoding="utf-8")
            click.echo(f"Wrote HTML report to {out}")
            if source_result is not None:
                source_out = out.with_name(f"{out.stem}.source{out.suffix}")
                try:
                    from .report import html as html_report

                    source_content = html_report.render(source_result, repo_name=remote_path)
                except ImportError:
                    source_content = _fallback_html(source_result)
                source_out.write_text(source_content, encoding="utf-8")
                click.echo(f"Wrote mirrored-source HTML report to {source_out}")
            _apply_fail_under(endpoint_result.score, fail_under)
            return

        if fmt == "json":
            payload = _endpoint_json_payload(endpoint_result, target)
            if source_result is not None:
                payload["source_scan"] = _json_payload(source_result, remote_path)
            out.write_text(json.dumps(payload, indent=2), encoding="utf-8")
            click.echo(f"Wrote JSON report to {out}")
            _apply_fail_under(endpoint_result.score, fail_under)
            return
        return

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
        _apply_fail_under(result.score, fail_under)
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
        _apply_fail_under(result.score, fail_under)
        return

    if fmt == "json":
        content = _render_json(result, target)
        out.write_text(content, encoding="utf-8")
        click.echo(f"Wrote JSON report to {out}")
        _apply_fail_under(result.score, fail_under)
        return


def _apply_fail_under(score: Optional[float], fail_under: Optional[float]) -> None:
    """Exit the process with status 1 if `score` is below `fail_under` -
    the opt-in `--fail-under` CI gate. Called after the report has already
    been rendered/written, so the gate only ever adds an exit code on top;
    it never suppresses output. A `None` threshold (the flag wasn't passed)
    or a `None` score (nothing relevant found, grade N/A) always passes -
    there's nothing to gate on in either case."""
    if fail_under is None or score is None:
        return
    if score < fail_under:
        click.echo(
            f"pqc-scan: score {score:.1f} is below --fail-under {fail_under:.1f}",
            err=True,
        )
        raise SystemExit(1)


def _fallback_terminal(result) -> None:
    click.echo(f"Scanned {result.root}")
    click.echo(f"Findings: {len(result.findings)}")
    click.echo(f"Score: {result.score}")
    click.echo(f"Grade: {result.grade}")


def _fallback_html(result) -> str:
    # Scanned content (file paths, snippets, notes) is attacker-influenced
    # when the target is an arbitrary cloned repo - escape it the same way
    # report/html.py does, even though this path only runs if that module's
    # import ever broke.
    lines = [
        "<!DOCTYPE html>",
        "<html><head><meta charset='utf-8'><title>pqc-scanner report</title></head><body>",
        f"<h1>pqc-scanner report</h1>",
        f"<p>Root: {html.escape(str(result.root))}</p>",
        f"<p>Score: {html.escape(str(result.score))} (grade {html.escape(result.grade)})</p>",
        "<pre>",
    ]
    for f in result.findings:
        lines.append(
            html.escape(
                f"{f.file}:{f.line} [{f.category.value}] {f.algorithm} - {f.note} :: {f.snippet}"
            )
        )
    lines.append("</pre></body></html>")
    return "\n".join(lines)


def _fallback_terminal_endpoint(result) -> None:
    click.echo(f"Scanned {result.host}")
    click.echo(f"Findings: {len(result.findings)}")
    click.echo(f"Score: {result.score}")
    click.echo(f"Grade: {result.grade}")
    if result.errors:
        click.echo(f"Errors: {len(result.errors)}")
        for err in result.errors:
            click.echo(f"  - {err}")


def _fallback_html_endpoint(result) -> str:
    lines = [
        "<!DOCTYPE html>",
        "<html><head><meta charset='utf-8'><title>pqc-scanner endpoint report</title></head><body>",
        "<h1>pqc-scanner endpoint report</h1>",
        f"<p>Host: {html.escape(result.host)}</p>",
        f"<p>Score: {html.escape(str(result.score))} (grade {html.escape(result.grade)})</p>",
        "<pre>",
    ]
    for f in result.findings:
        lines.append(
            html.escape(
                f"{f.source} port={f.port} [{f.category.value}] {f.algorithm} - {f.note}"
            )
        )
    lines.append("</pre>")
    if result.errors:
        lines.append("<h2>Errors</h2>")
        lines.append("<pre>")
        lines.extend(html.escape(err) for err in result.errors)
        lines.append("</pre>")
    lines.append("</body></html>")
    return "\n".join(lines)


def _run_metadata(target: Optional[str]) -> dict:
    """Metadata stamped onto every JSON report so two reports from
    different runs/machines/pqc-scan versions are never silently treated as
    directly-comparable CI-trend data points - the JSON format is marketed
    for exactly that scripting/CI use case, and until this there was
    nothing in the payload to tell them apart."""
    return {
        "tool_version": __version__,
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "target": target,
    }


def _endpoint_json_payload(result, target: Optional[str] = None) -> dict:
    findings = sorted(
        result.findings,
        key=lambda f: (_ENDPOINT_CATEGORY_RANK.get(f.category, len(ENDPOINT_CATEGORY_ORDER)), f.source),
    )
    return {
        **_run_metadata(target),
        "host": result.host,
        "score": result.score,
        "grade": result.grade,
        "counts": {
            category.value: result.counts[category] for category in ENDPOINT_CATEGORY_ORDER
        },
        "findings": [
            {
                "host": f.host,
                "port": f.port,
                "source": f.source,
                "algorithm": f.algorithm,
                "category": f.category.value,
                "note": f.note,
                "remediation": remediation_for(f),
                "rule_id": f.rule_id,
            }
            for f in findings
        ],
        "errors": result.errors,
    }


def _json_payload(result, target: Optional[str] = None) -> dict:
    def _display_path(f) -> str:
        # Relativize to the scan root, same as terminal.py/html.py do - the
        # absolute local path (which can embed a username or internal
        # directory structure) has no business in a report meant to be
        # shared or diffed in CI.
        if result.root is not None:
            try:
                return str(f.file.relative_to(result.root))
            except ValueError:
                pass
        return str(f.file)

    findings = sorted(
        result.findings,
        key=lambda f: (_CATEGORY_RANK.get(f.category, len(CATEGORY_ORDER)), _display_path(f), f.line),
    )
    return {
        **_run_metadata(target),
        "score": result.score,
        "grade": result.grade,
        "counts": {category.value: result.counts[category] for category in CATEGORY_ORDER},
        "findings": [
            {
                "file": _display_path(f),
                "line": f.line,
                "snippet": f.snippet,
                "language": f.language,
                "algorithm": f.algorithm,
                "category": f.category.value,
                "note": f.note,
                "remediation": remediation_for(f),
                "rule_id": f.rule_id,
            }
            for f in findings
        ],
        # Both default to 0 and are easy to miss in a quick glance at
        # "score"/"grade" alone - surfaced explicitly here so a CI consumer
        # can tell a complete scan apart from one that silently dropped a
        # huge file or truncated a flood of near-duplicate matches.
        "skipped_large_files": result.skipped_large_files,
        "truncated_findings": result.truncated_findings,
    }


def _render_json(result, target: Optional[str] = None) -> str:
    return json.dumps(_json_payload(result, target), indent=2)


if __name__ == "__main__":
    main()
