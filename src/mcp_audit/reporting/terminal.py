"""Rich terminal reporter for ``ScanResult`` and ``DiffResult``."""

from __future__ import annotations

from io import StringIO

from rich.console import Console
from rich.panel import Panel
from rich.table import Table
from rich.text import Text

from mcp_audit.models import (
    DiffChangeType,
    DiffResult,
    Finding,
    FuzzStatus,
    ScanResult,
    Severity,
)
from mcp_audit.reporting._sanitize import sanitize_diff, sanitize_result

_SEVERITY_STYLES: dict[Severity, str] = {
    Severity.CRITICAL: "bold white on red",
    Severity.HIGH: "bold red",
    Severity.MEDIUM: "bold yellow",
    Severity.LOW: "bold cyan",
    Severity.INFO: "dim white",
}

_FUZZ_STATUS_STYLES: dict[FuzzStatus, str] = {
    FuzzStatus.PASSED: "green",
    FuzzStatus.ERROR_HANDLED: "cyan",
    FuzzStatus.SERVER_CRASH: "bold red",
    FuzzStatus.TIMEOUT: "bold yellow",
    FuzzStatus.UNHANDLED_EXCEPTION: "bold yellow",
    FuzzStatus.SECRET_LEAK: "bold white on red",
    FuzzStatus.SCHEMA_VIOLATION: "yellow",
}

_DIFF_CHANGE_STYLES: dict[DiffChangeType, str] = {
    DiffChangeType.MODIFIED: "bold red",
    DiffChangeType.ADDED: "bold yellow",
    DiffChangeType.REMOVED: "bold cyan",
}


def _format_location(finding: Finding) -> str:
    """Format a compact location string for table rendering."""
    loc = finding.location
    if loc.file_path:
        suffix = f":{loc.line}" if loc.line else ""
        return f"{loc.file_path}{suffix}"
    parts = [p for p in (loc.target_type, loc.target_name, loc.field) if p]
    return ":".join(parts) if parts else "server"


def _truncate(text: str, max_len: int = 120) -> str:
    """Truncate long snippets with an ellipsis for clean table layout."""
    cleaned = " ".join(text.splitlines()).strip()
    if len(cleaned) <= max_len:
        return cleaned
    return f"{cleaned[: max_len - 1]}…"


def _build_summary_panel(result: ScanResult) -> Panel:
    """Create the top summary banner panel."""
    summary = result.summary
    counts = summary.counts_by_severity
    lines = Text()
    lines.append("Target: ", style="bold")
    lines.append(f"{result.target}\n")
    if result.transport is not None:
        lines.append("Transport: ", style="bold")
        lines.append(f"{result.transport.value}  ")
    if result.snapshot is not None:
        info = result.snapshot.server_info
        lines.append("Server: ", style="bold")
        lines.append(f"{info.name} ({info.version})")
        if info.protocol_version:
            lines.append(f" [MCP {info.protocol_version}]", style="dim")
        lines.append("\n")
    elif result.transport is not None:
        lines.append("\n")

    lines.append("Scanned: ", style="bold")
    lines.append(
        f"{summary.tools_scanned} tools, "
        f"{summary.resources_scanned} resources, "
        f"{summary.prompts_scanned} prompts"
    )
    if summary.fuzz_cases_run:
        lines.append(f", {summary.fuzz_cases_run} fuzz cases")
    lines.append(f"  ({summary.duration_ms:.1f} ms)\n", style="dim")

    lines.append("Findings: ", style="bold")
    for sev in (Severity.CRITICAL, Severity.HIGH, Severity.MEDIUM, Severity.LOW, Severity.INFO):
        count = counts.get(sev, 0)
        style = _SEVERITY_STYLES[sev] if count > 0 else "dim"
        lines.append(f" {sev.value}:{count} ", style=style)
        lines.append(" ")

    return Panel(
        lines,
        title=f"[bold cyan]mcp-audit v{result.mcp_audit_version}[/bold cyan]",
        border_style="cyan",
        expand=False,
    )


def _build_findings_table(findings: list[Finding]) -> Table:
    """Build the severity-colored findings table."""
    table = Table(title="Security Findings", show_lines=True, header_style="bold")
    table.add_column("Rule ID", style="bold", no_wrap=True)
    table.add_column("Severity", no_wrap=True)
    table.add_column("Location", overflow="fold")
    table.add_column("Message", overflow="fold")
    table.add_column("Evidence (Redacted)", overflow="fold")

    sorted_findings = sorted(
        findings,
        key=lambda f: (-f.severity.rank, f.rule_id, _format_location(f)),
    )
    for finding in sorted_findings:
        sev_text = Text(finding.severity.value, style=_SEVERITY_STYLES[finding.severity])
        table.add_row(
            finding.rule_id,
            sev_text,
            _format_location(finding),
            finding.message,
            _truncate(finding.evidence) if finding.evidence else "-",
        )
    return table


def _build_fuzz_table(result: ScanResult) -> Table:
    """Build the active fuzzing summary table."""
    table = Table(title="Fuzzing Summary", show_lines=False, header_style="bold")
    table.add_column("Tool", style="bold", no_wrap=True)
    table.add_column("Case ID", no_wrap=True)
    table.add_column("Strategy", no_wrap=True)
    table.add_column("Status", no_wrap=True)
    table.add_column("Duration (ms)", justify="right", no_wrap=True)
    table.add_column("Details", overflow="fold")

    for case in result.fuzz_results:
        status_text = Text(case.status.value, style=_FUZZ_STATUS_STYLES[case.status])
        detail = case.error_message or case.response_preview or "-"
        table.add_row(
            case.tool_name,
            case.case_id,
            case.strategy,
            status_text,
            f"{case.duration_ms:.1f}",
            _truncate(detail, 80),
        )
    return table


def _build_diff_table(diff: DiffResult) -> Table:
    """Build the lockfile drift diff table."""
    table = Table(title="Lockfile Diff (Rug-Pull Check)", show_lines=True, header_style="bold")
    table.add_column("Change", no_wrap=True)
    table.add_column("Type", no_wrap=True)
    table.add_column("Entity", style="bold")
    table.add_column("Severity", no_wrap=True)
    table.add_column("Details", overflow="fold")

    for change in diff.changes:
        change_text = Text(
            change.change_type.value.upper(),
            style=_DIFF_CHANGE_STYLES[change.change_type],
        )
        sev_text = Text(change.severity.value, style=_SEVERITY_STYLES[change.severity])
        table.add_row(
            change_text,
            change.entity_type,
            change.name,
            sev_text,
            change.details or "-",
        )
    return table


def _build_verdict_panel(result: ScanResult, fail_on: Severity | None) -> Panel:
    """Build the final PASS/FAIL verdict banner."""
    failed = fail_on is not None and result.should_fail(fail_on)
    if failed and fail_on is not None:
        return Panel(
            Text(
                f"FAIL — Findings met or exceeded threshold ({fail_on.value}).",
                style="bold red",
            ),
            border_style="red",
            expand=False,
        )
    threshold_label = fail_on.value if fail_on is not None else "NONE"
    return Panel(
        Text(
            f"PASS — No findings met or exceeded threshold ({threshold_label}).",
            style="bold green",
        ),
        border_style="green",
        expand=False,
    )


def print_terminal_report(
    result: ScanResult,
    *,
    console: Console | None = None,
    fail_on: Severity | None = Severity.HIGH,
) -> None:
    """Print a Rich-formatted ``ScanResult`` directly to a console."""
    safe = sanitize_result(result)
    out = console or Console()
    out.print(_build_summary_panel(safe))

    if safe.findings:
        out.print(_build_findings_table(safe.findings))
    else:
        out.print("[green]No security findings detected.[/green]")

    if safe.fuzz_results:
        out.print(_build_fuzz_table(safe))

    if safe.diff_result is not None and safe.diff_result.changes:
        out.print(_build_diff_table(safe.diff_result))

    out.print(_build_verdict_panel(safe, fail_on))


def render_terminal(
    result: ScanResult,
    *,
    fail_on: Severity | None = Severity.HIGH,
    width: int = 120,
    color: bool = False,
) -> str:
    """Render a ``ScanResult`` as a Rich-formatted string."""
    buf = StringIO()
    console = Console(
        file=buf,
        force_terminal=color,
        no_color=not color,
        width=width,
        record=False,
    )
    print_terminal_report(result, console=console, fail_on=fail_on)
    return buf.getvalue()


def print_diff_terminal(diff: DiffResult, *, console: Console | None = None) -> None:
    """Print a Rich-formatted ``DiffResult`` directly to a console."""
    safe = sanitize_diff(diff)
    out = console or Console()

    header = Text()
    header.append("Target: ", style="bold")
    header.append(f"{safe.target}\n")
    if safe.lockfile_path:
        header.append("Lockfile: ", style="bold")
        header.append(f"{safe.lockfile_path}\n")
    header.append("Changes: ", style="bold")
    header.append(str(len(safe.changes)))
    out.print(
        Panel(
            header,
            title="[bold cyan]mcp-audit diff[/bold cyan]",
            border_style="cyan",
            expand=False,
        )
    )

    if safe.changes:
        out.print(_build_diff_table(safe))
        out.print(
            Panel(
                Text("DRIFT DETECTED — Server definitions differ from lockfile.", style="bold red"),
                border_style="red",
                expand=False,
            )
        )
    else:
        out.print(
            Panel(
                Text("NO DRIFT — Live server matches pinned lockfile.", style="bold green"),
                border_style="green",
                expand=False,
            )
        )


def render_diff_terminal(
    diff: DiffResult,
    *,
    width: int = 120,
    color: bool = False,
) -> str:
    """Render a ``DiffResult`` as a Rich-formatted string."""
    buf = StringIO()
    console = Console(
        file=buf,
        force_terminal=color,
        no_color=not color,
        width=width,
        record=False,
    )
    print_diff_terminal(diff, console=console)
    return buf.getvalue()
