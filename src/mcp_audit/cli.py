"""Typer CLI entrypoint for ``mcp-audit``."""

from __future__ import annotations

import asyncio
import json
from pathlib import Path
from typing import Annotated

import typer
from rich.console import Console
from rich.table import Table

from mcp_audit import __version__
from mcp_audit.client import MCPError
from mcp_audit.engine import (
    create_lock,
    diff_lock,
    load_scan_config,
    scan_batch,
    scan_config_paths,
    scan_server,
)
from mcp_audit.lockfile import save_lockfile
from mcp_audit.models import ExitCode, ScanResult, Severity, TransportType
from mcp_audit.reporting import (
    SUPPORTED_FORMATS,
    print_diff_terminal,
    print_terminal_report,
    render_diff_report,
    render_report,
    write_report,
)
from mcp_audit.rules import BUILTIN_RULE_CATALOG, discover_ide_config_paths
from mcp_audit.transports import TransportError

app = typer.Typer(
    name="mcp-audit",
    help="Security scanner, schema-driven fuzzer, and CI test runner for MCP servers.",
    no_args_is_help=True,
    add_completion=False,
)

_err_console = Console(stderr=True)
_out_console = Console()

_DEFAULT_TOML_TEMPLATE = """\
# mcp-audit configuration file
# See https://azidovex.github.io/mcp-audit for full documentation.

# Minimum severity that causes a non-zero exit code (INFO | LOW | MEDIUM | HIGH | CRITICAL)
fail_on = "HIGH"

# Transport & network safety
timeout_seconds = 30.0
max_response_bytes = 10485760   # 10 MiB
max_pages = 50
allow_private_ips = false       # Set true only for local development targets
follow_redirects = false

# Rule customization
ignored_rules = []
allowed_tools = []

[severity_overrides]
# "MCP-012" = "HIGH"

# Active fuzzing (opt-in)
active_fuzz = false
fuzz_max_cases_per_tool = 15
fuzz_timeout_seconds = 10.0
fuzz_allow_destructive = false

# Reporting
report_format = "terminal"
"""

_DEFAULT_WORKFLOW_TEMPLATE = """\
name: MCP Security Audit

on:
  push:
    branches: [main]
  pull_request:

permissions:
  contents: read
  security-events: write
  pull-requests: write

jobs:
  mcp-audit:
    runs-on: ubuntu-latest
    steps:
      - name: Checkout repository
        uses: actions/checkout@v4

      - name: Run mcp-audit
        uses: azidovex/mcp-audit@v0.2.0
        with:
          mode: scan
          target: "python3 -m my_mcp_server"
          fail-on: high
          upload-sarif: "true"
          comment-pr: "true"
"""


def _version_callback(value: bool) -> None:
    """Print version and exit when ``--version`` is passed."""
    if value:
        typer.echo(f"mcp-audit {__version__}")
        raise typer.Exit(code=int(ExitCode.OK))


@app.callback()
def main(
    version: Annotated[
        bool,
        typer.Option(
            "--version",
            "-V",
            callback=_version_callback,
            is_eager=True,
            help="Show mcp-audit version and exit.",
        ),
    ] = False,
) -> None:
    """Security scanner, fuzzer, and CI test runner for MCP servers."""
    _ = version


def _parse_transport(value: str) -> TransportType | None:
    """Parse CLI ``--transport`` option into ``TransportType`` or ``None`` (auto)."""
    key = value.strip().lower()
    if key == "auto":
        return None
    if key == "stdio":
        return TransportType.STDIO
    if key in {"http", "streamable-http"}:
        return TransportType.STREAMABLE_HTTP
    if key == "sse":
        return TransportType.SSE
    _err_console.print(
        f"[red]Error:[/red] Invalid transport '{value}'. "
        "Expected one of: auto, stdio, http, streamable-http, sse."
    )
    raise typer.Exit(code=int(ExitCode.USAGE_ERROR))


def _parse_fail_on(value: str | None, default: Severity) -> Severity | None:
    """Parse CLI ``--fail-on`` option. Returns ``None`` for ``none``."""
    if value is None:
        return default
    key = value.strip().lower()
    if key == "none":
        return None
    try:
        return Severity(key.upper())
    except ValueError:
        _err_console.print(
            f"[red]Error:[/red] Invalid --fail-on value '{value}'. "
            "Expected one of: critical, high, medium, low, info, none."
        )
        raise typer.Exit(code=int(ExitCode.USAGE_ERROR)) from None


def _validate_format(fmt: str, *, allowed: frozenset[str] = SUPPORTED_FORMATS) -> str:
    """Validate and normalize a report format string."""
    key = fmt.strip().lower()
    if key not in allowed:
        choices = ", ".join(sorted(allowed))
        _err_console.print(
            f"[red]Error:[/red] Invalid --format value '{fmt}'. Expected one of: {choices}."
        )
        raise typer.Exit(code=int(ExitCode.USAGE_ERROR))
    return key


def _parse_env_vars(entries: list[str] | None) -> dict[str, str] | None:
    """Parse repeatable ``--env KEY=VALUE`` options."""
    if not entries:
        return None
    parsed: dict[str, str] = {}
    for item in entries:
        if "=" not in item:
            _err_console.print(
                f"[red]Error:[/red] Invalid --env value '{item}'. Expected KEY=VALUE format."
            )
            raise typer.Exit(code=int(ExitCode.USAGE_ERROR))
        key, val = item.split("=", 1)
        if not key.strip():
            _err_console.print(f"[red]Error:[/red] Empty variable name in --env '{item}'.")
            raise typer.Exit(code=int(ExitCode.USAGE_ERROR))
        parsed[key.strip()] = val
    return parsed


def _emit_scan_result(
    result: ScanResult,
    *,
    fmt: str,
    output: Path | None,
    fail_on: Severity | None,
) -> None:
    """Write or print a rendered ``ScanResult``."""
    if output is not None:
        try:
            written = write_report(result, output, fmt, fail_on=fail_on)
        except OSError as exc:
            _err_console.print(f"[red]Output error:[/red] Could not write '{output}': {exc}")
            raise typer.Exit(code=int(ExitCode.USAGE_ERROR)) from None
        _err_console.print(f"[green]Report written to[/green] {written}")
        return

    if fmt in {"table", "terminal"}:
        print_terminal_report(result, console=_out_console, fail_on=fail_on)
    else:
        typer.echo(render_report(result, fmt, fail_on=fail_on), nl=False)


@app.command()
def scan(
    target: Annotated[
        str,
        typer.Argument(help="Target MCP server command (stdio) or URL (http/sse)."),
    ],
    transport: Annotated[
        str,
        typer.Option(
            "--transport",
            "-t",
            help="Transport protocol: auto, stdio, http, streamable-http, or sse.",
        ),
    ] = "auto",
    fuzz: Annotated[
        bool,
        typer.Option("--fuzz/--no-fuzz", help="Enable opt-in schema-driven active fuzzing."),
    ] = False,
    max_fuzz_cases: Annotated[
        int | None,
        typer.Option("--max-fuzz-cases", min=1, max=500, help="Max fuzz cases per tool."),
    ] = None,
    allow_destructive: Annotated[
        bool,
        typer.Option(
            "--allow-destructive",
            help="Allow fuzzing tools marked with destructiveHint=true.",
        ),
    ] = False,
    fail_on: Annotated[
        str | None,
        typer.Option(
            "--fail-on",
            help="Minimum severity to fail: critical, high, medium, low, info, or none.",
        ),
    ] = None,
    fmt: Annotated[
        str,
        typer.Option(
            "--format",
            "-f",
            help="Output format: table, json, sarif, junit, html, or markdown.",
        ),
    ] = "table",
    output: Annotated[
        Path | None,
        typer.Option("--output", "-o", help="Write report to a file instead of stdout."),
    ] = None,
    timeout: Annotated[
        float | None,
        typer.Option("--timeout", min=0.1, max=600.0, help="Per-request timeout in seconds."),
    ] = None,
    allow_private_ips: Annotated[
        bool | None,
        typer.Option(
            "--allow-private-ips/--no-allow-private-ips",
            help="Allow HTTP connections to private/loopback IP addresses.",
        ),
    ] = None,
    config_path: Annotated[
        Path | None,
        typer.Option("--config", "-c", help="Path to .mcp-audit.toml configuration file."),
    ] = None,
    lockfile: Annotated[
        Path | None,
        typer.Option("--lockfile", help="Optional .mcp-audit-lock.json to diff during scan."),
    ] = None,
    rules_file: Annotated[
        Path | None,
        typer.Option("--rules-file", help="Path to custom YAML static rules file."),
    ] = None,
    ignore_rule: Annotated[
        list[str] | None,
        typer.Option("--ignore-rule", help="Rule ID to suppress (repeatable)."),
    ] = None,
    env: Annotated[
        list[str] | None,
        typer.Option("--env", help="Environment variable KEY=VALUE for stdio server (repeatable)."),
    ] = None,
) -> None:
    """Scan a live MCP server for security vulnerabilities."""
    resolved_transport = _parse_transport(transport)
    resolved_fmt = _validate_format(fmt)
    parsed_env = _parse_env_vars(env)

    try:
        cfg = load_scan_config(config_path)
    except (FileNotFoundError, ValueError) as exc:
        _err_console.print(f"[red]Configuration error:[/red] {exc}")
        raise typer.Exit(code=int(ExitCode.USAGE_ERROR)) from None

    threshold = _parse_fail_on(fail_on, default=cfg.fail_on)

    updates: dict[str, object] = {}
    if fuzz:
        updates["active_fuzz"] = True
    if max_fuzz_cases is not None:
        updates["fuzz_max_cases_per_tool"] = max_fuzz_cases
    if allow_destructive:
        updates["fuzz_allow_destructive"] = True
    if timeout is not None:
        updates["timeout_seconds"] = timeout
        updates["fuzz_timeout_seconds"] = min(timeout, cfg.fuzz_timeout_seconds)
    if allow_private_ips is not None:
        updates["allow_private_ips"] = allow_private_ips
    if rules_file is not None:
        updates["rules_file"] = str(rules_file)
    if ignore_rule:
        merged_ignored = list(
            dict.fromkeys([*cfg.ignored_rules, *(r.upper() for r in ignore_rule)])
        )
        updates["ignored_rules"] = merged_ignored

    if updates:
        cfg = cfg.model_copy(update=updates)

    try:
        result = asyncio.run(
            scan_server(
                target,
                transport=resolved_transport,
                config=cfg,
                env=parsed_env,
                lockfile_path=lockfile,
            )
        )
    except (FileNotFoundError, ValueError) as exc:
        _err_console.print(f"[red]Usage error:[/red] {exc}")
        raise typer.Exit(code=int(ExitCode.USAGE_ERROR)) from None
    except (TransportError, MCPError, OSError) as exc:
        _err_console.print(f"[red]Connection/transport error:[/red] {exc}")
        raise typer.Exit(code=int(ExitCode.CONNECTION_ERROR)) from None

    _emit_scan_result(result, fmt=resolved_fmt, output=output, fail_on=threshold)

    if threshold is not None and result.should_fail(threshold):
        raise typer.Exit(code=int(ExitCode.FINDINGS))
    raise typer.Exit(code=int(ExitCode.OK))


@app.command()
def lock(
    target: Annotated[
        str,
        typer.Argument(help="Target MCP server command (stdio) or URL (http/sse)."),
    ],
    transport: Annotated[
        str,
        typer.Option(
            "--transport",
            "-t",
            help="Transport protocol: auto, stdio, http, streamable-http, or sse.",
        ),
    ] = "auto",
    output: Annotated[
        Path,
        typer.Option("--output", "-o", help="Path to write the lockfile."),
    ] = Path(".mcp-audit-lock.json"),
    timeout: Annotated[
        float,
        typer.Option("--timeout", min=0.1, max=600.0, help="Per-request timeout in seconds."),
    ] = 30.0,
    allow_private_ips: Annotated[
        bool,
        typer.Option(
            "--allow-private-ips/--no-allow-private-ips",
            help="Allow HTTP connections to private/loopback IP addresses.",
        ),
    ] = False,
    env: Annotated[
        list[str] | None,
        typer.Option("--env", help="Environment variable KEY=VALUE for stdio server (repeatable)."),
    ] = None,
) -> None:
    """Pin an MCP server's tools, resources, and prompts into a cryptographic lockfile."""
    resolved_transport = _parse_transport(transport)
    parsed_env = _parse_env_vars(env)
    cfg = load_scan_config().model_copy(
        update={
            "timeout_seconds": timeout,
            "allow_private_ips": allow_private_ips,
        }
    )

    try:
        lockfile = asyncio.run(
            create_lock(
                target,
                output_path=None,
                transport=resolved_transport,
                config=cfg,
                env=parsed_env,
            )
        )
    except ValueError as exc:
        _err_console.print(f"[red]Usage error:[/red] {exc}")
        raise typer.Exit(code=int(ExitCode.USAGE_ERROR)) from None
    except (TransportError, MCPError, OSError) as exc:
        _err_console.print(f"[red]Connection/transport error:[/red] {exc}")
        raise typer.Exit(code=int(ExitCode.CONNECTION_ERROR)) from None

    try:
        save_lockfile(lockfile, output)
    except OSError as exc:
        _err_console.print(f"[red]Output error:[/red] Could not write '{output}': {exc}")
        raise typer.Exit(code=int(ExitCode.USAGE_ERROR)) from None

    _out_console.print(
        f"[green]Lockfile written to[/green] [bold]{output}[/bold] "
        f"({len(lockfile.entries)} pinned entries for server "
        f"'{lockfile.server_info.name}')."
    )
    raise typer.Exit(code=int(ExitCode.OK))


@app.command()
def diff(
    target: Annotated[
        str,
        typer.Argument(help="Target MCP server command (stdio) or URL (http/sse)."),
    ],
    lockfile: Annotated[
        Path,
        typer.Option("--lockfile", "-l", help="Path to pinned .mcp-audit-lock.json."),
    ] = Path(".mcp-audit-lock.json"),
    transport: Annotated[
        str,
        typer.Option(
            "--transport",
            "-t",
            help="Transport protocol: auto, stdio, http, streamable-http, or sse.",
        ),
    ] = "auto",
    fmt: Annotated[
        str,
        typer.Option("--format", "-f", help="Output format: table or json."),
    ] = "table",
    fail_on_drift: Annotated[
        bool,
        typer.Option(
            "--fail-on-drift/--no-fail-on-drift",
            help="Exit non-zero when drift is detected against the lockfile.",
        ),
    ] = True,
    timeout: Annotated[
        float,
        typer.Option("--timeout", min=0.1, max=600.0, help="Per-request timeout in seconds."),
    ] = 30.0,
    allow_private_ips: Annotated[
        bool,
        typer.Option(
            "--allow-private-ips/--no-allow-private-ips",
            help="Allow HTTP connections to private/loopback IP addresses.",
        ),
    ] = False,
    env: Annotated[
        list[str] | None,
        typer.Option("--env", help="Environment variable KEY=VALUE for stdio server (repeatable)."),
    ] = None,
) -> None:
    """Compare a live MCP server against a pinned lockfile to detect rug pulls."""
    resolved_transport = _parse_transport(transport)
    resolved_fmt = _validate_format(fmt, allowed=frozenset({"table", "terminal", "json"}))
    parsed_env = _parse_env_vars(env)
    cfg = load_scan_config().model_copy(
        update={
            "timeout_seconds": timeout,
            "allow_private_ips": allow_private_ips,
        }
    )

    try:
        result = asyncio.run(
            diff_lock(
                target,
                lockfile,
                transport=resolved_transport,
                config=cfg,
                env=parsed_env,
            )
        )
    except (FileNotFoundError, ValueError, json.JSONDecodeError) as exc:
        _err_console.print(f"[red]Lockfile/usage error:[/red] {exc}")
        raise typer.Exit(code=int(ExitCode.USAGE_ERROR)) from None
    except (TransportError, MCPError, OSError) as exc:
        _err_console.print(f"[red]Connection/transport error:[/red] {exc}")
        raise typer.Exit(code=int(ExitCode.CONNECTION_ERROR)) from None

    if resolved_fmt in {"table", "terminal"}:
        print_diff_terminal(result, console=_out_console)
    else:
        typer.echo(render_diff_report(result, resolved_fmt), nl=False)

    if result.has_drift and fail_on_drift:
        raise typer.Exit(code=int(ExitCode.LOCKFILE_DRIFT))
    raise typer.Exit(code=int(ExitCode.OK))


@app.command("scan-config")
def scan_config(
    paths: Annotated[
        list[Path] | None,
        typer.Argument(
            help="Path(s) to IDE MCP config JSON file(s). Omit to auto-discover standard paths."
        ),
    ] = None,
    fmt: Annotated[
        str,
        typer.Option(
            "--format",
            "-f",
            help="Output format: table, json, sarif, junit, html, or markdown.",
        ),
    ] = "table",
    output: Annotated[
        Path | None,
        typer.Option("--output", "-o", help="Write report to a file instead of stdout."),
    ] = None,
    fail_on: Annotated[
        str,
        typer.Option(
            "--fail-on",
            help="Minimum severity to fail: critical, high, medium, low, info, or none.",
        ),
    ] = "high",
    config_path: Annotated[
        Path | None,
        typer.Option("--config", "-c", help="Path to .mcp-audit.toml configuration file."),
    ] = None,
) -> None:
    """Audit local IDE/agent MCP configuration files (Claude, Cursor, VS Code, Windsurf, Gemini)."""
    resolved_fmt = _validate_format(fmt)

    try:
        cfg = load_scan_config(config_path)
    except (FileNotFoundError, ValueError) as exc:
        _err_console.print(f"[red]Configuration error:[/red] {exc}")
        raise typer.Exit(code=int(ExitCode.USAGE_ERROR)) from None

    threshold = _parse_fail_on(fail_on, default=cfg.fail_on)

    if paths:
        for p in paths:
            if not p.is_file():
                _err_console.print(f"[red]Error:[/red] Config file not found: '{p}'")
                raise typer.Exit(code=int(ExitCode.USAGE_ERROR))
        target_paths = list(paths)
    else:
        target_paths = discover_ide_config_paths()
        if not target_paths:
            empty_result = ScanResult(
                mcp_audit_version=__version__,
                target="auto-discovered IDE configs (none found)",
            )
            empty_result.compute_summary(duration_ms=0.0)
            _emit_scan_result(empty_result, fmt=resolved_fmt, output=output, fail_on=threshold)
            raise typer.Exit(code=int(ExitCode.OK))

    try:
        result = scan_config_paths(target_paths, config=cfg)
    except (FileNotFoundError, ValueError, json.JSONDecodeError) as exc:
        _err_console.print(f"[red]Config audit error:[/red] {exc}")
        raise typer.Exit(code=int(ExitCode.USAGE_ERROR)) from None

    _emit_scan_result(result, fmt=resolved_fmt, output=output, fail_on=threshold)

    if threshold is not None and result.should_fail(threshold):
        raise typer.Exit(code=int(ExitCode.FINDINGS))
    raise typer.Exit(code=int(ExitCode.OK))


@app.command()
def init(
    directory: Annotated[
        Path,
        typer.Option("--directory", "-d", help="Directory in which to scaffold config files."),
    ] = Path("."),
    force: Annotated[
        bool,
        typer.Option("--force", help="Overwrite existing files if they already exist."),
    ] = False,
) -> None:
    """Scaffold .mcp-audit.toml and .github/workflows/mcp-audit.yml."""
    files_to_create: list[tuple[Path, str]] = [
        (directory / ".mcp-audit.toml", _DEFAULT_TOML_TEMPLATE),
        (directory / ".github" / "workflows" / "mcp-audit.yml", _DEFAULT_WORKFLOW_TEMPLATE),
    ]

    for file_path, content in files_to_create:
        if file_path.exists() and not force:
            _out_console.print(
                f"[yellow]Skipped[/yellow] {file_path} (already exists; use --force to overwrite)"
            )
            continue
        try:
            file_path.parent.mkdir(parents=True, exist_ok=True)
            file_path.write_text(content, encoding="utf-8")
        except OSError as exc:
            _err_console.print(f"[red]Output error:[/red] Could not write '{file_path}': {exc}")
            raise typer.Exit(code=int(ExitCode.USAGE_ERROR)) from None
        _out_console.print(f"[green]Created[/green] {file_path}")

    raise typer.Exit(code=int(ExitCode.OK))


@app.command()
def rules() -> None:
    """List all built-in security rules (MCP-001..MCP-023)."""
    table = Table(title="mcp-audit Built-in Rule Catalog", show_lines=False, header_style="bold")
    table.add_column("Rule ID", style="bold cyan", no_wrap=True)
    table.add_column("Severity", no_wrap=True)
    table.add_column("Category", no_wrap=True)
    table.add_column("Title", overflow="fold")

    for rule_meta in BUILTIN_RULE_CATALOG:
        table.add_row(
            rule_meta.rule_id,
            rule_meta.default_severity.value,
            rule_meta.category.value,
            rule_meta.title,
        )
    _out_console.print(table)
    raise typer.Exit(code=int(ExitCode.OK))


@app.command("scan-batch")
def scan_batch_cmd(
    config_file: Annotated[
        Path,
        typer.Argument(help="Path to multi-server IDE/workspace MCP JSON config file."),
    ],
    fuzz: Annotated[
        bool,
        typer.Option("--fuzz", help="Enable opt-in active schema-driven fuzzing per server."),
    ] = False,
    max_fuzz_cases: Annotated[
        int | None,
        typer.Option("--max-fuzz-cases", min=1, max=500, help="Max fuzz cases per tool."),
    ] = None,
    allow_destructive: Annotated[
        bool,
        typer.Option("--allow-destructive", help="Allow fuzzing tools with destructiveHint=true."),
    ] = False,
    fail_on: Annotated[
        str | None,
        typer.Option(
            "--fail-on",
            help="Minimum severity to fail: critical, high, medium, low, info, or none.",
        ),
    ] = None,
    fmt: Annotated[
        str,
        typer.Option(
            "--format",
            "-f",
            help="Output format: table, json, sarif, junit, html, or markdown.",
        ),
    ] = "table",
    output: Annotated[
        Path | None,
        typer.Option("--output", "-o", help="Write report to a file instead of stdout."),
    ] = None,
    timeout: Annotated[
        float | None,
        typer.Option("--timeout", min=0.1, max=600.0, help="Per-server timeout in seconds."),
    ] = None,
    allow_private_ips: Annotated[
        bool | None,
        typer.Option(
            "--allow-private-ips/--no-allow-private-ips",
            help="Allow HTTP connections to private/loopback IP addresses.",
        ),
    ] = None,
    config_path: Annotated[
        Path | None,
        typer.Option("--config", "-c", help="Path to .mcp-audit.toml configuration file."),
    ] = None,
    ignore_rule: Annotated[
        list[str] | None,
        typer.Option("--ignore-rule", help="Rule ID to suppress (repeatable)."),
    ] = None,
) -> None:
    """Scan all MCP servers declared in a multi-server JSON configuration file."""
    resolved_fmt = _validate_format(fmt)

    try:
        cfg = load_scan_config(config_path)
    except (FileNotFoundError, ValueError) as exc:
        _err_console.print(f"[red]Configuration error:[/red] {exc}")
        raise typer.Exit(code=int(ExitCode.USAGE_ERROR)) from None

    threshold = _parse_fail_on(fail_on, default=cfg.fail_on)

    updates: dict[str, object] = {}
    if fuzz:
        updates["active_fuzz"] = True
    if max_fuzz_cases is not None:
        updates["fuzz_max_cases_per_tool"] = max_fuzz_cases
    if allow_destructive:
        updates["fuzz_allow_destructive"] = True
    if timeout is not None:
        updates["timeout_seconds"] = timeout
        updates["fuzz_timeout_seconds"] = min(timeout, cfg.fuzz_timeout_seconds)
    if allow_private_ips is not None:
        updates["allow_private_ips"] = allow_private_ips
    if ignore_rule:
        merged_ignored = list(
            dict.fromkeys([*cfg.ignored_rules, *(r.upper() for r in ignore_rule)])
        )
        updates["ignored_rules"] = merged_ignored

    if updates:
        cfg = cfg.model_copy(update=updates)

    try:
        result = asyncio.run(scan_batch(config_file, config=cfg))
    except (FileNotFoundError, ValueError) as exc:
        _err_console.print(f"[red]Batch config error:[/red] {exc}")
        raise typer.Exit(code=int(ExitCode.USAGE_ERROR)) from None

    _emit_scan_result(result, fmt=resolved_fmt, output=output, fail_on=threshold)

    if threshold is not None and result.should_fail(threshold):
        raise typer.Exit(code=int(ExitCode.FINDINGS))
    raise typer.Exit(code=int(ExitCode.OK))
