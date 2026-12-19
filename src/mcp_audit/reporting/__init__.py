"""Report rendering and file writing dispatcher for ``mcp-audit``."""

from __future__ import annotations

import os
import tempfile
from pathlib import Path

from mcp_audit.models import DiffResult, ReportFormat, ScanResult, Severity
from mcp_audit.reporting.html import render_html
from mcp_audit.reporting.json_report import render_diff_json, render_json
from mcp_audit.reporting.junit import render_junit
from mcp_audit.reporting.markdown import render_markdown
from mcp_audit.reporting.sarif import build_sarif_dict, render_sarif
from mcp_audit.reporting.terminal import (
    print_diff_terminal,
    print_terminal_report,
    render_diff_terminal,
    render_terminal,
)

SUPPORTED_FORMATS: frozenset[str] = frozenset(
    {"terminal", "table", "json", "sarif", "junit", "html", "markdown", "md"}
)


def _normalize_format(fmt: ReportFormat | str) -> str:
    """Normalize a ``ReportFormat`` enum or string alias to a canonical key."""
    key = fmt.value.lower() if isinstance(fmt, ReportFormat) else str(fmt).strip().lower()
    if key == "table":
        return "terminal"
    if key == "md":
        return "markdown"
    if key not in SUPPORTED_FORMATS:
        valid = ", ".join(sorted(SUPPORTED_FORMATS))
        msg = f"Unsupported report format {fmt!r}. Expected one of: {valid}"
        raise ValueError(msg)
    return key


def render_report(
    result: ScanResult,
    fmt: ReportFormat | str = ReportFormat.TERMINAL,
    *,
    fail_on: Severity | None = Severity.HIGH,
) -> str:
    """Render a ``ScanResult`` in the requested output format."""
    key = _normalize_format(fmt)
    if key == "terminal":
        return render_terminal(result, fail_on=fail_on)
    if key == "json":
        return render_json(result)
    if key == "sarif":
        return render_sarif(result)
    if key == "junit":
        return render_junit(result, fail_on=fail_on or Severity.LOW)
    if key == "html":
        return render_html(result, fail_on=fail_on)
    if key == "markdown":
        return render_markdown(result, fail_on=fail_on)
    msg = f"Unsupported report format: {fmt!r}"
    raise ValueError(msg)


def write_report(
    result: ScanResult,
    output_path: Path | str,
    fmt: ReportFormat | str = ReportFormat.TERMINAL,
    *,
    fail_on: Severity | None = Severity.HIGH,
) -> Path:
    """Render a ``ScanResult`` and write it atomically as UTF-8 to ``output_path``."""
    rendered = render_report(result, fmt, fail_on=fail_on)
    target = Path(output_path)
    target.parent.mkdir(parents=True, exist_ok=True)
    tmp_path: str | None = None
    try:
        with tempfile.NamedTemporaryFile(
            mode="w",
            encoding="utf-8",
            dir=target.parent,
            prefix=f".{target.name}.",
            suffix=".tmp",
            delete=False,
        ) as handle:
            tmp_path = handle.name
            handle.write(rendered)
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(tmp_path, target)
    except BaseException:
        if tmp_path is not None:
            Path(tmp_path).unlink(missing_ok=True)
        raise
    return target


def render_diff_report(
    diff: DiffResult,
    fmt: ReportFormat | str = ReportFormat.TERMINAL,
) -> str:
    """Render a ``DiffResult`` as terminal table or JSON."""
    key = _normalize_format(fmt)
    if key == "terminal":
        return render_diff_terminal(diff)
    if key == "json":
        return render_diff_json(diff)
    msg = f"Diff reporting supports 'table'/'terminal' or 'json', got {fmt!r}"
    raise ValueError(msg)


__all__ = [
    "SUPPORTED_FORMATS",
    "build_sarif_dict",
    "print_diff_terminal",
    "print_terminal_report",
    "render_diff_json",
    "render_diff_report",
    "render_diff_terminal",
    "render_html",
    "render_json",
    "render_junit",
    "render_markdown",
    "render_report",
    "render_sarif",
    "render_terminal",
    "write_report",
]
