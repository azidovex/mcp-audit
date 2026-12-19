"""Standalone self-contained HTML5 reporter with strict XSS escaping."""

from __future__ import annotations

import html

from mcp_audit.models import Finding, ScanResult, Severity
from mcp_audit.reporting._sanitize import sanitize_result

_CSS = """
:root {
  --bg: #f8fafc;
  --surface: #ffffff;
  --border: #e2e8f0;
  --text: #0f172a;
  --muted: #475569;
  --code-bg: #f1f5f9;
  --pass-bg: #dcfce7;
  --pass-fg: #166534;
  --fail-bg: #fee2e2;
  --fail-fg: #991b1b;
  --crit-bg: #dc2626;
  --crit-fg: #ffffff;
  --high-bg: #ea580c;
  --high-fg: #ffffff;
  --med-bg: #d97706;
  --med-fg: #ffffff;
  --low-bg: #0284c7;
  --low-fg: #ffffff;
  --info-bg: #64748b;
  --info-fg: #ffffff;
}
@media (prefers-color-scheme: dark) {
  :root {
    --bg: #0b1120;
    --surface: #111827;
    --border: #1f2937;
    --text: #f1f5f9;
    --muted: #94a3b8;
    --code-bg: #1e293b;
    --pass-bg: #14532d;
    --pass-fg: #bbf7d0;
    --fail-bg: #7f1d1d;
    --fail-fg: #fecaca;
  }
}
* { box-sizing: border-box; }
body {
  margin: 0;
  padding: 2rem 1.25rem;
  font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, Helvetica, Arial, sans-serif;
  background: var(--bg);
  color: var(--text);
  line-height: 1.5;
}
.container { max-width: 1160px; margin: 0 auto; }
header {
  display: flex;
  flex-wrap: wrap;
  justify-content: space-between;
  align-items: center;
  gap: 1rem;
  background: var(--surface);
  border: 1px solid var(--border);
  border-radius: 12px;
  padding: 1.25rem 1.5rem;
  margin-bottom: 1.5rem;
}
h1 { margin: 0 0 0.25rem 0; font-size: 1.5rem; }
h2 { margin: 2rem 0 0.75rem 0; font-size: 1.15rem; }
.meta { color: var(--muted); font-size: 0.9rem; }
.verdict {
  padding: 0.45rem 0.9rem;
  border-radius: 999px;
  font-weight: 700;
  font-size: 0.9rem;
  letter-spacing: 0.03em;
}
.verdict.pass { background: var(--pass-bg); color: var(--pass-fg); }
.verdict.fail { background: var(--fail-bg); color: var(--fail-fg); }
.grid {
  display: grid;
  grid-template-columns: repeat(auto-fit, minmax(140px, 1fr));
  gap: 0.75rem;
  margin-bottom: 1.5rem;
}
.card {
  background: var(--surface);
  border: 1px solid var(--border);
  border-radius: 10px;
  padding: 0.9rem 1rem;
}
.card .label {
  color: var(--muted);
  font-size: 0.78rem;
  text-transform: uppercase;
  letter-spacing: 0.04em;
}
.card .value { font-size: 1.5rem; font-weight: 700; margin-top: 0.2rem; }
.table-wrap {
  background: var(--surface);
  border: 1px solid var(--border);
  border-radius: 12px;
  overflow-x: auto;
}
table { width: 100%; border-collapse: collapse; font-size: 0.9rem; }
th, td {
  text-align: left;
  padding: 0.75rem 0.9rem;
  border-bottom: 1px solid var(--border);
  vertical-align: top;
}
th { font-size: 0.78rem; text-transform: uppercase; letter-spacing: 0.04em; color: var(--muted); }
tr:last-child td { border-bottom: none; }
.badge {
  display: inline-block;
  padding: 0.15rem 0.5rem;
  border-radius: 6px;
  font-size: 0.75rem;
  font-weight: 700;
  white-space: nowrap;
}
.sev-CRITICAL { background: var(--crit-bg); color: var(--crit-fg); }
.sev-HIGH { background: var(--high-bg); color: var(--high-fg); }
.sev-MEDIUM { background: var(--med-bg); color: var(--med-fg); }
.sev-LOW { background: var(--low-bg); color: var(--low-fg); }
.sev-INFO { background: var(--info-bg); color: var(--info-fg); }
code {
  font-family: ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace;
  font-size: 0.82rem;
  background: var(--code-bg);
  padding: 0.1rem 0.35rem;
  border-radius: 4px;
  word-break: break-word;
}
.empty {
  padding: 1.5rem;
  text-align: center;
  color: var(--muted);
}
footer {
  margin-top: 2rem;
  text-align: center;
  color: var(--muted);
  font-size: 0.8rem;
}
""".strip()


def _esc(value: object) -> str:
    """Strictly HTML-escape any dynamic value to prevent XSS."""
    return html.escape(str(value), quote=True)


def _format_location(finding: Finding) -> str:
    loc = finding.location
    if loc.file_path:
        suffix = f":{loc.line}" if loc.line else ""
        return f"{loc.file_path}{suffix}"
    parts = [p for p in (loc.target_type, loc.target_name, loc.field) if p]
    return ":".join(parts) if parts else "server"


def render_html(result: ScanResult, *, fail_on: Severity | None = Severity.HIGH) -> str:
    """Render a standalone, self-contained HTML5 security report."""
    safe = sanitize_result(result)
    summary = safe.summary
    counts = summary.counts_by_severity
    failed = fail_on is not None and safe.should_fail(fail_on)
    verdict_cls = "fail" if failed else "pass"
    verdict_text = "FAIL" if failed else "PASS"

    sorted_findings = sorted(
        safe.findings,
        key=lambda f: (-f.severity.rank, f.rule_id, _format_location(f)),
    )

    if sorted_findings:
        rows_html: list[str] = []
        for finding in sorted_findings:
            evidence_html = f"<code>{_esc(finding.evidence)}</code>" if finding.evidence else "-"
            remediation_html = _esc(finding.remediation) if finding.remediation else "-"
            rows_html.append(
                "<tr>"
                f"<td><code>{_esc(finding.rule_id)}</code></td>"
                f'<td><span class="badge sev-{_esc(finding.severity.value)}">'
                f"{_esc(finding.severity.value)}</span></td>"
                f"<td>{_esc(finding.category.value)}</td>"
                f"<td><code>{_esc(_format_location(finding))}</code></td>"
                f"<td><strong>{_esc(finding.title)}</strong><br/>{_esc(finding.message)}</td>"
                f"<td>{evidence_html}</td>"
                f"<td>{remediation_html}</td>"
                "</tr>"
            )
        findings_section = (
            '<div class="table-wrap"><table>'
            "<thead><tr>"
            "<th>Rule</th><th>Severity</th><th>Category</th><th>Location</th>"
            "<th>Finding</th><th>Evidence (Redacted)</th><th>Remediation</th>"
            "</tr></thead>"
            f"<tbody>{''.join(rows_html)}</tbody>"
            "</table></div>"
        )
    else:
        findings_section = (
            '<div class="table-wrap"><div class="empty">No security findings detected.</div></div>'
        )

    fuzz_section = ""
    if safe.fuzz_results:
        fuzz_rows = "".join(
            "<tr>"
            f"<td><code>{_esc(c.tool_name)}</code></td>"
            f"<td><code>{_esc(c.case_id)}</code></td>"
            f"<td>{_esc(c.strategy)}</td>"
            f"<td>{_esc(c.status.value)}</td>"
            f"<td>{c.duration_ms:.1f} ms</td>"
            f"<td>{_esc(c.error_message or c.response_preview or '-')}</td>"
            "</tr>"
            for c in safe.fuzz_results
        )
        fuzz_section = (
            "<h2>Fuzzing Summary</h2>"
            '<div class="table-wrap"><table>'
            "<thead><tr>"
            "<th>Tool</th><th>Case</th><th>Strategy</th>"
            "<th>Status</th><th>Duration</th><th>Details</th>"
            "</tr></thead>"
            f"<tbody>{fuzz_rows}</tbody>"
            "</table></div>"
        )

    diff_section = ""
    if safe.diff_result is not None and safe.diff_result.changes:
        diff_rows = "".join(
            "<tr>"
            f"<td><strong>{_esc(ch.change_type.value.upper())}</strong></td>"
            f"<td>{_esc(ch.entity_type)}</td>"
            f"<td><code>{_esc(ch.name)}</code></td>"
            f'<td><span class="badge sev-{_esc(ch.severity.value)}">'
            f"{_esc(ch.severity.value)}</span></td>"
            f"<td>{_esc(ch.details or '-')}</td>"
            "</tr>"
            for ch in safe.diff_result.changes
        )
        diff_section = (
            "<h2>Lockfile Diff (Rug-Pull Check)</h2>"
            '<div class="table-wrap"><table>'
            "<thead><tr>"
            "<th>Change</th><th>Type</th><th>Entity</th><th>Severity</th><th>Details</th>"
            "</tr></thead>"
            f"<tbody>{diff_rows}</tbody>"
            "</table></div>"
        )

    cards = [
        ("Total Findings", str(summary.total_findings)),
        ("Critical", str(counts.get(Severity.CRITICAL, 0))),
        ("High", str(counts.get(Severity.HIGH, 0))),
        ("Medium", str(counts.get(Severity.MEDIUM, 0))),
        ("Low", str(counts.get(Severity.LOW, 0))),
        ("Info", str(counts.get(Severity.INFO, 0))),
        ("Tools Scanned", str(summary.tools_scanned)),
        ("Duration", f"{summary.duration_ms:.1f} ms"),
    ]
    cards_html = "".join(
        f'<div class="card"><div class="label">{_esc(label)}</div>'
        f'<div class="value">{_esc(val)}</div></div>'
        for label, val in cards
    )

    transport_str = safe.transport.value if safe.transport else "n/a"
    return (
        "<!DOCTYPE html>\n"
        '<html lang="en">\n'
        "<head>\n"
        '  <meta charset="utf-8" />\n'
        '  <meta name="viewport" content="width=device-width, initial-scale=1" />\n'
        f"  <title>mcp-audit Security Report — {_esc(safe.target)}</title>\n"
        f"  <style>\n{_CSS}\n  </style>\n"
        "</head>\n"
        "<body>\n"
        '  <div class="container">\n'
        "    <header>\n"
        "      <div>\n"
        "        <h1>mcp-audit Security Report</h1>\n"
        f'        <div class="meta">Target: <code>{_esc(safe.target)}</code> '
        f"&middot; Transport: <code>{_esc(transport_str)}</code> "
        f"&middot; Scanned: {_esc(safe.started_at.isoformat())}</div>\n"
        "      </div>\n"
        f'      <div class="verdict {verdict_cls}">{verdict_text}</div>\n'
        "    </header>\n"
        f'    <section class="grid">{cards_html}</section>\n'
        "    <h2>Security Findings</h2>\n"
        f"    {findings_section}\n"
        f"    {fuzz_section}\n"
        f"    {diff_section}\n"
        f"    <footer>Generated by mcp-audit v{_esc(safe.mcp_audit_version)}</footer>\n"
        "  </div>\n"
        "</body>\n"
        "</html>\n"
    )
