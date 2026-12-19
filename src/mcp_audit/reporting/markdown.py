"""GitHub-Flavored Markdown reporter for PR comments and CI job summaries."""

from __future__ import annotations

from mcp_audit.models import Finding, ScanResult, Severity
from mcp_audit.reporting._sanitize import sanitize_result


def _md_escape(text: str) -> str:
    """Escape characters that break Markdown table cells."""
    return " ".join(text.splitlines()).replace("|", "\\|").strip()


def _format_location(finding: Finding) -> str:
    loc = finding.location
    if loc.file_path:
        suffix = f":{loc.line}" if loc.line else ""
        return f"{loc.file_path}{suffix}"
    parts = [p for p in (loc.target_type, loc.target_name, loc.field) if p]
    return ":".join(parts) if parts else "server"


def render_markdown(result: ScanResult, *, fail_on: Severity | None = Severity.HIGH) -> str:
    """Render a ``ScanResult`` as GitHub-Flavored Markdown."""
    safe = sanitize_result(result)
    summary = safe.summary
    counts = summary.counts_by_severity
    failed = fail_on is not None and safe.should_fail(fail_on)
    verdict = "FAIL" if failed else "PASS"

    lines: list[str] = [
        f"## mcp-audit Security Report — **{verdict}**",
        "",
        f"- **Target:** `{_md_escape(safe.target)}`",
        f"- **Version:** `mcp-audit v{safe.mcp_audit_version}`",
        f"- **Scanned:** {summary.tools_scanned} tools, "
        f"{summary.resources_scanned} resources, "
        f"{summary.prompts_scanned} prompts ({summary.duration_ms:.1f} ms)",
        "",
        "| Critical | High | Medium | Low | Info | Total |",
        "|---:|---:|---:|---:|---:|---:|",
        f"| {counts.get(Severity.CRITICAL, 0)} "
        f"| {counts.get(Severity.HIGH, 0)} "
        f"| {counts.get(Severity.MEDIUM, 0)} "
        f"| {counts.get(Severity.LOW, 0)} "
        f"| {counts.get(Severity.INFO, 0)} "
        f"| {summary.total_findings} |",
        "",
    ]

    if safe.findings:
        lines.extend(
            [
                "### Findings",
                "",
                "| Rule ID | Severity | Location | Message | Evidence (Redacted) |",
                "|---|---|---|---|---|",
            ]
        )
        sorted_findings = sorted(
            safe.findings,
            key=lambda f: (-f.severity.rank, f.rule_id, _format_location(f)),
        )
        for finding in sorted_findings:
            evidence = f"`{_md_escape(finding.evidence)}`" if finding.evidence else "-"
            lines.append(
                f"| `{finding.rule_id}` "
                f"| **{finding.severity.value}** "
                f"| `{_md_escape(_format_location(finding))}` "
                f"| {_md_escape(finding.message)} "
                f"| {evidence} |"
            )
        lines.append("")
    else:
        lines.extend(["No security findings detected.", ""])

    if safe.diff_result is not None and safe.diff_result.changes:
        lines.extend(
            [
                "### Lockfile Diff",
                "",
                "| Change | Type | Entity | Severity | Details |",
                "|---|---|---|---|---|",
            ]
        )
        for ch in safe.diff_result.changes:
            lines.append(
                f"| `{ch.change_type.value.upper()}` "
                f"| `{ch.entity_type}` "
                f"| `{_md_escape(ch.name)}` "
                f"| **{ch.severity.value}** "
                f"| {_md_escape(ch.details or '-')} |"
            )
        lines.append("")

    return "\n".join(lines)
