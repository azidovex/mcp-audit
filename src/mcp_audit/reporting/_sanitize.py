"""Defense-in-depth secret sanitization for report outputs.

Delegates directly to ``mcp_audit.redaction`` so every reporter shares the
exact, full secret-detection and redaction engine (including recursive
``ServerSnapshot`` redaction).
"""

from __future__ import annotations

from typing import TYPE_CHECKING, Any

from mcp_audit.redaction import (
    redact_diff_result,
    redact_finding,
    redact_fuzz_result,
    redact_scan_result,
    redact_text,
    redact_value,
)

if TYPE_CHECKING:
    from mcp_audit.models import DiffResult, Finding, FuzzCaseResult, ScanResult


def sanitize_text(text: str) -> str:
    """Redact any recognizable secret tokens from ``text``."""
    return redact_text(text)


def sanitize_value(value: Any) -> Any:
    """Recursively sanitize strings inside dicts, lists, and tuples."""
    return redact_value(value)


def sanitize_finding(finding: Finding) -> Finding:
    """Return a copy of ``finding`` with all text fields sanitized."""
    return redact_finding(finding)


def sanitize_fuzz_case(case: FuzzCaseResult) -> FuzzCaseResult:
    """Return a copy of ``case`` with arguments, previews, and findings sanitized."""
    return redact_fuzz_result(case)


def sanitize_diff(diff: DiffResult) -> DiffResult:
    """Return a copy of ``diff`` with target, changes, and findings sanitized."""
    return redact_diff_result(diff)


def sanitize_result(result: ScanResult) -> ScanResult:
    """Return a deep-sanitized copy of ``ScanResult`` safe for serialization."""
    return redact_scan_result(result)
