"""Mandatory secret detection and redaction engine for mcp-audit.

Every piece of untrusted output (findings, evidence snippets, fuzz results,
lockfile previews, and serialized reports) MUST pass through this module so
raw credentials never leak into terminal output, JSON, SARIF, HTML, or CI logs.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from typing import TYPE_CHECKING, Any

if TYPE_CHECKING:
    from mcp_audit.models import (
        DiffResult,
        Finding,
        FuzzCaseResult,
        ScanResult,
        ServerSnapshot,
    )

# Already-redacted marker patterns so redaction is strictly idempotent.
_REDACTED_MARKER_RE = re.compile(r"^\[REDACTED:[A-Z0-9_]+\]$")
_REDACTED_SPAN_RE = re.compile(r"\[REDACTED:[A-Z0-9_]+\]")

# Obvious environment-variable / template placeholders that are NOT real secrets.
_PLACEHOLDER_RE = re.compile(
    r"^(?:"
    r"\$\{[A-Za-z0-9_.-]+\}"
    r"|\$[A-Za-z_][A-Za-z0-9_]*"
    r"|<[A-Za-z0-9_.:-]+>"
    r"|\{\{[A-Za-z0-9_.-]+\}\}"
    r"|\[REDACTED:[A-Z0-9_]+\]"
    r"|your[-_]?[a-z0-9_-]*"
    r"|replace[-_]?me"
    r"|change[-_]?me"
    r"|placeholder"
    r"|none|null|true|false|undefined|empty"
    r")$",
    re.IGNORECASE,
)

# Dict / env key names that indicate a secret value.
SECRET_KEY_NAME_RE = re.compile(
    r"(?i)(?:^|[_.-])("
    r"password|passwd|pwd|secret|token|api[_-]?key|apikey|access[_-]?key|"
    r"private[_-]?key|client[_-]?secret|auth[_-]?token|bearer|credential|"
    r"signing[_-]?key|encryption[_-]?key|webhook[_-]?secret"
    r")(?:$|[_.-])"
)


@dataclass(frozen=True, slots=True)
class SecretMatch:
    """Metadata describing a detected secret span (never stores raw secret text)."""

    kind: str
    start: int
    end: int
    redacted_label: str


@dataclass(frozen=True, slots=True)
class _SecretRule:
    """Internal regex definition for a secret pattern."""

    kind: str
    pattern: re.Pattern[str]
    group: int = 0
    check_placeholder: bool = False


_SECRET_RULES: tuple[_SecretRule, ...] = (
    # PEM private keys (full block or truncated header + body)
    _SecretRule(
        kind="PEM_PRIVATE_KEY",
        pattern=re.compile(
            r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z0-9 ]*PRIVATE KEY-----"
        ),
    ),
    _SecretRule(
        kind="PEM_PRIVATE_KEY",
        pattern=re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[A-Za-z0-9+/=\s]{16,}"),
    ),
    # Anthropic / OpenAI / Stripe keys (ordered most-specific first)
    _SecretRule(
        kind="ANTHROPIC_KEY",
        pattern=re.compile(r"\bsk-ant-[A-Za-z0-9_-]{16,}\b"),
    ),
    _SecretRule(
        kind="OPENAI_KEY",
        pattern=re.compile(r"\bsk-(?:proj|svcacct|admin)-[A-Za-z0-9_-]{16,}\b"),
    ),
    _SecretRule(
        kind="STRIPE_KEY",
        pattern=re.compile(r"\b(?:sk|rk|pk)_(?:live|test)_[A-Za-z0-9]{16,}\b"),
    ),
    _SecretRule(
        kind="OPENAI_KEY",
        pattern=re.compile(r"\bsk-[A-Za-z0-9_-]{20,}\b"),
    ),
    # GitHub tokens
    _SecretRule(
        kind="GITHUB_TOKEN",
        pattern=re.compile(r"\bgithub_pat_[A-Za-z0-9_]{20,}\b"),
    ),
    _SecretRule(
        kind="GITHUB_TOKEN",
        pattern=re.compile(r"\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{20,}\b"),
    ),
    # AWS access key IDs
    _SecretRule(
        kind="AWS_ACCESS_KEY",
        pattern=re.compile(r"\b(?:AKIA|ASIA|ABIA|ACCA)[0-9A-Z]{16}\b"),
    ),
    # Google API keys
    _SecretRule(
        kind="GOOGLE_API_KEY",
        pattern=re.compile(r"\bAIza[0-9A-Za-z_-]{30,}\b"),
    ),
    # Slack tokens
    _SecretRule(
        kind="SLACK_TOKEN",
        pattern=re.compile(r"\bxox[baprs]-[0-9A-Za-z-]{10,}\b"),
    ),
    _SecretRule(
        kind="SLACK_TOKEN",
        pattern=re.compile(r"\bxapp-[0-9A-Za-z-]{10,}\b"),
    ),
    # Other common developer platform tokens
    _SecretRule(
        kind="HUGGINGFACE_TOKEN",
        pattern=re.compile(r"\bhf_[A-Za-z0-9]{20,}\b"),
    ),
    _SecretRule(
        kind="NPM_TOKEN",
        pattern=re.compile(r"\bnpm_[A-Za-z0-9]{20,}\b"),
    ),
    _SecretRule(
        kind="PYPI_TOKEN",
        pattern=re.compile(r"\bpypi-[A-Za-z0-9_-]{20,}\b"),
    ),
    _SecretRule(
        kind="SENDGRID_KEY",
        pattern=re.compile(r"\bSG\.[A-Za-z0-9_-]{16,}\.[A-Za-z0-9_-]{16,}\b"),
    ),
    # JSON Web Tokens
    _SecretRule(
        kind="JWT",
        pattern=re.compile(r"\beyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b"),
    ),
    # Authorization Bearer / Basic credentials
    _SecretRule(
        kind="BEARER_TOKEN",
        pattern=re.compile(r"(?i)\bBearer\s+([A-Za-z0-9._~+/=-]{12,})"),
        group=1,
        check_placeholder=True,
    ),
    _SecretRule(
        kind="BASIC_AUTH",
        pattern=re.compile(r"(?i)\bAuthorization\s*:\s*Basic\s+([A-Za-z0-9+/=]{12,})"),
        group=1,
        check_placeholder=True,
    ),
    # Embedded credentials in URLs: https://user:pass@host, postgres://user:pass@host, etc.
    _SecretRule(
        kind="URL_CREDENTIAL",
        pattern=re.compile(
            r"(?i)\b(?:https?|wss?|ftp|ftps|postgres(?:ql)?|mysql|mariadb|"
            r"mongodb(?:\+srv)?|redis|rediss|amqp|amqps|mssql|smtp|smtps)"
            r"://[^:/\s@]*:([^@/\s]+)@"
        ),
        group=1,
        check_placeholder=True,
    ),
    # Generic secret assignments: password="...", api_key=..., "secret": "..."
    _SecretRule(
        kind="SECRET_ASSIGNMENT",
        pattern=re.compile(
            r"""(?i)\b[A-Za-z0-9_.-]{0,40}"""
            r"""(?:password|passwd|secret|token|api[_-]?key|apikey|"""
            r"""access[_-]?key|private[_-]?key|client[_-]?secret|auth[_-]?token)"""
            r"""["']?\s*[:=]\s*(["']?)([^\s"',;}\]]{8,})\1"""
        ),
        group=2,
        check_placeholder=True,
    ),
)


def is_placeholder_value(value: str) -> bool:
    """Return True if ``value`` looks like an env-var reference or harmless placeholder."""
    stripped = value.strip()
    if not stripped:
        return True
    if _REDACTED_MARKER_RE.match(stripped):
        return True
    return bool(_PLACEHOLDER_RE.match(stripped))


def is_secret_key_name(key: str) -> bool:
    """Return True if a dict/env key name indicates a secret credential."""
    return bool(SECRET_KEY_NAME_RE.search(key))


def detect_secrets(text: str) -> list[SecretMatch]:
    """Detect all non-overlapping secret spans in ``text``.

    Returns ``SecretMatch`` entries sorted by start offset. Raw secret strings
    are never stored in the returned objects.
    """
    if not text:
        return []

    # Collect already-redacted marker spans so redaction is strictly idempotent.
    redacted_spans: list[tuple[int, int]] = [
        (m.start(), m.end()) for m in _REDACTED_SPAN_RE.finditer(text)
    ]

    raw_matches: list[SecretMatch] = []
    for rule in _SECRET_RULES:
        for m in rule.pattern.finditer(text):
            start, end = m.span(rule.group)
            if start < 0 or end <= start:
                continue
            if any(start < r_end and end > r_start for r_start, r_end in redacted_spans):
                continue
            matched_value = text[start:end]
            if _REDACTED_MARKER_RE.match(matched_value):
                continue
            if rule.check_placeholder and is_placeholder_value(matched_value):
                continue
            raw_matches.append(
                SecretMatch(
                    kind=rule.kind,
                    start=start,
                    end=end,
                    redacted_label=f"[REDACTED:{rule.kind}]",
                )
            )

    if not raw_matches:
        return []

    # Sort by start ascending, then longest span first so specific/longer matches win.
    raw_matches.sort(key=lambda item: (item.start, -(item.end - item.start)))

    deduped: list[SecretMatch] = []
    last_end = -1
    for match in raw_matches:
        if match.start < last_end:
            continue
        deduped.append(match)
        last_end = match.end
    return deduped


def contains_secret(text: str) -> bool:
    """Return True if ``text`` contains any detectable secret."""
    return bool(detect_secrets(text))


def redact_text(text: str) -> str:
    """Replace all detected secrets in ``text`` with deterministic ``[REDACTED:<KIND>]`` tokens."""
    if not text:
        return text

    matches = detect_secrets(text)
    if not matches:
        return text

    parts: list[str] = []
    cursor = 0
    for match in matches:
        parts.append(text[cursor : match.start])
        parts.append(match.redacted_label)
        cursor = match.end
    parts.append(text[cursor:])
    return "".join(parts)


def redact_value(value: Any, *, key_hint: str | None = None) -> Any:
    """Recursively redact secrets from arbitrary nested Python data structures."""
    if isinstance(value, str):
        redacted = redact_text(value)
        if (
            key_hint is not None
            and is_secret_key_name(key_hint)
            and redacted == value
            and not is_placeholder_value(value)
            and len(value.strip()) >= 6
        ):
            return "[REDACTED:SECRET]"
        return redacted

    if isinstance(value, dict):
        return {
            (redact_text(k) if isinstance(k, str) else k): redact_value(
                v, key_hint=k if isinstance(k, str) else None
            )
            for k, v in value.items()
        }

    if isinstance(value, list):
        return [redact_value(item) for item in value]

    if isinstance(value, tuple):
        return tuple(redact_value(item) for item in value)

    return value


def redact_finding(finding: Finding) -> Finding:
    """Return a copy of ``finding`` with all text and metadata fields redacted."""
    redacted_location = finding.location.model_copy(
        update={
            "target_name": redact_text(finding.location.target_name),
            "field": redact_text(finding.location.field),
            "file_path": (
                redact_text(finding.location.file_path)
                if finding.location.file_path is not None
                else None
            ),
        }
    )
    redacted_metadata = redact_value(finding.metadata)
    return finding.model_copy(
        update={
            "title": redact_text(finding.title),
            "message": redact_text(finding.message),
            "evidence": redact_text(finding.evidence),
            "remediation": redact_text(finding.remediation),
            "location": redacted_location,
            "metadata": redacted_metadata if isinstance(redacted_metadata, dict) else {},
        }
    )


def redact_fuzz_result(fuzz_result: FuzzCaseResult) -> FuzzCaseResult:
    """Return a copy of ``fuzz_result`` with arguments, errors, previews, and findings redacted."""
    redacted_args = redact_value(fuzz_result.arguments)
    return fuzz_result.model_copy(
        update={
            "arguments": redacted_args if isinstance(redacted_args, dict) else {},
            "error_message": redact_text(fuzz_result.error_message),
            "response_preview": redact_text(fuzz_result.response_preview),
            "findings": [redact_finding(f) for f in fuzz_result.findings],
        }
    )


def redact_diff_result(diff_result: DiffResult) -> DiffResult:
    """Return a copy of ``diff_result`` with target, changes, and findings redacted."""
    redacted_changes = [
        change.model_copy(update={"details": redact_text(change.details)})
        for change in diff_result.changes
    ]
    return diff_result.model_copy(
        update={
            "target": redact_text(diff_result.target),
            "changes": redacted_changes,
            "findings": [redact_finding(f) for f in diff_result.findings],
        }
    )


def redact_snapshot(snapshot: ServerSnapshot) -> ServerSnapshot:
    """Return a copy of ``snapshot`` with all metadata, schemas, resources, and prompts redacted."""
    redacted_info = snapshot.server_info.model_copy(
        update={
            "name": redact_text(snapshot.server_info.name),
            "version": redact_text(snapshot.server_info.version),
            "protocol_version": redact_text(snapshot.server_info.protocol_version),
        }
    )

    cap_tools = redact_value(snapshot.capabilities.tools)
    cap_resources = redact_value(snapshot.capabilities.resources)
    cap_prompts = redact_value(snapshot.capabilities.prompts)
    cap_logging = redact_value(snapshot.capabilities.logging)
    cap_completions = redact_value(snapshot.capabilities.completions)
    cap_experimental = redact_value(snapshot.capabilities.experimental)
    redacted_caps = snapshot.capabilities.model_copy(
        update={
            "tools": cap_tools if isinstance(cap_tools, dict) else None,
            "resources": cap_resources if isinstance(cap_resources, dict) else None,
            "prompts": cap_prompts if isinstance(cap_prompts, dict) else None,
            "logging": cap_logging if isinstance(cap_logging, dict) else None,
            "completions": cap_completions if isinstance(cap_completions, dict) else None,
            "experimental": cap_experimental if isinstance(cap_experimental, dict) else {},
        }
    )

    redacted_tools = []
    for tool in snapshot.tools:
        redacted_schema = redact_value(tool.input_schema)
        redacted_raw = redact_value(tool.raw)
        redacted_annotations = (
            tool.annotations.model_copy(
                update={
                    "title": (
                        redact_text(tool.annotations.title)
                        if tool.annotations.title is not None
                        else None
                    )
                }
            )
            if tool.annotations is not None
            else None
        )
        redacted_tools.append(
            tool.model_copy(
                update={
                    "name": redact_text(tool.name),
                    "description": redact_text(tool.description),
                    "input_schema": redacted_schema if isinstance(redacted_schema, dict) else {},
                    "annotations": redacted_annotations,
                    "raw": redacted_raw if isinstance(redacted_raw, dict) else {},
                }
            )
        )

    redacted_resources = [
        res.model_copy(
            update={
                "uri": redact_text(res.uri),
                "name": redact_text(res.name),
                "description": redact_text(res.description),
            }
        )
        for res in snapshot.resources
    ]

    redacted_prompts = [
        prompt.model_copy(
            update={
                "name": redact_text(prompt.name),
                "description": redact_text(prompt.description),
                "arguments": [
                    arg.model_copy(
                        update={
                            "name": redact_text(arg.name),
                            "description": redact_text(arg.description),
                        }
                    )
                    for arg in prompt.arguments
                ],
            }
        )
        for prompt in snapshot.prompts
    ]

    return snapshot.model_copy(
        update={
            "target": redact_text(snapshot.target),
            "server_info": redacted_info,
            "capabilities": redacted_caps,
            "instructions": redact_text(snapshot.instructions),
            "tools": redacted_tools,
            "resources": redacted_resources,
            "prompts": redacted_prompts,
        }
    )


def redact_scan_result(result: ScanResult) -> ScanResult:
    """Return a copy of ``result`` with snapshot, findings, fuzz, diff, and target redacted."""
    return result.model_copy(
        update={
            "target": redact_text(result.target),
            "snapshot": (redact_snapshot(result.snapshot) if result.snapshot is not None else None),
            "findings": [redact_finding(f) for f in result.findings],
            "fuzz_results": [redact_fuzz_result(r) for r in result.fuzz_results],
            "diff_result": (
                redact_diff_result(result.diff_result) if result.diff_result is not None else None
            ),
        }
    )


class Redactor:
    """Object-oriented facade over the module-level redaction helpers."""

    def detect(self, text: str) -> list[SecretMatch]:
        """Detect secret spans in ``text``."""
        return detect_secrets(text)

    def contains_secret(self, text: str) -> bool:
        """Return True if ``text`` contains a secret."""
        return contains_secret(text)

    def redact_text(self, text: str) -> str:
        """Redact secrets from ``text``."""
        return redact_text(text)

    def redact_value(self, value: Any, *, key_hint: str | None = None) -> Any:
        """Recursively redact secrets from nested values."""
        return redact_value(value, key_hint=key_hint)

    def redact_finding(self, finding: Finding) -> Finding:
        """Redact all fields of a ``Finding``."""
        return redact_finding(finding)

    def redact_fuzz_result(self, fuzz_result: FuzzCaseResult) -> FuzzCaseResult:
        """Redact all fields of a ``FuzzCaseResult``."""
        return redact_fuzz_result(fuzz_result)

    def redact_snapshot(self, snapshot: ServerSnapshot) -> ServerSnapshot:
        """Redact all fields of a ``ServerSnapshot``."""
        return redact_snapshot(snapshot)

    def redact_scan_result(self, result: ScanResult) -> ScanResult:
        """Redact all fields of a ``ScanResult``."""
        return redact_scan_result(result)
