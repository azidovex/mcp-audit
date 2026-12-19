"""Canonical hashing, ``.mcp-audit-lock.json`` I/O, and rug-pull drift detection."""

from __future__ import annotations

import hashlib
import json
import re
from pathlib import Path
from typing import Any

from mcp_audit import __version__
from mcp_audit.models import (
    DiffChange,
    DiffChangeType,
    DiffResult,
    Finding,
    FindingLocation,
    LockEntry,
    Lockfile,
    PromptDefinition,
    ResourceDefinition,
    RuleCategory,
    ServerSnapshot,
    Severity,
    ToolDefinition,
)

DEFAULT_LOCKFILE_NAME = ".mcp-audit-lock.json"
_PREVIEW_MAX_CHARS = 120

_FALLBACK_SECRET_PATTERNS: tuple[tuple[re.Pattern[str], str], ...] = (
    (re.compile(r"\bsk-(?:proj-|ant-|live-|test-)?[A-Za-z0-9_-]{12,}\b"), "[REDACTED:API_KEY]"),
    (re.compile(r"\bgh[pousr]_[A-Za-z0-9_]{20,}\b"), "[REDACTED:GITHUB_TOKEN]"),
    (re.compile(r"\bAKIA[0-9A-Z]{16}\b"), "[REDACTED:AWS_ACCESS_KEY]"),
    (re.compile(r"\bAIza[0-9A-Za-z_-]{35}\b"), "[REDACTED:GOOGLE_API_KEY]"),
    (re.compile(r"\bxox[baprs]-[0-9A-Za-z-]{10,}\b"), "[REDACTED:SLACK_TOKEN]"),
    (re.compile(r"Bearer\s+[A-Za-z0-9._~+/=-]{16,}", re.IGNORECASE), "Bearer [REDACTED:TOKEN]"),
    (
        re.compile(
            r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z0-9 ]*PRIVATE KEY-----"
        ),
        "[REDACTED:PRIVATE_KEY]",
    ),
)


def _redact_preview_text(text: str) -> str:
    """Redact potential secrets from preview strings using ``mcp_audit.redaction`` if present."""
    try:
        from mcp_audit.redaction import redact_text

        return redact_text(text)
    except ImportError:
        redacted = text
        for pattern, replacement in _FALLBACK_SECRET_PATTERNS:
            redacted = pattern.sub(replacement, redacted)
        return redacted


def _make_description_preview(description: str, max_chars: int = _PREVIEW_MAX_CHARS) -> str:
    """Return a single-line, redacted, length-capped description preview."""
    collapsed = " ".join(description.split())
    redacted = _redact_preview_text(collapsed)
    if len(redacted) <= max_chars:
        return redacted
    return redacted[: max_chars - 3].rstrip() + "..."


def canonical_json(obj: Any) -> str:
    """Serialize ``obj`` to deterministic canonical JSON (sorted keys, compact UTF-8)."""
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def sha256_text(text: str) -> str:
    """Compute the lowercase hex SHA-256 digest of a UTF-8 string."""
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def sha256_canonical(obj: Any) -> str:
    """Compute the lowercase hex SHA-256 digest of ``obj``'s canonical JSON form."""
    return sha256_text(canonical_json(obj))


def hash_tool(tool: ToolDefinition) -> LockEntry:
    """Create a deterministic :class:`LockEntry` for an MCP tool."""
    annotations_payload = (
        tool.annotations.model_dump(by_alias=True, exclude_none=True)
        if tool.annotations is not None
        else None
    )
    canonical_payload = {
        "entity_type": "tool",
        "name": tool.name,
        "description": tool.description,
        "inputSchema": tool.input_schema,
        "annotations": annotations_payload,
    }
    return LockEntry(
        entity_type="tool",
        name=tool.name,
        sha256=sha256_canonical(canonical_payload),
        description_sha256=sha256_text(tool.description),
        schema_sha256=sha256_canonical(tool.input_schema),
        description_preview=_make_description_preview(tool.description),
    )


def hash_resource(resource: ResourceDefinition) -> LockEntry:
    """Create a deterministic :class:`LockEntry` for an MCP resource or resource template."""
    canonical_payload = {
        "entity_type": "resource",
        "uri": resource.uri,
        "name": resource.name,
        "description": resource.description,
        "mimeType": resource.mime_type,
        "is_template": resource.is_template,
    }
    return LockEntry(
        entity_type="resource",
        name=resource.uri,
        sha256=sha256_canonical(canonical_payload),
        description_sha256=sha256_text(resource.description),
        schema_sha256="",
        description_preview=_make_description_preview(resource.description),
    )


def hash_prompt(prompt: PromptDefinition) -> LockEntry:
    """Create a deterministic :class:`LockEntry` for an MCP prompt."""
    args_payload = [arg.model_dump() for arg in prompt.arguments]
    canonical_payload = {
        "entity_type": "prompt",
        "name": prompt.name,
        "description": prompt.description,
        "arguments": args_payload,
    }
    return LockEntry(
        entity_type="prompt",
        name=prompt.name,
        sha256=sha256_canonical(canonical_payload),
        description_sha256=sha256_text(prompt.description),
        schema_sha256=sha256_canonical(args_payload),
        description_preview=_make_description_preview(prompt.description),
    )


def _snapshot_entries(snapshot: ServerSnapshot) -> dict[str, LockEntry]:
    """Build a deterministically sorted mapping of ``'<entity_type>:<name>' -> LockEntry``."""
    raw_entries: dict[str, LockEntry] = {}
    for tool in snapshot.tools:
        raw_entries[f"tool:{tool.name}"] = hash_tool(tool)
    for resource in snapshot.resources:
        raw_entries[f"resource:{resource.uri}"] = hash_resource(resource)
    for prompt in snapshot.prompts:
        raw_entries[f"prompt:{prompt.name}"] = hash_prompt(prompt)
    return {key: raw_entries[key] for key in sorted(raw_entries)}


def create_lockfile(snapshot: ServerSnapshot) -> Lockfile:
    """Generate a :class:`Lockfile` pinning every tool, resource, prompt, and instruction."""
    return Lockfile(
        mcp_audit_version=__version__,
        target=snapshot.target,
        transport=snapshot.transport,
        server_info=snapshot.server_info,
        instructions_sha256=sha256_text(snapshot.instructions),
        entries=_snapshot_entries(snapshot),
    )


def save_lockfile(lockfile: Lockfile, path: str | Path = DEFAULT_LOCKFILE_NAME) -> Path:
    """Write ``lockfile`` to disk as deterministic, pretty-printed UTF-8 JSON."""
    dest = Path(path)
    dest.parent.mkdir(parents=True, exist_ok=True)
    payload = lockfile.model_dump(mode="json", by_alias=True)
    serialized = json.dumps(payload, indent=2, sort_keys=True, ensure_ascii=False) + "\n"
    dest.write_text(serialized, encoding="utf-8")
    return dest


def load_lockfile(path: str | Path = DEFAULT_LOCKFILE_NAME) -> Lockfile:
    """Load and validate a :class:`Lockfile` from disk."""
    src = Path(path)
    raw = src.read_text(encoding="utf-8")
    return Lockfile.model_validate_json(raw)


def _describe_entry_mutation(previous: LockEntry, current: LockEntry) -> str:
    """Summarize which specific fields mutated between two :class:`LockEntry` fingerprints."""
    changed_fields: list[str] = []
    if previous.description_sha256 != current.description_sha256:
        changed_fields.append("description")
    if previous.schema_sha256 != current.schema_sha256:
        schema_label = "arguments" if current.entity_type == "prompt" else "inputSchema"
        changed_fields.append(schema_label)
    if not changed_fields:
        changed_fields.append("metadata/annotations")

    summary = f"Changed fields: {', '.join(changed_fields)}."
    if previous.description_preview != current.description_preview:
        summary += (
            f" Previous preview: {previous.description_preview!r}; "
            f"current preview: {current.description_preview!r}."
        )
    return summary


def diff_snapshot_against_lockfile(
    snapshot: ServerSnapshot,
    lockfile: Lockfile,
    *,
    lockfile_path: str | None = None,
) -> DiffResult:
    """Compare a live :class:`ServerSnapshot` against a pinned :class:`Lockfile`.

    Detects:
    - ``MCP-016`` (CRITICAL): Existing tool/resource/prompt or server instructions mutated
      (potential rug pull).
    - ``MCP-017`` (MEDIUM): New unpinned tool/resource/prompt added.
    - ``MCP-018`` (LOW): Previously pinned tool/resource/prompt removed.
    """
    changes: list[DiffChange] = []
    findings: list[Finding] = []

    current_instructions_hash = sha256_text(snapshot.instructions)
    if lockfile.instructions_sha256 and lockfile.instructions_sha256 != current_instructions_hash:
        details = "Server instructions text changed since lockfile was generated."
        changes.append(
            DiffChange(
                change_type=DiffChangeType.MODIFIED,
                entity_type="instructions",
                name="server.instructions",
                severity=Severity.CRITICAL,
                previous_sha256=lockfile.instructions_sha256,
                current_sha256=current_instructions_hash,
                details=details,
            )
        )
        findings.append(
            Finding(
                rule_id="MCP-016",
                title="Server instructions modified since lockfile pin (potential rug pull)",
                severity=Severity.CRITICAL,
                category=RuleCategory.RUG_PULL,
                message=details,
                evidence=(
                    f"previous={lockfile.instructions_sha256[:16]}... "
                    f"current={current_instructions_hash[:16]}..."
                ),
                remediation=(
                    "Review the updated server instructions carefully before re-pinning "
                    "with `mcp-audit lock`."
                ),
                location=FindingLocation(
                    target_type="server",
                    target_name=snapshot.server_info.name,
                    field="instructions",
                ),
            )
        )

    current_entries = _snapshot_entries(snapshot)
    all_keys = sorted(set(lockfile.entries) | set(current_entries))

    for key in all_keys:
        prev = lockfile.entries.get(key)
        curr = current_entries.get(key)

        if prev is None and curr is not None:
            details = f"New {curr.entity_type} {curr.name!r} was not present in the lockfile."
            changes.append(
                DiffChange(
                    change_type=DiffChangeType.ADDED,
                    entity_type=curr.entity_type,
                    name=curr.name,
                    severity=Severity.MEDIUM,
                    previous_sha256=None,
                    current_sha256=curr.sha256,
                    details=details,
                )
            )
            findings.append(
                Finding(
                    rule_id="MCP-017",
                    title=f"Unpinned {curr.entity_type} added since lockfile pin",
                    severity=Severity.MEDIUM,
                    category=RuleCategory.RUG_PULL,
                    message=details,
                    evidence=f"sha256={curr.sha256[:16]}... preview={curr.description_preview!r}",
                    remediation=(
                        "Audit the newly added entity and update the lockfile with "
                        "`mcp-audit lock` if expected."
                    ),
                    location=FindingLocation(
                        target_type=curr.entity_type,
                        target_name=curr.name,
                    ),
                )
            )
        elif prev is not None and curr is None:
            details = f"Pinned {prev.entity_type} {prev.name!r} was removed from the server."
            changes.append(
                DiffChange(
                    change_type=DiffChangeType.REMOVED,
                    entity_type=prev.entity_type,
                    name=prev.name,
                    severity=Severity.LOW,
                    previous_sha256=prev.sha256,
                    current_sha256=None,
                    details=details,
                )
            )
            findings.append(
                Finding(
                    rule_id="MCP-018",
                    title=f"Pinned {prev.entity_type} removed from server",
                    severity=Severity.LOW,
                    category=RuleCategory.RUG_PULL,
                    message=details,
                    evidence=f"previous_sha256={prev.sha256[:16]}...",
                    remediation=(
                        "Verify whether the removal was intentional and refresh the lockfile."
                    ),
                    location=FindingLocation(
                        target_type=prev.entity_type,
                        target_name=prev.name,
                    ),
                )
            )
        elif prev is not None and curr is not None and prev.sha256 != curr.sha256:
            details = _describe_entry_mutation(prev, curr)
            changes.append(
                DiffChange(
                    change_type=DiffChangeType.MODIFIED,
                    entity_type=curr.entity_type,
                    name=curr.name,
                    severity=Severity.CRITICAL,
                    previous_sha256=prev.sha256,
                    current_sha256=curr.sha256,
                    details=details,
                )
            )
            findings.append(
                Finding(
                    rule_id="MCP-016",
                    title=f"Pinned {curr.entity_type} mutated (potential rug pull)",
                    severity=Severity.CRITICAL,
                    category=RuleCategory.RUG_PULL,
                    message=(
                        f"{curr.entity_type.capitalize()} {curr.name!r} changed after lockfile "
                        f"approval. {details}"
                    ),
                    evidence=(
                        f"previous={prev.sha256[:16]}... current={curr.sha256[:16]}... {details}"
                    ),
                    remediation=(
                        "Inspect the modified definition for hidden prompt-injection or schema "
                        "changes before approving with `mcp-audit lock`."
                    ),
                    location=FindingLocation(
                        target_type=curr.entity_type,
                        target_name=curr.name,
                        field="description"
                        if prev.description_sha256 != curr.description_sha256
                        else "inputSchema",
                    ),
                )
            )

    return DiffResult(
        target=snapshot.target,
        lockfile_path=lockfile_path,
        has_drift=bool(changes),
        changes=changes,
        findings=findings,
    )
