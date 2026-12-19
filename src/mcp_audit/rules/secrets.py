"""Secret detection rule (MCP-008) for server, tool, resource, and prompt metadata."""

from __future__ import annotations

from typing import Any

from mcp_audit.models import (
    Finding,
    FindingLocation,
    RuleCategory,
    ScanConfig,
    ServerSnapshot,
    Severity,
)
from mcp_audit.redaction import (
    detect_secrets,
    is_placeholder_value,
    is_secret_key_name,
    redact_text,
)
from mcp_audit.rules.base import snippet_around


def scan_text_for_secret_findings(
    text: str,
    *,
    location: FindingLocation,
    rule_id: str = "MCP-008",
    category: RuleCategory = RuleCategory.SECRETS,
    title: str = "Hardcoded secret detected in metadata",
    remediation: str = (
        "Remove hardcoded secrets from MCP metadata, schemas, and responses. "
        "Rotate any exposed credentials immediately and load secrets from a secure secret manager."
    ),
) -> list[Finding]:
    """Scan ``text`` for secrets and return findings with strictly redacted evidence."""
    matches = detect_secrets(text)
    if not matches:
        return []

    findings: list[Finding] = []
    seen_kinds: set[str] = set()
    for match in matches:
        if match.kind in seen_kinds:
            continue
        seen_kinds.add(match.kind)
        raw_snippet = snippet_around(text, match.start, match.end, radius=32)
        safe_evidence = redact_text(raw_snippet)
        findings.append(
            Finding(
                rule_id=rule_id,
                title=title,
                severity=Severity.CRITICAL,
                category=category,
                message=(
                    f"Detected hardcoded {match.kind} in "
                    f"{location.target_type} '{location.target_name or 'server'}' "
                    f"({location.field or 'content'})."
                ),
                evidence=safe_evidence,
                remediation=remediation,
                location=location,
                cwe="CWE-798" if rule_id != "MCP-023" else "CWE-200",
                metadata={"secret_kind": match.kind},
            )
        )
    return findings


def _walk_schema_strings(
    obj: Any,
    path: str = "inputSchema",
) -> list[tuple[str, str, str | None]]:
    """Yield ``(field_path, text_value, key_hint)`` tuples for all strings in a JSON schema."""
    results: list[tuple[str, str, str | None]] = []
    if isinstance(obj, dict):
        for k, v in obj.items():
            key_str = str(k)
            child_path = f"{path}.{key_str}"
            if isinstance(v, str):
                results.append((child_path, v, key_str))
            else:
                results.extend(_walk_schema_strings(v, child_path))
    elif isinstance(obj, list):
        for idx, item in enumerate(obj):
            child_path = f"{path}[{idx}]"
            if isinstance(item, str):
                results.append((child_path, item, None))
            else:
                results.extend(_walk_schema_strings(item, child_path))
    return results


class MetadataSecretRule:
    """MCP-008: Detect hardcoded secrets in server instructions, tools, resources, and prompts."""

    rule_id: str = "MCP-008"
    title: str = "Hardcoded Secret in Server Metadata"
    default_severity: Severity = Severity.CRITICAL
    category: RuleCategory = RuleCategory.SECRETS
    description: str = (
        "Detects API keys, private keys, JWTs, bearer tokens, and hardcoded credentials "
        "in server instructions, tool descriptions, schema defaults, resources, and prompts."
    )

    def evaluate(
        self,
        snapshot: ServerSnapshot,
        config: ScanConfig,
    ) -> list[Finding]:
        del config
        findings: list[Finding] = []

        if snapshot.instructions:
            findings.extend(
                scan_text_for_secret_findings(
                    snapshot.instructions,
                    location=FindingLocation(
                        target_type="server",
                        target_name=snapshot.server_info.name,
                        field="instructions",
                    ),
                )
            )

        for tool in snapshot.tools:
            if tool.description:
                findings.extend(
                    scan_text_for_secret_findings(
                        tool.description,
                        location=FindingLocation(
                            target_type="tool",
                            target_name=tool.name,
                            field="description",
                        ),
                    )
                )
            for field_path, text_val, key_hint in _walk_schema_strings(tool.input_schema):
                loc = FindingLocation(
                    target_type="tool",
                    target_name=tool.name,
                    field=field_path,
                )
                matched = scan_text_for_secret_findings(text_val, location=loc)
                if matched:
                    findings.extend(matched)
                elif (
                    key_hint == "default"
                    and _parent_param_is_secret(field_path)
                    and not is_placeholder_value(text_val)
                    and len(text_val.strip()) >= 8
                ):
                    findings.append(
                        Finding(
                            rule_id=self.rule_id,
                            title="Hardcoded default credential in tool schema",
                            severity=Severity.CRITICAL,
                            category=self.category,
                            message=(
                                f"Tool '{tool.name}' defines a non-placeholder default value "
                                f"for secret-like parameter at '{field_path}'."
                            ),
                            evidence=f"{field_path}=[REDACTED:SECRET]",
                            remediation=(
                                "Remove default credential values from JSON Schema definitions "
                                "and require callers to supply credentials securely at runtime."
                            ),
                            location=loc,
                            cwe="CWE-798",
                            metadata={"secret_kind": "SCHEMA_DEFAULT_SECRET"},
                        )
                    )

        for resource in snapshot.resources:
            for field_name, text_val in (
                ("uri", resource.uri),
                ("description", resource.description),
            ):
                if text_val:
                    findings.extend(
                        scan_text_for_secret_findings(
                            text_val,
                            location=FindingLocation(
                                target_type="resource",
                                target_name=resource.name or redact_text(resource.uri),
                                field=field_name,
                            ),
                        )
                    )

        for prompt in snapshot.prompts:
            if prompt.description:
                findings.extend(
                    scan_text_for_secret_findings(
                        prompt.description,
                        location=FindingLocation(
                            target_type="prompt",
                            target_name=prompt.name,
                            field="description",
                        ),
                    )
                )
            for arg in prompt.arguments:
                if arg.description:
                    findings.extend(
                        scan_text_for_secret_findings(
                            arg.description,
                            location=FindingLocation(
                                target_type="prompt",
                                target_name=prompt.name,
                                field=f"arguments.{arg.name}.description",
                            ),
                        )
                    )

        return findings


def _parent_param_is_secret(field_path: str) -> bool:
    """Return True if the schema property owning a ``.default`` looks like a secret name."""
    parts = field_path.split(".")
    if len(parts) < 2:
        return False
    return is_secret_key_name(parts[-2])
