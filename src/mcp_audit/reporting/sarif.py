"""SARIF 2.1.0 reporter for GitHub Code Scanning and security platforms."""

from __future__ import annotations

import hashlib
import json
import re
from pathlib import Path
from typing import Any

from mcp_audit.models import Finding, ScanResult, Severity
from mcp_audit.reporting._sanitize import sanitize_result
from mcp_audit.rules.base import CATALOG_BY_ID

SARIF_SCHEMA_URI = "https://json.schemastore.org/sarif-2.1.0.json"
SARIF_VERSION = "2.1.0"
TOOL_NAME = "mcp-audit"
TOOL_INFO_URI = "https://github.com/azidovex/mcp-audit"

_SEVERITY_TO_SARIF_LEVEL: dict[Severity, str] = {
    Severity.CRITICAL: "error",
    Severity.HIGH: "error",
    Severity.MEDIUM: "warning",
    Severity.LOW: "note",
    Severity.INFO: "note",
}

_SEVERITY_TO_SECURITY_SCORE: dict[Severity, str] = {
    Severity.CRITICAL: "9.5",
    Severity.HIGH: "8.0",
    Severity.MEDIUM: "5.5",
    Severity.LOW: "3.0",
    Severity.INFO: "1.0",
}

_NON_URI_CHARS = re.compile(r"[^A-Za-z0-9._/@:-]+")


def _rule_name_from_id(rule_id: str) -> str:
    """Convert ``MCP-001`` into a SARIF-friendly PascalCase identifier."""
    return rule_id.replace("-", "")


def _artifact_uri(finding: Finding, fallback_target: str) -> str:
    """Derive a valid relative POSIX artifact URI (no leading '/') for SARIF 2.1.0."""
    if finding.location.file_path:
        raw_path = finding.location.file_path
        path_obj = Path(raw_path)
        if path_obj.is_absolute():
            try:
                rel = path_obj.resolve().relative_to(Path.cwd().resolve()).as_posix()
                if rel:
                    return rel
            except ValueError:
                pass
            normalized = path_obj.as_posix().lstrip("/")
            # Strip Windows drive letters like "C:/..." if present
            if len(normalized) >= 2 and normalized[1] == ":":
                normalized = normalized[2:].lstrip("/")
            if normalized:
                return normalized
        else:
            normalized = raw_path.replace("\\", "/").lstrip("/")
            if normalized:
                return normalized
    parts = [finding.location.target_type or "server"]
    if finding.location.target_name:
        parts.append(finding.location.target_name)
    if finding.location.field:
        parts.append(finding.location.field)
    raw_uri = "/".join(parts)
    cleaned = _NON_URI_CHARS.sub("_", raw_uri).strip("/")
    if cleaned:
        return f"mcp-server/{cleaned}"
    fallback = _NON_URI_CHARS.sub("_", fallback_target).strip("/") or "server"
    return f"mcp-server/{fallback}"


def _fingerprint(finding: Finding, target: str) -> str:
    """Compute a deterministic SHA-256 fingerprint for deduplication across CI runs."""
    loc = finding.location
    canonical = "|".join(
        [
            finding.rule_id,
            target,
            loc.target_type,
            loc.target_name,
            loc.field,
            loc.file_path or "",
            str(loc.line or ""),
            finding.title,
        ]
    )
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def _build_rule_descriptor(finding: Finding) -> dict[str, Any]:
    """Build a SARIF 2.1.0 ``reportingDescriptor`` entry from canonical rule metadata."""
    meta = CATALOG_BY_ID.get(finding.rule_id)
    short_desc = meta.title if meta is not None else finding.title
    full_desc = meta.description if meta is not None else finding.title
    default_severity = meta.default_severity if meta is not None else finding.severity
    category = meta.category if meta is not None else finding.category
    cwe = (meta.cwe if meta is not None else None) or finding.cwe

    help_text = (
        finding.remediation
        if finding.remediation
        else f"Review and remediate finding {finding.rule_id} ({short_desc})."
    )
    tags = ["security", "mcp", category.value]
    if cwe:
        tags.append(cwe)

    descriptor: dict[str, Any] = {
        "id": finding.rule_id,
        "name": _rule_name_from_id(finding.rule_id),
        "shortDescription": {"text": short_desc},
        "fullDescription": {"text": full_desc},
        "helpUri": f"{TOOL_INFO_URI}#rules",
        "help": {
            "text": help_text,
            "markdown": f"**{finding.rule_id}: {short_desc}**\n\n{help_text}",
        },
        "defaultConfiguration": {
            "level": _SEVERITY_TO_SARIF_LEVEL[default_severity],
        },
        "properties": {
            "tags": tags,
            "precision": "high",
            "problem.severity": _SEVERITY_TO_SARIF_LEVEL[default_severity],
            "security-severity": _SEVERITY_TO_SECURITY_SCORE[default_severity],
        },
    }
    return descriptor


def _build_result_entry(
    finding: Finding,
    rule_index: int,
    target: str,
) -> dict[str, Any]:
    """Build a SARIF 2.1.0 ``result`` object from a sanitized ``Finding``."""
    loc = finding.location
    uri = _artifact_uri(finding, target)
    physical_location: dict[str, Any] = {
        "artifactLocation": {"uri": uri},
    }
    if loc.line is not None and loc.line >= 1:
        physical_location["region"] = {"startLine": loc.line}

    fqn_parts = [p for p in (loc.target_type, loc.target_name, loc.field) if p]
    logical_location: dict[str, Any] = {
        "name": loc.target_name or loc.target_type or "server",
        "kind": loc.target_type or "server",
        "fullyQualifiedName": ":".join(fqn_parts) if fqn_parts else "server",
    }

    message_parts = [finding.message]
    if finding.evidence:
        message_parts.append(f"Evidence: {finding.evidence}")
    if finding.remediation:
        message_parts.append(f"Remediation: {finding.remediation}")

    fp = _fingerprint(finding, target)
    properties: dict[str, Any] = {
        "severity": finding.severity.value,
        "category": finding.category.value,
    }
    if finding.evidence:
        properties["evidence"] = finding.evidence
    if finding.cwe:
        properties["cwe"] = finding.cwe

    return {
        "ruleId": finding.rule_id,
        "ruleIndex": rule_index,
        "level": _SEVERITY_TO_SARIF_LEVEL[finding.severity],
        "message": {"text": " | ".join(message_parts)},
        "locations": [
            {
                "physicalLocation": physical_location,
                "logicalLocations": [logical_location],
            }
        ],
        "fingerprints": {
            "mcp-audit/v1": fp,
        },
        "partialFingerprints": {
            "primaryLocationLineHash": fp[:32],
        },
        "properties": properties,
    }


def build_sarif_dict(result: ScanResult) -> dict[str, Any]:
    """Build a SARIF 2.1.0 dictionary from a ``ScanResult``."""
    safe = sanitize_result(result)
    rules: list[dict[str, Any]] = []
    rule_index_by_id: dict[str, int] = {}
    sarif_results: list[dict[str, Any]] = []

    for finding in safe.findings:
        if finding.rule_id not in rule_index_by_id:
            rule_index_by_id[finding.rule_id] = len(rules)
            rules.append(_build_rule_descriptor(finding))
        sarif_results.append(
            _build_result_entry(
                finding=finding,
                rule_index=rule_index_by_id[finding.rule_id],
                target=safe.target,
            )
        )

    return {
        "$schema": SARIF_SCHEMA_URI,
        "version": SARIF_VERSION,
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": TOOL_NAME,
                        "version": safe.mcp_audit_version,
                        "semanticVersion": safe.mcp_audit_version,
                        "informationUri": TOOL_INFO_URI,
                        "rules": rules,
                    }
                },
                "results": sarif_results,
            }
        ],
    }


def render_sarif(result: ScanResult) -> str:
    """Render a ``ScanResult`` as valid, pretty-printed SARIF 2.1.0 JSON."""
    sarif_doc = build_sarif_dict(result)
    return json.dumps(sarif_doc, indent=2, ensure_ascii=False) + "\n"
