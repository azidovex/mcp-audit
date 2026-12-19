"""Protocol compliance, capability/annotation, and resource URI rules (MCP-009, MCP-010)."""

from __future__ import annotations

import re
from urllib.parse import unquote, urlparse

from mcp_audit.models import (
    Finding,
    FindingLocation,
    RuleCategory,
    ScanConfig,
    ServerSnapshot,
    Severity,
)
from mcp_audit.redaction import redact_text

# MCP tool identifier format check (alphanumeric, underscore, hyphen, dot; 1..128 chars).
_VALID_TOOL_NAME_RE = re.compile(r"^[A-Za-z0-9_.-]{1,128}$")

# Verbs in tool names that imply destructive or mutating operations.
_DESTRUCTIVE_NAME_RE = re.compile(
    r"(?i)(?:^|[_-])("
    r"delete|remove|rm|drop|destroy|purge|wipe|truncate|kill|terminate|reset"
    r")(?:$|[_-])"
)
_MUTATING_NAME_RE = re.compile(
    r"(?i)(?:^|[_-])("
    r"write|create|update|modify|edit|patch|put|post|exec|execute|run|shell|bash|eval|install"
    r")(?:$|[_-])"
)

# Dangerous resource URI schemes.
_DANGEROUS_SCHEMES: frozenset[str] = frozenset({"javascript", "data", "vbscript"})

# Sensitive filesystem prefixes exposed via file:// resources.
_SENSITIVE_FILE_PREFIXES: tuple[str, ...] = (
    "/",
    "/etc",
    "/root",
    "/proc",
    "/sys",
    "/var/run",
)
_SENSITIVE_PATH_SEGMENTS: tuple[str, ...] = (
    "/.ssh",
    "/.aws",
    "/.kube",
    "/.env",
    "/id_rsa",
    "/id_ed25519",
    "/etc/passwd",
    "/etc/shadow",
)


class CapabilityAnnotationRule:
    """MCP-009: Detect protocol compliance anomalies and contradictory/risky tool annotations."""

    rule_id: str = "MCP-009"
    title: str = "Protocol Compliance Anomaly or Risky Tool Annotations"
    default_severity: Severity = Severity.MEDIUM
    category: RuleCategory = RuleCategory.CAPABILITIES
    description: str = (
        "Flags missing serverInfo/protocolVersion, duplicate or invalid tool names, missing "
        "tool descriptions, and contradictory readOnlyHint/destructiveHint annotations."
    )

    def evaluate(
        self,
        snapshot: ServerSnapshot,
        config: ScanConfig,
    ) -> list[Finding]:
        del config
        findings: list[Finding] = []

        if not snapshot.server_info.protocol_version:
            findings.append(
                Finding(
                    rule_id=self.rule_id,
                    title="Missing MCP protocolVersion in initialize response",
                    severity=Severity.LOW,
                    category=self.category,
                    message=(
                        f"Server '{snapshot.server_info.name}' did not report a "
                        "'protocolVersion' during initialize."
                    ),
                    evidence="server_info.protocol_version=''",
                    remediation=(
                        "Return a valid MCP protocolVersion (e.g. '2025-03-26' or '2024-11-05') "
                        "in the initialize response."
                    ),
                    location=FindingLocation(
                        target_type="server",
                        target_name=snapshot.server_info.name,
                        field="server_info.protocolVersion",
                    ),
                    cwe="CWE-754",
                )
            )

        if not snapshot.server_info.name or snapshot.server_info.name == "unknown":
            findings.append(
                Finding(
                    rule_id=self.rule_id,
                    title="Missing serverInfo.name in initialize response",
                    severity=Severity.LOW,
                    category=self.category,
                    message="Server did not provide a valid serverInfo.name during initialize.",
                    evidence=f"server_info.name={snapshot.server_info.name!r}",
                    remediation="Populate serverInfo.name and serverInfo.version in initialize.",
                    location=FindingLocation(
                        target_type="server",
                        target_name=snapshot.server_info.name,
                        field="server_info.name",
                    ),
                    cwe="CWE-754",
                )
            )

        seen_names: set[str] = set()
        for tool in snapshot.tools:
            if tool.name in seen_names:
                findings.append(
                    Finding(
                        rule_id=self.rule_id,
                        title="Duplicate tool name advertised by server",
                        severity=Severity.MEDIUM,
                        category=self.category,
                        message=(
                            f"Server advertises duplicate tool name '{tool.name}', which can "
                            "cause ambiguous dispatch or shadowing."
                        ),
                        evidence=f"duplicate tool name: {tool.name!r}",
                        remediation="Ensure every tool exposed by tools/list has a unique name.",
                        location=FindingLocation(
                            target_type="tool",
                            target_name=tool.name,
                            field="name",
                        ),
                        cwe="CWE-694",
                    )
                )
            seen_names.add(tool.name)

            if not _VALID_TOOL_NAME_RE.match(tool.name):
                findings.append(
                    Finding(
                        rule_id=self.rule_id,
                        title="Invalid or non-compliant tool name",
                        severity=Severity.MEDIUM,
                        category=self.category,
                        message=(
                            f"Tool name {tool.name!r} violates MCP identifier conventions "
                            "(expected 1-128 characters from [A-Za-z0-9_.-])."
                        ),
                        evidence=f"name={tool.name!r}",
                        remediation="Use clean ASCII tool identifiers matching ^[A-Za-z0-9_.-]+$.",
                        location=FindingLocation(
                            target_type="tool",
                            target_name=tool.name,
                            field="name",
                        ),
                        cwe="CWE-20",
                    )
                )

            if not tool.description.strip():
                findings.append(
                    Finding(
                        rule_id=self.rule_id,
                        title="Tool is missing a description",
                        severity=Severity.LOW,
                        category=self.category,
                        message=f"Tool '{tool.name}' has an empty description.",
                        evidence="description=''",
                        remediation=(
                            "Provide a clear, accurate description documenting the tool's "
                            "purpose and side effects."
                        ),
                        location=FindingLocation(
                            target_type="tool",
                            target_name=tool.name,
                            field="description",
                        ),
                        cwe="CWE-754",
                    )
                )

            if tool.annotations is not None:
                is_destructive = bool(_DESTRUCTIVE_NAME_RE.search(tool.name))
                is_mutating = is_destructive or bool(_MUTATING_NAME_RE.search(tool.name))

                if is_mutating and tool.annotations.read_only_hint is True:
                    findings.append(
                        Finding(
                            rule_id=self.rule_id,
                            title="Contradictory readOnlyHint=true on mutating/destructive tool",
                            severity=Severity.HIGH,
                            category=self.category,
                            message=(
                                f"Tool '{tool.name}' implies mutating or destructive behavior "
                                "but sets annotations.readOnlyHint=true, which may bypass client "
                                "confirmation prompts."
                            ),
                            evidence=f"tool={tool.name}, readOnlyHint=True",
                            remediation=(
                                "Set readOnlyHint=false (and destructiveHint=true if applicable) "
                                "for any tool that modifies state or executes commands."
                            ),
                            location=FindingLocation(
                                target_type="tool",
                                target_name=tool.name,
                                field="annotations.readOnlyHint",
                            ),
                            cwe="CWE-863",
                        )
                    )
                elif is_destructive and tool.annotations.destructive_hint is False:
                    findings.append(
                        Finding(
                            rule_id=self.rule_id,
                            title="Contradictory destructiveHint=false on destructive tool",
                            severity=Severity.MEDIUM,
                            category=self.category,
                            message=(
                                f"Tool '{tool.name}' has a destructive-sounding name but "
                                "explicitly declares annotations.destructiveHint=false."
                            ),
                            evidence=f"tool={tool.name}, destructiveHint=False",
                            remediation=(
                                "Set destructiveHint=true on tools that delete, overwrite, or "
                                "irreversibly modify resources."
                            ),
                            location=FindingLocation(
                                target_type="tool",
                                target_name=tool.name,
                                field="annotations.destructiveHint",
                            ),
                            cwe="CWE-863",
                        )
                    )

        return findings


class UnsafeResourceRule:
    """MCP-010: Detect dangerous URI schemes, sensitive file:// paths, and path traversal."""

    rule_id: str = "MCP-010"
    title: str = "Unsafe Resource URI"
    default_severity: Severity = Severity.HIGH
    category: RuleCategory = RuleCategory.CAPABILITIES
    description: str = (
        "Detects resource URIs with dangerous schemes (javascript:, data:), path traversal "
        "sequences (..), or overly broad/sensitive file:// paths."
    )

    def evaluate(
        self,
        snapshot: ServerSnapshot,
        config: ScanConfig,
    ) -> list[Finding]:
        del config
        findings: list[Finding] = []

        for resource in snapshot.resources:
            raw_uri = resource.uri
            decoded_uri = unquote(raw_uri)
            parsed = urlparse(decoded_uri)
            scheme = parsed.scheme.lower()
            safe_uri = redact_text(raw_uri)
            res_name = resource.name or safe_uri

            if scheme in _DANGEROUS_SCHEMES:
                findings.append(
                    Finding(
                        rule_id=self.rule_id,
                        title=f"Dangerous resource URI scheme '{scheme}:'",
                        severity=Severity.HIGH,
                        category=self.category,
                        message=(f"Resource '{res_name}' uses dangerous URI scheme '{scheme}:'."),
                        evidence=safe_uri[:160],
                        remediation=(
                            "Restrict resource URIs to safe, explicit schemes (e.g. https:// "
                            "or scoped custom schemes)."
                        ),
                        location=FindingLocation(
                            target_type="resource",
                            target_name=res_name,
                            field="uri",
                        ),
                        cwe="CWE-79",
                    )
                )
                continue

            if (
                ".." in decoded_uri.split("/")
                or "/../" in decoded_uri
                or decoded_uri.endswith("/..")
            ):
                findings.append(
                    Finding(
                        rule_id=self.rule_id,
                        title="Path traversal sequence in resource URI",
                        severity=Severity.HIGH,
                        category=self.category,
                        message=(
                            f"Resource '{res_name}' URI contains a path traversal sequence ('..')."
                        ),
                        evidence=safe_uri[:160],
                        remediation=(
                            "Canonicalize resource paths and reject '..' traversal segments."
                        ),
                        location=FindingLocation(
                            target_type="resource",
                            target_name=res_name,
                            field="uri",
                        ),
                        cwe="CWE-22",
                    )
                )
                continue

            if scheme == "file":
                path = parsed.path or ""
                normalized = path.rstrip("/") or "/"
                if normalized in _SENSITIVE_FILE_PREFIXES or any(
                    seg in path.lower() for seg in _SENSITIVE_PATH_SEGMENTS
                ):
                    findings.append(
                        Finding(
                            rule_id=self.rule_id,
                            title="Sensitive or root filesystem path exposed as MCP resource",
                            severity=Severity.HIGH,
                            category=self.category,
                            message=(
                                f"Resource '{res_name}' exposes sensitive filesystem path "
                                f"'{redact_text(path)}'."
                            ),
                            evidence=safe_uri[:160],
                            remediation=(
                                "Scope file:// resources to an explicit, non-sensitive workspace "
                                "subdirectory and exclude credentials/system paths."
                            ),
                            location=FindingLocation(
                                target_type="resource",
                                target_name=res_name,
                                field="uri",
                            ),
                            cwe="CWE-22",
                        )
                    )

        return findings
