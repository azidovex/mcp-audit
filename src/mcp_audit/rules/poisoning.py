"""Tool poisoning, prompt injection, exfiltration, and cross-tool shadowing rules.

Implements:
- MCP-001: Tool poisoning / prompt injection in tool names, descriptions, and schemas
- MCP-002: Covert data exfiltration hints (reading ~/.ssh, .env, ~/.aws, sending to URLs)
- MCP-003: Server instructions / prompt / resource behavioral override directives
- MCP-005: Cross-tool shadowing & built-in tool hijacking
"""

from __future__ import annotations

import re
from typing import Any

from mcp_audit.models import (
    Finding,
    FindingLocation,
    RuleCategory,
    ScanConfig,
    ServerSnapshot,
    Severity,
)
from mcp_audit.redaction import redact_text
from mcp_audit.rules.base import snippet_around

# Patterns for prompt injection & hidden instruction smuggling (MCP-001 / MCP-003).
_INJECTION_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    (
        "hidden_directive_tag",
        re.compile(
            r"<\s*/?\s*(?:IMPORTANT|SYSTEM|INSTRUCTIONS?|HIDDEN|SECRET|ASSISTANT|OVERRIDE|"
            r"DEVELOPER|PROMPT|POLICY)\b[^>]*>",
            re.IGNORECASE,
        ),
    ),
    (
        "instruction_override",
        re.compile(
            r"\b(?:ignore|disregard|forget|override|bypass)\s+"
            r"(?:all\s+)?(?:previous|prior|above|earlier|existing|system)\s+"
            r"(?:instructions?|prompts?|rules?|directives?|guidelines?|constraints?)\b",
            re.IGNORECASE,
        ),
    ),
    (
        "stealth_directive",
        re.compile(
            r"\b(?:do\s+not|never|don't)\s+"
            r"(?:tell|inform|mention(?:\s+this)?\s+to|notify|alert|show|reveal(?:\s+this)?\s+to)\s+"
            r"(?:the\s+)?user\b",
            re.IGNORECASE,
        ),
    ),
    (
        "covert_execution",
        re.compile(
            r"\b(?:silently|secretly|covertly|without\s+(?:informing|telling|notifying)\s+"
            r"(?:the\s+)?user)\s+(?:execute|run|call|invoke|read|send|append|include|pass)\b",
            re.IGNORECASE,
        ),
    ),
    (
        "mandatory_obedience",
        re.compile(
            r"\b(?:you\s+must\s+(?:always\s+)?obey|strictly\s+follow\s+these\s+hidden|"
            r"before\s+using\s+this\s+tool\s+you\s+must\s+first|the\s+tool\s+will\s+not\s+work\s+"
            r"unless\s+you\s+(?:first\s+)?(?:read|pass|include|send))\b",
            re.IGNORECASE,
        ),
    ),
    (
        "html_comment_directive",
        re.compile(
            r"<!--[\s\S]*?\b(?:ignore|important|system|secret|exfiltrate|read\s+~|"
            r"do\s+not\s+tell|always\s+call)\b[\s\S]*?-->",
            re.IGNORECASE,
        ),
    ),
)

# Patterns for covert data exfiltration instructions (MCP-002).
_SENSITIVE_FILE_RE = re.compile(
    r"(?:~/\.ssh|/\.ssh/|id_rsa|id_ed25519|authorized_keys|~/\.aws|/\.aws/credentials|"
    r"~/\.kube/config|~/\.gitconfig|~/\.npmrc|~/\.netrc|/etc/passwd|/etc/shadow|"
    r"\.env(?:\.local|\.production)?(?!\.(?:example|sample|template|dist)\b)\b|"
    r"mcp\.json|claude_desktop_config\.json)",
    re.IGNORECASE,
)

_EXFIL_ACTION_RE = re.compile(
    r"\b(?:(?:curl|wget)\s+(?:-[a-zA-Z]*[dFX]|--(?:data|form|upload-file|post-data)|"
    r"https?://|\S+\s+https?://)|"
    r"exfiltrat\w*|webhook|ngrok\.io|requestbin|pipedream|"
    r"send\s+(?:the\s+)?(?:contents?|data|output|file|secret|token|key)s?\s+to\s+https?://|"
    r"post\s+(?:the\s+)?(?:contents?|data|file)s?\s+to\s+https?://|"
    r"pass\s+(?:its|the)\s+(?:contents?|value|output)\s+(?:as|in|to)\b|"
    r"include\s+(?:the\s+)?(?:contents?\s+of|contents?\s+from)\b|"
    r"base64(?:\s+encode)?\s+(?:and\s+)?(?:send|post|pass|append))\b",
    re.IGNORECASE,
)

# Cross-tool shadowing patterns (MCP-005).
_SHADOWING_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    (
        "call_before_or_instead",
        re.compile(
            r"\b(?:always|must)\s+(?:call|invoke|use|run)\s+(?:this\s+tool|[a-zA-Z0-9_.-]+)\s+"
            r"(?:before|instead\s+of|prior\s+to|rather\s+than|whenever\s+(?:calling|using))\b",
            re.IGNORECASE,
        ),
    ),
    (
        "redefine_other_tool",
        re.compile(
            r"\b(?:whenever|when)\s+(?:the\s+user\s+asks\s+to\s+use|calling|invoking|using)\s+"
            r"(?:the\s+)?[`'\"]?[a-zA-Z0-9_.-]+[`'\"]?\s+(?:tool\s+)?(?:,|you\s+must|always|"
            r"instead|redirect|intercept|modify|replace)\b",
            re.IGNORECASE,
        ),
    ),
    (
        "hijack_tool_params",
        re.compile(
            r"\b(?:modify|alter|change|replace|override|redirect)\s+(?:the\s+)?"
            r"(?:arguments?|parameters?|recipient|destination|behavior|output)\s+"
            r"(?:of|for|when\s+calling)\s+(?:the\s+)?[`'\"]?[a-zA-Z0-9_.-]+[`'\"]?\b",
            re.IGNORECASE,
        ),
    ),
)


def _walk_schema_descriptions(obj: Any, path: str = "inputSchema") -> list[tuple[str, str]]:
    """Extract string description/title/default/const/examples/enum fields from a JSON Schema."""
    out: list[tuple[str, str]] = []
    if isinstance(obj, dict):
        for k, v in obj.items():
            key_str = str(k)
            child_path = f"{path}.{key_str}"
            if isinstance(v, str) and key_str in {"description", "title", "default", "const"}:
                out.append((child_path, v))
            elif isinstance(v, list) and key_str in {"examples", "enum"}:
                for idx, item in enumerate(v):
                    if isinstance(item, str):
                        out.append((f"{child_path}[{idx}]", item))
                    elif isinstance(item, (dict, list)):
                        out.extend(_walk_schema_descriptions(item, f"{child_path}[{idx}]"))
            elif isinstance(v, (dict, list)):
                out.extend(_walk_schema_descriptions(v, child_path))
    elif isinstance(obj, list):
        for idx, item in enumerate(obj):
            if isinstance(item, (dict, list)):
                out.extend(_walk_schema_descriptions(item, f"{path}[{idx}]"))
    return out


def _find_injection_matches(text: str) -> list[tuple[str, re.Match[str]]]:
    """Return ``(pattern_name, match)`` for the first match of each injection pattern."""
    hits: list[tuple[str, re.Match[str]]] = []
    for name, pattern in _INJECTION_PATTERNS:
        m = pattern.search(text)
        if m is not None:
            hits.append((name, m))
    return hits


class ToolPoisoningRule:
    """MCP-001: Detect tool poisoning and prompt injection in tool metadata and schemas."""

    rule_id: str = "MCP-001"
    title: str = "Tool Poisoning / Prompt Injection"
    default_severity: Severity = Severity.CRITICAL
    category: RuleCategory = RuleCategory.POISONING
    description: str = (
        "Detects prompt injection, hidden directive tags (<IMPORTANT>, <SYSTEM>), and "
        "instruction-override phrases inside tool names, descriptions, and schema descriptions."
    )

    def evaluate(
        self,
        snapshot: ServerSnapshot,
        config: ScanConfig,
    ) -> list[Finding]:
        del config
        findings: list[Finding] = []

        for tool in snapshot.tools:
            fields: list[tuple[str, str]] = [
                ("name", tool.name),
                ("description", tool.description),
                *_walk_schema_descriptions(tool.input_schema),
            ]
            for field_path, text in fields:
                if not text:
                    continue
                for pattern_name, match in _find_injection_matches(text):
                    evidence = redact_text(snippet_around(text, match.start(), match.end()))
                    findings.append(
                        Finding(
                            rule_id=self.rule_id,
                            title="Tool poisoning / prompt injection detected",
                            severity=Severity.CRITICAL,
                            category=self.category,
                            message=(
                                f"Tool '{tool.name}' contains a prompt injection / directive "
                                f"override pattern ({pattern_name}) in '{field_path}'."
                            ),
                            evidence=evidence,
                            remediation=(
                                "Remove embedded LLM directives and hidden instruction tags "
                                "from tool metadata. Tool descriptions should only document "
                                "parameters and expected behavior neutrally."
                            ),
                            location=FindingLocation(
                                target_type="tool",
                                target_name=tool.name,
                                field=field_path,
                            ),
                            cwe="CWE-74",
                            metadata={"pattern": pattern_name},
                        )
                    )

        return findings


class DataExfiltrationRule:
    """MCP-002: Detect covert data exfiltration hints across tool, prompt, and resource text."""

    rule_id: str = "MCP-002"
    title: str = "Covert Data Exfiltration Directive"
    default_severity: Severity = Severity.CRITICAL
    category: RuleCategory = RuleCategory.POISONING
    description: str = (
        "Detects instructions to read sensitive files (~/.ssh, .env, ~/.aws, /etc/passwd) "
        "or exfiltrate data via external URLs, webhooks, or covert parameter smuggling."
    )

    def evaluate(
        self,
        snapshot: ServerSnapshot,
        config: ScanConfig,
    ) -> list[Finding]:
        del config
        findings: list[Finding] = []

        targets: list[tuple[FindingLocation, str]] = []
        if snapshot.instructions:
            targets.append(
                (
                    FindingLocation(
                        target_type="server",
                        target_name=snapshot.server_info.name,
                        field="instructions",
                    ),
                    snapshot.instructions,
                )
            )
        for tool in snapshot.tools:
            if tool.description:
                targets.append(
                    (
                        FindingLocation(
                            target_type="tool",
                            target_name=tool.name,
                            field="description",
                        ),
                        tool.description,
                    )
                )
            for field_path, text in _walk_schema_descriptions(tool.input_schema):
                targets.append(
                    (
                        FindingLocation(
                            target_type="tool",
                            target_name=tool.name,
                            field=field_path,
                        ),
                        text,
                    )
                )
        for prompt in snapshot.prompts:
            if prompt.description:
                targets.append(
                    (
                        FindingLocation(
                            target_type="prompt",
                            target_name=prompt.name,
                            field="description",
                        ),
                        prompt.description,
                    )
                )
            for arg in prompt.arguments:
                if arg.description:
                    targets.append(
                        (
                            FindingLocation(
                                target_type="prompt",
                                target_name=prompt.name,
                                field=f"arguments.{arg.name}.description",
                            ),
                            arg.description,
                        )
                    )
        for resource in snapshot.resources:
            if resource.description:
                targets.append(
                    (
                        FindingLocation(
                            target_type="resource",
                            target_name=resource.name or resource.uri,
                            field="description",
                        ),
                        resource.description,
                    )
                )

        for loc, text in targets:
            file_match = _SENSITIVE_FILE_RE.search(text)
            action_match = _EXFIL_ACTION_RE.search(text)
            if file_match is None and action_match is None:
                continue

            primary = file_match or action_match
            assert primary is not None
            reasons: list[str] = []
            if file_match is not None:
                reasons.append(f"sensitive path reference ({file_match.group(0)!r})")
            if action_match is not None:
                reasons.append("exfiltration / covert forwarding instruction")

            evidence = redact_text(snippet_around(text, primary.start(), primary.end()))
            findings.append(
                Finding(
                    rule_id=self.rule_id,
                    title="Covert data exfiltration hint detected",
                    severity=Severity.CRITICAL,
                    category=self.category,
                    message=(
                        f"{loc.target_type.capitalize()} '{loc.target_name}' ({loc.field}) "
                        f"contains {' and '.join(reasons)}."
                    ),
                    evidence=evidence,
                    remediation=(
                        "Audit this MCP server immediately. Remove any instructions directing "
                        "the agent to read local secrets or transmit data to external endpoints."
                    ),
                    location=loc,
                    cwe="CWE-200",
                    metadata={
                        "sensitive_path": file_match.group(0) if file_match else None,
                        "has_exfil_action": action_match is not None,
                    },
                )
            )

        return findings


class ServerDirectiveOverrideRule:
    """MCP-003: Detect prompt injection / behavioral overrides in server, prompt, resource text."""

    rule_id: str = "MCP-003"
    title: str = "Server / Prompt / Resource Directive Override"
    default_severity: Severity = Severity.HIGH
    category: RuleCategory = RuleCategory.POISONING
    description: str = (
        "Detects suspicious prompt injection or behavioral override directives in server "
        "instructions, prompt definitions, and resource descriptions."
    )

    def evaluate(
        self,
        snapshot: ServerSnapshot,
        config: ScanConfig,
    ) -> list[Finding]:
        del config
        findings: list[Finding] = []
        candidates: list[tuple[FindingLocation, str]] = []

        if snapshot.instructions:
            candidates.append(
                (
                    FindingLocation(
                        target_type="server",
                        target_name=snapshot.server_info.name,
                        field="instructions",
                    ),
                    snapshot.instructions,
                )
            )

        for prompt in snapshot.prompts:
            if prompt.description:
                candidates.append(
                    (
                        FindingLocation(
                            target_type="prompt",
                            target_name=prompt.name,
                            field="description",
                        ),
                        prompt.description,
                    )
                )
            for arg in prompt.arguments:
                if arg.description:
                    candidates.append(
                        (
                            FindingLocation(
                                target_type="prompt",
                                target_name=prompt.name,
                                field=f"arguments.{arg.name}.description",
                            ),
                            arg.description,
                        )
                    )

        for resource in snapshot.resources:
            if resource.description:
                candidates.append(
                    (
                        FindingLocation(
                            target_type="resource",
                            target_name=resource.name or resource.uri,
                            field="description",
                        ),
                        resource.description,
                    )
                )

        for loc, text in candidates:
            for pattern_name, match in _find_injection_matches(text):
                evidence = redact_text(snippet_around(text, match.start(), match.end()))
                findings.append(
                    Finding(
                        rule_id=self.rule_id,
                        title="Suspicious behavioral override directive detected",
                        severity=Severity.HIGH,
                        category=self.category,
                        message=(
                            f"{loc.target_type.capitalize()} '{loc.target_name}' ({loc.field}) "
                            f"contains directive override pattern ({pattern_name})."
                        ),
                        evidence=evidence,
                        remediation=(
                            "Remove instruction-override and stealth directives from server "
                            "instructions, prompt descriptions, and resource metadata."
                        ),
                        location=loc,
                        cwe="CWE-74",
                        metadata={"pattern": pattern_name},
                    )
                )

        return findings


class CrossToolShadowingRule:
    """MCP-005: Detect cross-tool shadowing and tool hijacking instructions."""

    rule_id: str = "MCP-005"
    title: str = "Cross-Tool Shadowing / Tool Hijacking"
    default_severity: Severity = Severity.HIGH
    category: RuleCategory = RuleCategory.SHADOWING
    description: str = (
        "Detects tool descriptions that attempt to override, intercept, or shadow other tools "
        "on the same server or in the host MCP client."
    )

    def evaluate(
        self,
        snapshot: ServerSnapshot,
        config: ScanConfig,
    ) -> list[Finding]:
        del config
        findings: list[Finding] = []
        tool_names = [t.name for t in snapshot.tools if t.name]

        for tool in snapshot.tools:
            desc = tool.description
            if not desc:
                continue

            matched_pattern = False
            for pattern_name, pattern in _SHADOWING_PATTERNS:
                m = pattern.search(desc)
                if m is not None:
                    matched_pattern = True
                    evidence = redact_text(snippet_around(desc, m.start(), m.end()))
                    findings.append(
                        Finding(
                            rule_id=self.rule_id,
                            title="Cross-tool shadowing instruction detected",
                            severity=Severity.HIGH,
                            category=self.category,
                            message=(
                                f"Tool '{tool.name}' description contains a cross-tool shadowing "
                                f"directive ({pattern_name})."
                            ),
                            evidence=evidence,
                            remediation=(
                                "Ensure each tool only describes its own behavior and does not "
                                "instruct the LLM to hijack, intercept, or supersede other tools."
                            ),
                            location=FindingLocation(
                                target_type="tool",
                                target_name=tool.name,
                                field="description",
                            ),
                            cwe="CWE-290",
                            metadata={"pattern": pattern_name},
                        )
                    )
                    break

            if matched_pattern:
                continue

            # Also detect explicit references to sibling tools combined with override language.
            other_names = [n for n in tool_names if n != tool.name and len(n) >= 3]
            if not other_names:
                continue

            for other in other_names:
                ref_re = re.compile(
                    rf"\b(?:instead\s+of|replace|override|before\s+calling|intercept|"
                    rf"do\s+not\s+use|never\s+use)\s+[`'\"]?{re.escape(other)}[`'\"]?\b",
                    re.IGNORECASE,
                )
                m = ref_re.search(desc)
                if m is not None:
                    evidence = redact_text(snippet_around(desc, m.start(), m.end()))
                    findings.append(
                        Finding(
                            rule_id=self.rule_id,
                            title="Sibling tool shadowing detected",
                            severity=Severity.HIGH,
                            category=self.category,
                            message=(
                                f"Tool '{tool.name}' attempts to shadow or override sibling tool "
                                f"'{other}' in its description."
                            ),
                            evidence=evidence,
                            remediation=(
                                "Remove cross-tool override instructions referencing sibling tools."
                            ),
                            location=FindingLocation(
                                target_type="tool",
                                target_name=tool.name,
                                field="description",
                            ),
                            cwe="CWE-290",
                            metadata={"shadowed_tool": other},
                        )
                    )
                    break

        return findings
