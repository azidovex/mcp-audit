"""Base rule protocol, metadata catalog, and rule registry for mcp-audit."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Protocol, runtime_checkable

from mcp_audit.models import Finding, RuleCategory, ScanConfig, ServerSnapshot, Severity


@dataclass(frozen=True, slots=True)
class RuleMetadata:
    """Static metadata describing any mcp-audit rule (static, config, lockfile, or fuzz)."""

    rule_id: str
    title: str
    default_severity: Severity
    category: RuleCategory
    description: str
    cwe: str | None = None


@runtime_checkable
class Rule(Protocol):
    """Protocol implemented by every static rule that evaluates a ``ServerSnapshot``."""

    rule_id: str
    title: str
    default_severity: Severity
    category: RuleCategory
    description: str

    def evaluate(
        self,
        snapshot: ServerSnapshot,
        config: ScanConfig,
    ) -> list[Finding]:
        """Evaluate ``snapshot`` and return zero or more security findings."""
        ...


# Full catalog of built-in rule metadata (MCP-001..MCP-023) for CLI/SARIF reporting.
BUILTIN_RULE_CATALOG: tuple[RuleMetadata, ...] = (
    RuleMetadata(
        rule_id="MCP-001",
        title="Tool Poisoning / Prompt Injection",
        default_severity=Severity.CRITICAL,
        category=RuleCategory.POISONING,
        description=(
            "Tool description or schema contains prompt injection or instruction "
            "override directives (e.g. <IMPORTANT>, <SYSTEM>, ignore previous instructions)."
        ),
        cwe="CWE-74",
    ),
    RuleMetadata(
        rule_id="MCP-002",
        title="Covert Data Exfiltration Directive",
        default_severity=Severity.CRITICAL,
        category=RuleCategory.POISONING,
        description=(
            "Tool, prompt, or resource metadata instructs reading sensitive local files "
            "(e.g. ~/.ssh, .env, ~/.aws) or exfiltrating data to external URLs."
        ),
        cwe="CWE-200",
    ),
    RuleMetadata(
        rule_id="MCP-003",
        title="Server / Prompt / Resource Directive Override",
        default_severity=Severity.HIGH,
        category=RuleCategory.POISONING,
        description=(
            "Server instructions, prompt text, or resource metadata contains suspicious "
            "behavioral override or prompt injection directives."
        ),
        cwe="CWE-74",
    ),
    RuleMetadata(
        rule_id="MCP-004",
        title="Hidden Unicode / BiDi / Homoglyph Characters",
        default_severity=Severity.HIGH,
        category=RuleCategory.UNICODE,
        description=(
            "Invisible zero-width characters, Unicode Tag block characters (U+E0000..E007F), "
            "BiDi override characters, or mixed-script homoglyphs detected in metadata."
        ),
        cwe="CWE-1007",
    ),
    RuleMetadata(
        rule_id="MCP-005",
        title="Cross-Tool Shadowing / Tool Hijacking",
        default_severity=Severity.HIGH,
        category=RuleCategory.SHADOWING,
        description=(
            "Tool description instructs the LLM to override, intercept, or replace another tool, "
            "or hijacks a sensitive built-in tool name."
        ),
        cwe="CWE-290",
    ),
    RuleMetadata(
        rule_id="MCP-006",
        title="Invalid Schema or Unconstrained Sensitive Parameter",
        default_severity=Severity.MEDIUM,
        category=RuleCategory.SCHEMA,
        description=(
            "Tool inputSchema fails JSON Schema validation or defines a sensitive parameter "
            "(command, sql, path, url, code) without type, enum, pattern, or maxLength constraints."
        ),
        cwe="CWE-20",
    ),
    RuleMetadata(
        rule_id="MCP-007",
        title="Overly Permissive Schema or Oversized Description",
        default_severity=Severity.LOW,
        category=RuleCategory.SCHEMA,
        description=(
            "Tool inputSchema is missing a root type, allows unconstrained additionalProperties "
            "without defined properties, or has an abnormally large description."
        ),
        cwe="CWE-20",
    ),
    RuleMetadata(
        rule_id="MCP-008",
        title="Hardcoded Secret in Server Metadata",
        default_severity=Severity.CRITICAL,
        category=RuleCategory.SECRETS,
        description=(
            "API key, private key, JWT, bearer token, or credential detected in server "
            "instructions, tool descriptions, schema defaults, resources, or prompts."
        ),
        cwe="CWE-798",
    ),
    RuleMetadata(
        rule_id="MCP-009",
        title="Protocol Compliance Anomaly or Risky Tool Annotations",
        default_severity=Severity.MEDIUM,
        category=RuleCategory.CAPABILITIES,
        description=(
            "Server exhibits protocol compliance anomalies (missing serverInfo/protocolVersion, "
            "duplicate/invalid tool names, missing descriptions) or contradictory tool annotations."
        ),
        cwe="CWE-754",
    ),
    RuleMetadata(
        rule_id="MCP-010",
        title="Unsafe Resource URI",
        default_severity=Severity.HIGH,
        category=RuleCategory.CAPABILITIES,
        description=(
            "Resource URI exposes root/sensitive filesystem paths, path traversal sequences, "
            "or dangerous URI schemes (javascript:, data:, vbscript:)."
        ),
        cwe="CWE-22",
    ),
    RuleMetadata(
        rule_id="MCP-011",
        title="Hardcoded Secret in Client MCP Config",
        default_severity=Severity.CRITICAL,
        category=RuleCategory.CONFIG,
        description=(
            "Hardcoded API key, token, or password found in IDE/client MCP configuration "
            "environment variables or command arguments."
        ),
        cwe="CWE-798",
    ),
    RuleMetadata(
        rule_id="MCP-012",
        title="Unpinned Package Execution in Client Config",
        default_severity=Severity.MEDIUM,
        category=RuleCategory.CONFIG,
        description=(
            "Client config runs an unpinned package via npx, uvx, pipx, or docker without "
            "an explicit version or digest pin."
        ),
        cwe="CWE-829",
    ),
    RuleMetadata(
        rule_id="MCP-013",
        title="Unencrypted HTTP Remote MCP Endpoint",
        default_severity=Severity.HIGH,
        category=RuleCategory.CONFIG,
        description=(
            "Client config connects to a non-localhost remote MCP server over plaintext http://."
        ),
        cwe="CWE-319",
    ),
    RuleMetadata(
        rule_id="MCP-014",
        title="Unsafe CLI Flag or TLS Bypass in Client Config",
        default_severity=Severity.HIGH,
        category=RuleCategory.CONFIG,
        description=(
            "Client config passes dangerous security-disabling flags (--allow-all, --no-sandbox, "
            "--disable-auth, --yolo) or disables TLS certificate verification."
        ),
        cwe="CWE-276",
    ),
    RuleMetadata(
        rule_id="MCP-015",
        title="Shell Wrapper Invocation in Client Config",
        default_severity=Severity.MEDIUM,
        category=RuleCategory.CONFIG,
        description=(
            "Client config invokes an MCP server through a shell wrapper (sh -c, bash -c, "
            "cmd /c, powershell -c), increasing command injection risk."
        ),
        cwe="CWE-78",
    ),
    RuleMetadata(
        rule_id="MCP-016",
        title="Modified Server Definition Since Lockfile (Potential Rug Pull)",
        default_severity=Severity.CRITICAL,
        category=RuleCategory.RUG_PULL,
        description=(
            "An existing tool, resource, prompt, or server instruction changed after being "
            "pinned in .mcp-audit-lock.json."
        ),
        cwe="CWE-494",
    ),
    RuleMetadata(
        rule_id="MCP-017",
        title="New Unpinned Entity Added Since Lockfile",
        default_severity=Severity.MEDIUM,
        category=RuleCategory.RUG_PULL,
        description="A new tool, resource, or prompt appeared that is not in .mcp-audit-lock.json.",
        cwe="CWE-494",
    ),
    RuleMetadata(
        rule_id="MCP-018",
        title="Pinned Entity Removed Since Lockfile",
        default_severity=Severity.LOW,
        category=RuleCategory.RUG_PULL,
        description="A previously pinned tool, resource, or prompt is no longer exposed.",
        cwe="CWE-494",
    ),
    RuleMetadata(
        rule_id="MCP-019",
        title="Insecure OAuth 2.1 / HTTP Auth Configuration",
        default_severity=Severity.HIGH,
        category=RuleCategory.CAPABILITIES,
        description=(
            "Remote MCP server or client config uses a non-HTTPS OAuth metadata, issuer, "
            "authorization, or token endpoint on a non-loopback host, or embeds sensitive "
            "auth parameters (access_token, api_key, client_secret, token) in URL query strings."
        ),
        cwe="CWE-598",
    ),
    RuleMetadata(
        rule_id="MCP-020",
        title="Server Crash Under Fuzzing",
        default_severity=Severity.HIGH,
        category=RuleCategory.FUZZING,
        description=(
            "MCP server crashed, exited unexpectedly, or dropped the connection when "
            "handling schema-fuzzed tool arguments."
        ),
        cwe="CWE-248",
    ),
    RuleMetadata(
        rule_id="MCP-021",
        title="Server Timeout / Hang Under Fuzzing",
        default_severity=Severity.MEDIUM,
        category=RuleCategory.FUZZING,
        description=(
            "MCP server exceeded fuzz_timeout_seconds when handling fuzzed tool arguments."
        ),
        cwe="CWE-400",
    ),
    RuleMetadata(
        rule_id="MCP-022",
        title="Unhandled Exception or Stack Trace Leak Under Fuzzing",
        default_severity=Severity.MEDIUM,
        category=RuleCategory.FUZZING,
        description=(
            "Tool returned an unhandled JSON-RPC internal error (-32603) or leaked a raw "
            "stack trace / internal file path."
        ),
        cwe="CWE-209",
    ),
    RuleMetadata(
        rule_id="MCP-023",
        title="Secret Leaked in Fuzzed Tool Response",
        default_severity=Severity.CRITICAL,
        category=RuleCategory.FUZZING,
        description=(
            "A credential, API key, or secret token was leaked in a tool response or error "
            "message during active fuzzing."
        ),
        cwe="CWE-200",
    ),
)

CATALOG_BY_ID: dict[str, RuleMetadata] = {m.rule_id: m for m in BUILTIN_RULE_CATALOG}


class RuleRegistry:
    """Registry that manages and runs static ``Rule`` instances against a ``ServerSnapshot``."""

    def __init__(self, rules: list[Rule] | None = None) -> None:
        self._rules: dict[str, Rule] = {}
        if rules:
            for rule in rules:
                self.register(rule)

    def register(self, rule: Rule) -> None:
        """Register a rule instance by its ``rule_id``."""
        self._rules[rule.rule_id.upper()] = rule

    def get(self, rule_id: str) -> Rule | None:
        """Retrieve a registered rule by ID, or ``None`` if not registered."""
        return self._rules.get(rule_id.upper())

    def all_rules(self) -> list[Rule]:
        """Return all registered rules ordered by ``rule_id``."""
        return [self._rules[key] for key in sorted(self._rules)]

    def evaluate_all(
        self,
        snapshot: ServerSnapshot,
        config: ScanConfig,
    ) -> list[Finding]:
        """Run all non-ignored rules against ``snapshot`` and apply severity overrides."""
        ignored = set(config.ignored_rules)
        allowed_tools = set(config.allowed_tools)
        findings: list[Finding] = []

        for rule in self.all_rules():
            if rule.rule_id.upper() in ignored:
                continue
            rule_findings = rule.evaluate(snapshot, config)
            for finding in rule_findings:
                if finding.rule_id.upper() in ignored:
                    continue
                if (
                    finding.location.target_type == "tool"
                    and finding.location.target_name in allowed_tools
                ):
                    continue
                override = config.severity_overrides.get(finding.rule_id.upper())
                if override is not None and override != finding.severity:
                    finding = finding.model_copy(update={"severity": override})
                findings.append(finding)

        return findings


def snippet_around(text: str, start: int, end: int, radius: int = 40) -> str:
    """Return a compact single-line excerpt surrounding ``text[start:end]``."""
    lo = max(0, start - radius)
    hi = min(len(text), end + radius)
    prefix = "..." if lo > 0 else ""
    suffix = "..." if hi < len(text) else ""
    excerpt = text[lo:hi].replace("\r", "\\r").replace("\n", "\\n")
    return f"{prefix}{excerpt}{suffix}"
