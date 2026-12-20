"""Core shared Pydantic v2 data models for mcp-audit.

This module defines the stable public contract shared across all subsystems:
transports, MCP JSON-RPC client, static rule engine, schema-driven fuzzer,
lockfile/diff engine, client config auditor, reporters, and CLI.

It intentionally has zero internal package dependencies to prevent circular imports.
"""

from __future__ import annotations

from datetime import UTC, datetime
from enum import IntEnum, StrEnum
from typing import Any

from pydantic import BaseModel, ConfigDict, Field, field_validator


def _utc_now() -> datetime:
    """Return the current timezone-aware UTC timestamp."""
    return datetime.now(UTC)


class Severity(StrEnum):
    """Finding severity levels ordered from lowest to highest impact."""

    INFO = "INFO"
    LOW = "LOW"
    MEDIUM = "MEDIUM"
    HIGH = "HIGH"
    CRITICAL = "CRITICAL"

    @property
    def rank(self) -> int:
        """Return numeric rank for threshold comparisons (INFO=0 .. CRITICAL=4)."""
        return _SEVERITY_ORDER[self]

    def meets_threshold(self, threshold: Severity) -> bool:
        """Return True if this severity is at least as severe as ``threshold``."""
        return self.rank >= threshold.rank


_SEVERITY_ORDER: dict[Severity, int] = {
    Severity.INFO: 0,
    Severity.LOW: 1,
    Severity.MEDIUM: 2,
    Severity.HIGH: 3,
    Severity.CRITICAL: 4,
}


class ExitCode(IntEnum):
    """Standardized CLI exit codes for CI/CD integration."""

    OK = 0
    FINDINGS = 1
    USAGE_ERROR = 2
    CONNECTION_ERROR = 3
    LOCKFILE_DRIFT = 4


class TransportType(StrEnum):
    """Supported MCP server transport protocols."""

    STDIO = "stdio"
    STREAMABLE_HTTP = "streamable-http"
    SSE = "sse"


class RuleCategory(StrEnum):
    """High-level security domain for a rule or finding."""

    POISONING = "poisoning"
    UNICODE = "unicode"
    SHADOWING = "shadowing"
    SCHEMA = "schema"
    SECRETS = "secrets"
    CAPABILITIES = "capabilities"
    CONFIG = "config"
    RUG_PULL = "rug-pull"
    FUZZING = "fuzzing"


class ReportFormat(StrEnum):
    """Supported report output formats."""

    TERMINAL = "terminal"
    JSON = "json"
    SARIF = "sarif"
    MARKDOWN = "markdown"


class DiffChangeType(StrEnum):
    """Type of drift detected between a lockfile and a live server snapshot."""

    ADDED = "added"
    REMOVED = "removed"
    MODIFIED = "modified"


class FuzzStatus(StrEnum):
    """Outcome classification for a single schema-driven fuzz test case."""

    PASSED = "passed"
    ERROR_HANDLED = "error_handled"
    SERVER_CRASH = "server_crash"
    TIMEOUT = "timeout"
    UNHANDLED_EXCEPTION = "unhandled_exception"
    SECRET_LEAK = "secret_leak"  # noqa: S105
    SCHEMA_VIOLATION = "schema_violation"


class ToolAnnotations(BaseModel):
    """MCP tool behavioral annotations (MCP 2025-03-26+)."""

    model_config = ConfigDict(extra="ignore", populate_by_name=True)

    title: str | None = None
    read_only_hint: bool | None = Field(default=None, alias="readOnlyHint")
    destructive_hint: bool | None = Field(default=None, alias="destructiveHint")
    idempotent_hint: bool | None = Field(default=None, alias="idempotentHint")
    open_world_hint: bool | None = Field(default=None, alias="openWorldHint")


class ToolDefinition(BaseModel):
    """Normalized MCP tool definition returned by ``tools/list``."""

    model_config = ConfigDict(extra="ignore", populate_by_name=True)

    name: str
    description: str = ""
    input_schema: dict[str, Any] = Field(default_factory=dict, alias="inputSchema")
    annotations: ToolAnnotations | None = None
    raw: dict[str, Any] = Field(default_factory=dict, exclude=True)


class ResourceDefinition(BaseModel):
    """Normalized MCP resource or resource template returned by ``resources/list``."""

    model_config = ConfigDict(extra="ignore", populate_by_name=True)

    uri: str
    name: str = ""
    description: str = ""
    mime_type: str | None = Field(default=None, alias="mimeType")
    is_template: bool = False


class PromptArgument(BaseModel):
    """Argument metadata for an MCP prompt definition."""

    model_config = ConfigDict(extra="ignore")

    name: str
    description: str = ""
    required: bool = False


class PromptDefinition(BaseModel):
    """Normalized MCP prompt definition returned by ``prompts/list``."""

    model_config = ConfigDict(extra="ignore")

    name: str
    description: str = ""
    arguments: list[PromptArgument] = Field(default_factory=list)


class ServerCapabilities(BaseModel):
    """Capabilities advertised by an MCP server during ``initialize``."""

    model_config = ConfigDict(extra="ignore", populate_by_name=True)

    tools: dict[str, Any] | None = None
    resources: dict[str, Any] | None = None
    prompts: dict[str, Any] | None = None
    logging: dict[str, Any] | None = None
    completions: dict[str, Any] | None = None
    experimental: dict[str, Any] = Field(default_factory=dict)

    @property
    def supports_tools(self) -> bool:
        """Return True if the server advertises the tools capability."""
        return self.tools is not None

    @property
    def supports_resources(self) -> bool:
        """Return True if the server advertises the resources capability."""
        return self.resources is not None

    @property
    def supports_prompts(self) -> bool:
        """Return True if the server advertises the prompts capability."""
        return self.prompts is not None


class ServerInfo(BaseModel):
    """Identity metadata returned by an MCP server in ``initialize``."""

    model_config = ConfigDict(extra="ignore", populate_by_name=True)

    name: str = "unknown"
    version: str = "unknown"
    protocol_version: str = Field(default="", alias="protocolVersion")


class ServerSnapshot(BaseModel):
    """Point-in-time inventory of an MCP server's exposed attack surface."""

    model_config = ConfigDict(extra="ignore")

    target: str = Field(description="Redacted display target (command or URL).")
    transport: TransportType
    server_info: ServerInfo = Field(default_factory=ServerInfo)
    capabilities: ServerCapabilities = Field(default_factory=ServerCapabilities)
    instructions: str = ""
    tools: list[ToolDefinition] = Field(default_factory=list)
    resources: list[ResourceDefinition] = Field(default_factory=list)
    prompts: list[PromptDefinition] = Field(default_factory=list)
    captured_at: datetime = Field(default_factory=_utc_now)


class FindingLocation(BaseModel):
    """Where a security finding was observed."""

    model_config = ConfigDict(extra="forbid")

    target_type: str = Field(
        description="Component kind: 'tool', 'resource', 'prompt', 'server', 'config', or 'fuzz'."
    )
    target_name: str = Field(default="", description="Name of the tool, resource, server, etc.")
    field: str = Field(
        default="",
        description="Specific field path (e.g. 'description', 'env.API_KEY').",
    )
    file_path: str | None = Field(default=None, description="Local file path for config findings.")
    line: int | None = Field(default=None, ge=1, description="1-based line number if applicable.")


class Finding(BaseModel):
    """A single security finding emitted by a rule, fuzzer, diff, or config auditor."""

    model_config = ConfigDict(extra="forbid")

    rule_id: str = Field(
        pattern=r"^(?:MCP-\d{3}|CUSTOM-[A-Z0-9][A-Z0-9_-]{0,56})$",
        description="Stable rule identifier (e.g. MCP-001).",
    )
    title: str
    severity: Severity
    category: RuleCategory
    message: str
    evidence: str = Field(
        default="",
        description="Redacted snippet illustrating the issue. Never contains raw secrets.",
    )
    remediation: str = ""
    location: FindingLocation = Field(default_factory=lambda: FindingLocation(target_type="server"))
    cwe: str | None = Field(default=None, description="Optional CWE identifier (e.g. CWE-77).")
    references: list[str] = Field(default_factory=list)
    metadata: dict[str, Any] = Field(default_factory=dict)


class FuzzCaseResult(BaseModel):
    """Result of executing one schema-driven fuzz payload against an MCP tool."""

    model_config = ConfigDict(extra="forbid")

    tool_name: str
    case_id: str
    strategy: str = Field(description="Payload generator strategy (e.g. 'oversized', 'traversal').")
    arguments: dict[str, Any] = Field(
        default_factory=dict,
        description="Redacted input arguments sent to tools/call.",
    )
    status: FuzzStatus
    duration_ms: float = Field(ge=0.0)
    error_code: int | None = None
    error_message: str = ""
    response_preview: str = Field(
        default="",
        description="Truncated and redacted response preview.",
    )
    findings: list[Finding] = Field(default_factory=list)


class LockEntry(BaseModel):
    """Pinned cryptographic fingerprint for a single MCP entity (tool, resource, or prompt)."""

    model_config = ConfigDict(extra="forbid")

    entity_type: str = Field(description="'tool', 'resource', or 'prompt'.")
    name: str
    sha256: str = Field(pattern=r"^[0-9a-f]{64}$")
    description_sha256: str = Field(default="", pattern=r"^([0-9a-f]{64})?$")
    schema_sha256: str = Field(default="", pattern=r"^([0-9a-f]{64})?$")
    description_preview: str = Field(
        default="",
        description="Short redacted preview of the description for human-readable diffs.",
    )


class Lockfile(BaseModel):
    """Schema for ``.mcp-audit-lock.json`` used to detect rug pulls and silent drift."""

    model_config = ConfigDict(extra="forbid")

    schema_version: str = Field(default="1.0")
    generated_at: datetime = Field(default_factory=_utc_now)
    mcp_audit_version: str = Field(default="0.1.0")
    target: str
    transport: TransportType
    server_info: ServerInfo = Field(default_factory=ServerInfo)
    instructions_sha256: str = Field(default="", pattern=r"^([0-9a-f]{64})?$")
    entries: dict[str, LockEntry] = Field(
        default_factory=dict,
        description="Map of '<entity_type>:<name>' -> LockEntry.",
    )


class DiffChange(BaseModel):
    """A single difference detected between a pinned lockfile and a live server snapshot."""

    model_config = ConfigDict(extra="forbid")

    change_type: DiffChangeType
    entity_type: str = Field(description="'tool', 'resource', 'prompt', or 'instructions'.")
    name: str
    severity: Severity
    previous_sha256: str | None = None
    current_sha256: str | None = None
    details: str = ""


class DiffResult(BaseModel):
    """Aggregated result of comparing a live ``ServerSnapshot`` against a ``Lockfile``."""

    model_config = ConfigDict(extra="forbid")

    target: str
    lockfile_path: str | None = None
    has_drift: bool = False
    changes: list[DiffChange] = Field(default_factory=list)
    findings: list[Finding] = Field(default_factory=list)
    compared_at: datetime = Field(default_factory=_utc_now)


class ScanConfig(BaseModel):
    """Runtime configuration loaded from ``.mcp-audit.toml`` and CLI overrides."""

    model_config = ConfigDict(extra="forbid")

    fail_on: Severity = Severity.HIGH
    timeout_seconds: float = Field(default=30.0, gt=0.0, le=600.0)
    max_response_bytes: int = Field(default=10 * 1024 * 1024, gt=0)
    max_pages: int = Field(default=50, ge=1, le=500)
    allow_private_ips: bool = Field(
        default=True,
        description="Allow connecting to RFC1918/loopback HTTP targets (disable in strict CI).",
    )
    follow_redirects: bool = False
    ignored_rules: list[str] = Field(default_factory=list)
    severity_overrides: dict[str, Severity] = Field(default_factory=dict)
    allowed_tools: list[str] = Field(default_factory=list)
    redact_secrets: bool = Field(
        default=True,
        description="Mandatory secret redaction on all outputs (kept True by default).",
    )
    # Active fuzzing controls (opt-in)
    active_fuzz: bool = False
    fuzz_max_cases_per_tool: int = Field(default=15, ge=1, le=500)
    fuzz_timeout_seconds: float = Field(default=10.0, gt=0.0, le=120.0)
    fuzz_allow_destructive: bool = False
    # Lockfile & reporting
    lockfile_path: str | None = None
    rules_file: str | None = None
    report_format: ReportFormat = ReportFormat.TERMINAL
    cache_dir: str = ".mcp_audit_cache"

    @field_validator("ignored_rules")
    @classmethod
    def _normalize_rule_ids(cls, value: list[str]) -> list[str]:
        return [rule_id.strip().upper() for rule_id in value if rule_id.strip()]

    @field_validator("severity_overrides")
    @classmethod
    def _normalize_override_keys(cls, value: dict[str, Severity]) -> dict[str, Severity]:
        return {k.strip().upper(): v for k, v in value.items()}


class ScanSummary(BaseModel):
    """Aggregated metrics for a completed scan."""

    model_config = ConfigDict(extra="forbid")

    total_findings: int = 0
    counts_by_severity: dict[Severity, int] = Field(
        default_factory=lambda: dict.fromkeys(Severity, 0)
    )
    tools_scanned: int = 0
    resources_scanned: int = 0
    prompts_scanned: int = 0
    fuzz_cases_run: int = 0
    duration_ms: float = Field(default=0.0, ge=0.0)


class ScanResult(BaseModel):
    """Top-level result object produced by ``mcp-audit`` scans and consumed by all reporters."""

    model_config = ConfigDict(extra="forbid")

    mcp_audit_version: str = Field(default="0.1.0")
    target: str
    transport: TransportType | None = None
    snapshot: ServerSnapshot | None = None
    findings: list[Finding] = Field(default_factory=list)
    fuzz_results: list[FuzzCaseResult] = Field(default_factory=list)
    diff_result: DiffResult | None = None
    summary: ScanSummary = Field(default_factory=ScanSummary)
    started_at: datetime = Field(default_factory=_utc_now)
    finished_at: datetime = Field(default_factory=_utc_now)

    def compute_summary(self, duration_ms: float | None = None) -> ScanSummary:
        """Recompute and attach ``ScanSummary`` from current findings, snapshot, and fuzz data."""
        counts: dict[Severity, int] = dict.fromkeys(Severity, 0)
        for finding in self.findings:
            counts[finding.severity] += 1

        computed_duration = (
            duration_ms
            if duration_ms is not None
            else max(0.0, (self.finished_at - self.started_at).total_seconds() * 1000.0)
        )
        self.summary = ScanSummary(
            total_findings=len(self.findings),
            counts_by_severity=counts,
            tools_scanned=len(self.snapshot.tools) if self.snapshot else 0,
            resources_scanned=len(self.snapshot.resources) if self.snapshot else 0,
            prompts_scanned=len(self.snapshot.prompts) if self.snapshot else 0,
            fuzz_cases_run=len(self.fuzz_results),
            duration_ms=round(computed_duration, 2),
        )
        return self.summary

    def should_fail(self, threshold: Severity) -> bool:
        """Return True if any finding meets or exceeds ``threshold``."""
        return any(finding.severity.meets_threshold(threshold) for finding in self.findings)
