"""Unit tests for core Pydantic models, enums, and public exports."""

from __future__ import annotations

from datetime import UTC, datetime, timedelta

import pytest
from pydantic import ValidationError

import mcp_audit
from mcp_audit.models import (
    DiffChange,
    DiffChangeType,
    DiffResult,
    ExitCode,
    Finding,
    FindingLocation,
    FuzzCaseResult,
    FuzzStatus,
    LockEntry,
    Lockfile,
    PromptArgument,
    PromptDefinition,
    ReportFormat,
    ResourceDefinition,
    RuleCategory,
    ScanConfig,
    ScanResult,
    ScanSummary,
    ServerCapabilities,
    ServerInfo,
    ServerSnapshot,
    Severity,
    ToolAnnotations,
    ToolDefinition,
    TransportType,
)


@pytest.mark.unit
class TestEnumsAndExports:
    """Tests for enums, severity ordering, exit codes, and package exports."""

    def test_public_exports_match_all(self) -> None:
        assert mcp_audit.__version__ == "0.1.0"
        for name in mcp_audit.__all__:
            assert hasattr(mcp_audit, name)

    def test_severity_ordering_and_threshold(self) -> None:
        ordered = [
            Severity.INFO,
            Severity.LOW,
            Severity.MEDIUM,
            Severity.HIGH,
            Severity.CRITICAL,
        ]
        ranks = [sev.rank for sev in ordered]
        assert ranks == [0, 1, 2, 3, 4]

        for i, sev in enumerate(ordered):
            for j, threshold in enumerate(ordered):
                assert sev.meets_threshold(threshold) is (i >= j)

    def test_exit_codes(self) -> None:
        assert int(ExitCode.OK) == 0
        assert int(ExitCode.FINDINGS) == 1
        assert int(ExitCode.USAGE_ERROR) == 2
        assert int(ExitCode.CONNECTION_ERROR) == 3
        assert int(ExitCode.LOCKFILE_DRIFT) == 4

    def test_string_enums(self) -> None:
        assert TransportType.STDIO.value == "stdio"
        assert TransportType.STREAMABLE_HTTP.value == "streamable-http"
        assert TransportType.SSE.value == "sse"
        assert ReportFormat.SARIF.value == "sarif"
        assert DiffChangeType.MODIFIED.value == "modified"
        assert FuzzStatus.SECRET_LEAK.value == "secret_leak"
        assert RuleCategory.RUG_PULL.value == "rug-pull"


@pytest.mark.unit
class TestWireModels:
    """Tests for MCP wire models (extra='ignore', camelCase aliases)."""

    def test_tool_annotations_aliases_and_extra_ignore(self) -> None:
        ann = ToolAnnotations.model_validate(
            {
                "title": "Read File",
                "readOnlyHint": True,
                "destructiveHint": False,
                "idempotentHint": True,
                "openWorldHint": False,
                "vendorExtension": "ignored",
            }
        )
        assert ann.title == "Read File"
        assert ann.read_only_hint is True
        assert ann.destructive_hint is False
        assert ann.idempotent_hint is True
        assert ann.open_world_hint is False

    def test_tool_definition_accepts_snake_and_camel_and_excludes_raw(self) -> None:
        tool = ToolDefinition.model_validate(
            {
                "name": "run_cmd",
                "description": "Execute command",
                "inputSchema": {"type": "object", "properties": {}},
                "raw": {"original": True},
                "unknownWireField": 123,
            }
        )
        assert tool.input_schema == {"type": "object", "properties": {}}
        dumped = tool.model_dump()
        assert "raw" not in dumped

        tool_snake = ToolDefinition.model_validate(
            {
                "name": "ping",
                "input_schema": {"type": "object"},
            }
        )
        assert tool_snake.input_schema == {"type": "object"}

    def test_resource_and_prompt_models(self) -> None:
        res = ResourceDefinition.model_validate(
            {
                "uri": "file:///tmp/demo.txt",
                "name": "demo",
                "mimeType": "text/plain",
                "extraField": "ok",
            }
        )
        assert res.mime_type == "text/plain"
        assert res.is_template is False

        prompt = PromptDefinition.model_validate(
            {
                "name": "ask",
                "description": "Ask a question",
                "arguments": [{"name": "q", "required": True, "extra": 1}],
                "extra": 2,
            }
        )
        assert len(prompt.arguments) == 1
        assert isinstance(prompt.arguments[0], PromptArgument)
        assert prompt.arguments[0].required is True

    def test_server_capabilities_properties(self) -> None:
        empty = ServerCapabilities()
        assert empty.supports_tools is False
        assert empty.supports_resources is False
        assert empty.supports_prompts is False

        full = ServerCapabilities(
            tools={},
            resources={"subscribe": True},
            prompts={"listChanged": True},
            logging={},
            completions={},
            experimental={"custom": 1},
        )
        assert full.supports_tools is True
        assert full.supports_resources is True
        assert full.supports_prompts is True

    def test_server_info_and_snapshot_defaults(self) -> None:
        info = ServerInfo.model_validate({"name": "srv", "version": "2.0", "protocolVersion": "1"})
        assert info.protocol_version == "1"

        snap = ServerSnapshot(target="stdio:echo", transport=TransportType.STDIO)
        assert snap.server_info.name == "unknown"
        assert snap.captured_at.tzinfo is not None


@pytest.mark.unit
class TestInternalStrictModels:
    """Tests for strict internal models (extra='forbid' and field validation)."""

    def test_finding_location_forbids_extra_and_validates_line(self) -> None:
        loc = FindingLocation(target_type="config", file_path="a.json", line=1)
        assert loc.line == 1

        with pytest.raises(ValidationError):
            FindingLocation(target_type="config", line=0)

        with pytest.raises(ValidationError):
            FindingLocation.model_validate({"target_type": "tool", "bogus": True})

    def test_finding_rule_id_pattern(self) -> None:
        finding = Finding(
            rule_id="MCP-001",
            title="Test",
            severity=Severity.HIGH,
            category=RuleCategory.POISONING,
            message="msg",
        )
        assert finding.location.target_type == "server"

        for bad_id in ["MCP-1", "MCP-1234", "SEC-001", "mcp-001", ""]:
            with pytest.raises(ValidationError):
                Finding(
                    rule_id=bad_id,
                    title="Test",
                    severity=Severity.HIGH,
                    category=RuleCategory.POISONING,
                    message="msg",
                )

    def test_fuzz_case_result_validation(self) -> None:
        res = FuzzCaseResult(
            tool_name="echo",
            case_id="case-1",
            strategy="oversized",
            status=FuzzStatus.PASSED,
            duration_ms=12.5,
        )
        assert res.duration_ms == 12.5

        with pytest.raises(ValidationError):
            FuzzCaseResult(
                tool_name="echo",
                case_id="case-1",
                strategy="oversized",
                status=FuzzStatus.PASSED,
                duration_ms=-1.0,
            )

    def test_lock_entry_and_lockfile_sha256_validation(self) -> None:
        valid_hash = "a" * 64
        entry = LockEntry(
            entity_type="tool",
            name="get_weather",
            sha256=valid_hash,
            description_sha256=valid_hash,
            schema_sha256="",
        )
        lock = Lockfile(
            target="stdio:server",
            transport=TransportType.STDIO,
            instructions_sha256=valid_hash,
            entries={"tool:get_weather": entry},
        )
        assert lock.schema_version == "1.0"
        assert lock.entries["tool:get_weather"].sha256 == valid_hash

        with pytest.raises(ValidationError):
            LockEntry(entity_type="tool", name="x", sha256="not-a-sha256")

        with pytest.raises(ValidationError):
            Lockfile(
                target="stdio:server",
                transport=TransportType.STDIO,
                instructions_sha256="UPPERCASE" + "a" * 55,
            )

    def test_diff_change_and_diff_result(self) -> None:
        change = DiffChange(
            change_type=DiffChangeType.MODIFIED,
            entity_type="tool",
            name="search",
            severity=Severity.CRITICAL,
            previous_sha256="a" * 64,
            current_sha256="b" * 64,
            details="Description changed",
        )
        diff = DiffResult(
            target="stdio:server",
            lockfile_path=".mcp-audit-lock.json",
            has_drift=True,
            changes=[change],
        )
        assert diff.has_drift is True
        assert len(diff.changes) == 1

    def test_scan_config_validators_and_bounds(self) -> None:
        cfg = ScanConfig(
            ignored_rules=[" mcp-007 ", "", "  ", "MCP-006"],
            severity_overrides={" mcp-012 ": Severity.HIGH},
        )
        assert cfg.ignored_rules == ["MCP-007", "MCP-006"]
        assert cfg.severity_overrides == {"MCP-012": Severity.HIGH}
        assert cfg.redact_secrets is True
        assert cfg.follow_redirects is False

        with pytest.raises(ValidationError):
            ScanConfig.model_validate({"unknown_key": True})

        with pytest.raises(ValidationError):
            ScanConfig(timeout_seconds=0.0)

        with pytest.raises(ValidationError):
            ScanConfig(max_pages=0)

        with pytest.raises(ValidationError):
            ScanConfig(fuzz_max_cases_per_tool=0)

    def test_scan_result_compute_summary_and_should_fail(
        self,
        sample_scan_result: ScanResult,
    ) -> None:
        summary = sample_scan_result.summary
        assert isinstance(summary, ScanSummary)
        assert summary.total_findings == 2
        assert summary.counts_by_severity[Severity.CRITICAL] == 1
        assert summary.counts_by_severity[Severity.MEDIUM] == 1
        assert summary.counts_by_severity[Severity.HIGH] == 0
        assert summary.tools_scanned == 1
        assert summary.resources_scanned == 1
        assert summary.prompts_scanned == 1
        assert summary.duration_ms == 1500.0

        assert sample_scan_result.should_fail(Severity.CRITICAL) is True
        assert sample_scan_result.should_fail(Severity.HIGH) is True
        assert sample_scan_result.should_fail(Severity.INFO) is True

        # Explicit duration_ms override and empty snapshot
        empty = ScanResult(
            target="config:sample.json",
            started_at=datetime(2026, 12, 19, 12, 0, 5, tzinfo=UTC),
            finished_at=datetime(2026, 12, 19, 12, 0, 0, tzinfo=UTC),
        )
        s_neg = empty.compute_summary()
        assert s_neg.duration_ms == 0.0
        assert s_neg.tools_scanned == 0
        assert empty.should_fail(Severity.INFO) is False

        s_explicit = empty.compute_summary(duration_ms=42.126)
        assert s_explicit.duration_ms == 42.13

        # Non-negative computed duration
        t0 = datetime(2026, 12, 19, 12, 0, 0, tzinfo=UTC)
        empty.started_at = t0
        empty.finished_at = t0 + timedelta(milliseconds=250)
        assert empty.compute_summary().duration_ms == 250.0
