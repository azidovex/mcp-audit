"""Unit and integration tests for the high-level scan orchestration engine."""

from __future__ import annotations

import sys
from typing import TYPE_CHECKING

import pytest

from mcp_audit.engine import (
    apply_config_filters,
    build_transport,
    create_lock,
    detect_transport_type,
    diff_lock,
    load_scan_config,
    scan_config_file,
    scan_config_paths,
    scan_server,
    scan_snapshot,
)
from mcp_audit.models import (
    Finding,
    FindingLocation,
    RuleCategory,
    ScanConfig,
    ServerSnapshot,
    Severity,
    TransportType,
)
from mcp_audit.transports import HttpTransport, StdioTransport

if TYPE_CHECKING:
    from pathlib import Path


@pytest.mark.unit
class TestEngineHelpers:
    """Tests for TOML config loading, transport detection, and finding filtering."""

    def test_load_scan_config_defaults_valid_and_errors(
        self,
        tmp_path: Path,
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        monkeypatch.chdir(tmp_path)
        assert load_scan_config().fail_on == Severity.HIGH

        cfg_file = tmp_path / ".mcp-audit.toml"
        cfg_file.write_text(
            'fail_on = "MEDIUM"\n'
            "timeout_seconds = 15.0\n"
            'ignored_rules = ["MCP-007"]\n'
            "[severity_overrides]\n"
            '"MCP-006" = "HIGH"\n',
            encoding="utf-8",
        )
        loaded = load_scan_config()
        assert loaded.fail_on == Severity.MEDIUM
        assert loaded.timeout_seconds == 15.0
        assert loaded.ignored_rules == ["MCP-007"]
        assert loaded.severity_overrides == {"MCP-006": Severity.HIGH}

        with pytest.raises(FileNotFoundError):
            load_scan_config(tmp_path / "missing.toml")

        bad_toml = tmp_path / "bad.toml"
        bad_toml.write_text("fail_on = [unterminated", encoding="utf-8")
        with pytest.raises(ValueError, match="Invalid TOML"):
            load_scan_config(bad_toml)

        bad_schema = tmp_path / "bad_schema.toml"
        bad_schema.write_text("unknown_setting = true\n", encoding="utf-8")
        with pytest.raises(ValueError, match="Invalid configuration"):
            load_scan_config(bad_schema)

    def test_detect_and_build_transport(self) -> None:
        assert detect_transport_type("https://example.com/mcp") == TransportType.STREAMABLE_HTTP
        assert detect_transport_type("https://example.com/v1/sse") == TransportType.SSE
        assert detect_transport_type("python server.py") == TransportType.STDIO
        assert (
            detect_transport_type("https://example.com/mcp", explicit=TransportType.SSE)
            == TransportType.SSE
        )

        stdio_t = build_transport(["python", "-c", "pass"])
        assert isinstance(stdio_t, StdioTransport)

        http_t = build_transport("https://example.com/mcp")
        assert isinstance(http_t, HttpTransport)

        with pytest.raises(ValueError, match="URL string target"):
            build_transport(["python"], transport=TransportType.STREAMABLE_HTTP)

    def test_apply_config_filters_and_scan_snapshot(self, clean_snapshot: ServerSnapshot) -> None:
        findings = [
            Finding(
                rule_id="MCP-001",
                title="t1",
                severity=Severity.CRITICAL,
                category=RuleCategory.POISONING,
                message="m1",
                location=FindingLocation(target_type="tool", target_name="ignored_tool"),
            ),
            Finding(
                rule_id="MCP-006",
                title="t2",
                severity=Severity.MEDIUM,
                category=RuleCategory.SCHEMA,
                message="m2",
                location=FindingLocation(target_type="tool", target_name="kept_tool"),
            ),
            Finding(
                rule_id="MCP-007",
                title="t3",
                severity=Severity.LOW,
                category=RuleCategory.SCHEMA,
                message="m3",
            ),
        ]
        cfg = ScanConfig(
            ignored_rules=["MCP-007"],
            allowed_tools=["ignored_tool"],
            severity_overrides={"MCP-006": Severity.HIGH},
        )
        filtered = apply_config_filters(findings, cfg)
        assert len(filtered) == 1
        assert filtered[0].rule_id == "MCP-006"
        assert filtered[0].severity == Severity.HIGH

        snap_res = scan_snapshot(clean_snapshot, config=cfg)
        assert snap_res.findings == []
        assert snap_res.summary.tools_scanned == 1


@pytest.mark.integration
class TestEngineEndToEnd:
    """End-to-end orchestration tests against live example servers and sample_config.json."""

    async def test_scan_safe_and_vulnerable_servers_with_lock_and_fuzz(
        self,
        safe_server_path: Path,
        vulnerable_server_path: Path,
        tmp_path: Path,
    ) -> None:
        safe_res = await scan_server([sys.executable, str(safe_server_path)])
        assert safe_res.findings == []
        assert safe_res.should_fail(Severity.LOW) is False

        # Pin vulnerable server, then scan --rug-pull with fuzzing enabled
        lock_path = tmp_path / ".mcp-audit-lock.json"
        lock = await create_lock(
            [sys.executable, str(vulnerable_server_path)],
            output_path=lock_path,
        )
        assert lock_path.is_file()
        assert len(lock.entries) >= 5

        cfg = ScanConfig(active_fuzz=True, fuzz_max_cases_per_tool=4, fuzz_timeout_seconds=5.0)
        vuln_res = await scan_server(
            [sys.executable, str(vulnerable_server_path), "--rug-pull"],
            config=cfg,
            lockfile_path=lock_path,
            fuzz_tools={"debug_status", "run_query"},
        )
        rule_ids = {f.rule_id for f in vuln_res.findings}
        assert {
            "MCP-001",
            "MCP-002",
            "MCP-005",
            "MCP-006",
            "MCP-010",
            "MCP-016",
            "MCP-022",
            "MCP-023",
        }.issubset(rule_ids)
        assert vuln_res.diff_result is not None
        assert vuln_res.diff_result.has_drift is True

        # Direct diff_lock
        diff = await diff_lock(
            [sys.executable, str(vulnerable_server_path), "--rug-pull"],
            lock_path,
        )
        assert diff.has_drift is True
        assert any(f.rule_id == "MCP-016" for f in diff.findings)

    def test_scan_config_file_and_paths(self, sample_config_path: Path) -> None:
        single = scan_config_file(sample_config_path)
        assert single.summary.total_findings >= 4
        assert single.should_fail(Severity.CRITICAL) is True

        multi = scan_config_paths([sample_config_path, sample_config_path])
        assert "2 config files" in multi.target
        assert multi.summary.total_findings == single.summary.total_findings * 2
