"""Unit and live integration tests for the schema-driven MCP fuzzer."""

from __future__ import annotations

import asyncio
import sys
from typing import TYPE_CHECKING, Any

import pytest

from mcp_audit.client import MCPClient, MCPJsonRpcError
from mcp_audit.fuzzer import Fuzzer, generate_fuzz_cases
from mcp_audit.models import (
    FuzzStatus,
    ScanConfig,
    ServerSnapshot,
    Severity,
    ToolAnnotations,
    ToolDefinition,
)
from mcp_audit.transports import StdioTransport

if TYPE_CHECKING:
    from pathlib import Path


class _FakeCaller:
    """Deterministic fake ToolCaller for unit testing every Fuzzer branch."""

    def __init__(self, handler: Any) -> None:
        self._handler = handler
        self.calls: list[tuple[str, dict[str, Any]]] = []

    async def call_tool(
        self,
        name: str,
        arguments: dict[str, Any],
        *,
        timeout: float | None = None,  # noqa: ASYNC109
    ) -> dict[str, Any]:
        self.calls.append((name, arguments))
        result = self._handler(name, arguments, timeout)
        if asyncio.iscoroutine(result):
            return await result  # type: ignore[no-any-return]
        return result  # type: ignore[no-any-return]


@pytest.mark.unit
class TestFuzzCaseGeneration:
    """Tests for deterministic schema-driven payload generation."""

    def test_generate_fuzz_cases_across_types_and_limits(self) -> None:
        tool = ToolDefinition(
            name="multi_type",
            description="Accepts multiple types",
            inputSchema={
                "type": "object",
                "properties": {
                    "s": {"type": "string"},
                    "i": {"type": "integer"},
                    "n": {"type": "number"},
                    "b": {"type": "boolean"},
                    "a": {"type": "array"},
                    "o": {"type": "object"},
                    "e": {"type": "string", "enum": ["fast", "slow"]},
                    "c": {"const": "fixed"},
                    "d": {"type": "string", "default": "def"},
                },
            },
        )
        assert generate_fuzz_cases(tool, max_cases=0) == []

        cases = generate_fuzz_cases(tool, max_cases=25)
        assert len(cases) == 25
        strategies = {c.strategy for c in cases}
        assert "empty_args" in strategies
        assert "extra_properties" in strategies
        assert any(s.startswith("null_") for s in strategies)
        assert any(s.startswith("type_mismatch_") for s in strategies)

        # Deterministic across runs
        cases_again = generate_fuzz_cases(tool, max_cases=25)
        assert cases == cases_again

    def test_generate_fuzz_cases_for_schemaless_tool(self) -> None:
        tool = ToolDefinition(name="no_props", description="No properties", inputSchema={})
        cases = generate_fuzz_cases(tool, max_cases=10)
        assert len(cases) == 5
        assert {c.strategy for c in cases} == {
            "empty_args",
            "extra_properties",
            "oversized_ad_hoc",
            "special_chars_ad_hoc",
            "null_ad_hoc",
        }


@pytest.mark.unit
class TestFuzzerClassifications:
    """Unit tests for crash, timeout, stack trace, secret leak, and destructive filtering."""

    def test_destructive_tool_filtering(self) -> None:
        destructive = ToolDefinition(
            name="wipe_db",
            description="Wipe database",
            annotations=ToolAnnotations(destructiveHint=True),
        )
        safe = ToolDefinition(
            name="read_db",
            description="Read database",
            annotations=ToolAnnotations(readOnlyHint=True, destructiveHint=False),
        )
        fuzzer_default = Fuzzer(ScanConfig(fuzz_allow_destructive=False))
        assert fuzzer_default.should_fuzz_tool(destructive) is False
        assert fuzzer_default.should_fuzz_tool(safe) is True

        fuzzer_allow = Fuzzer(ScanConfig(fuzz_allow_destructive=True))
        assert fuzzer_allow.should_fuzz_tool(destructive) is True

    async def test_timeout_crash_stacktrace_and_secret_detection(
        self,
        clean_snapshot: ServerSnapshot,
    ) -> None:
        tool = clean_snapshot.tools[0]
        cfg = ScanConfig(fuzz_max_cases_per_tool=3, fuzz_timeout_seconds=0.05)
        fuzzer = Fuzzer(cfg)

        # 1. Timeout -> MCP-021
        async def slow_handler(_n: str, _a: dict[str, Any], _t: float | None) -> dict[str, Any]:
            await asyncio.sleep(2.0)
            return {}

        res_timeout = await fuzzer.fuzz_tool(_FakeCaller(slow_handler), tool)
        assert res_timeout[0].status == FuzzStatus.TIMEOUT
        assert res_timeout[0].findings[0].rule_id == "MCP-021"

        # 2. ConnectionError -> MCP-020 and aborts remaining cases
        def crash_handler(_n: str, _a: dict[str, Any], _t: float | None) -> dict[str, Any]:
            raise ConnectionResetError("connection reset by peer")

        res_crash = await fuzzer.fuzz_tool(_FakeCaller(crash_handler), tool)
        assert len(res_crash) == 1
        assert res_crash[0].status == FuzzStatus.SERVER_CRASH
        assert res_crash[0].findings[0].rule_id == "MCP-020"

        # 3. Response containing secret + stack trace -> MCP-023 + MCP-022, raw secret redacted
        raw_secret = "ghp_FUZZLEAKSECRET1234567890abcdef1234"

        def leak_handler(_n: str, _a: dict[str, Any], _t: float | None) -> dict[str, Any]:
            return {
                "content": [
                    {
                        "type": "text",
                        "text": (
                            f"Traceback (most recent call last):\n"
                            f'  File "/app/server.py", line 42, in run\n'
                            f"token={raw_secret}"
                        ),
                    }
                ]
            }

        res_leak = await fuzzer.fuzz_tool(_FakeCaller(leak_handler), tool)
        assert res_leak[0].status == FuzzStatus.SECRET_LEAK
        rule_ids = {f.rule_id for f in res_leak[0].findings}
        assert rule_ids == {"MCP-022", "MCP-023"}
        assert raw_secret not in res_leak[0].model_dump_json()

        # 4. JSON-RPC -32603 error with secret -> MCP-022 + MCP-023
        def rpc_err_handler(_n: str, _a: dict[str, Any], _t: float | None) -> dict[str, Any]:
            raise MCPJsonRpcError(-32603, f"Internal crash: {raw_secret}")

        res_rpc = await fuzzer.fuzz_tool(_FakeCaller(rpc_err_handler), tool)
        assert res_rpc[0].status == FuzzStatus.SECRET_LEAK
        assert {f.rule_id for f in res_rpc[0].findings} == {"MCP-022", "MCP-023"}
        assert raw_secret not in res_rpc[0].model_dump_json()

        # 5. Graceful isError=True -> ERROR_HANDLED, 0 findings
        def handled_handler(_n: str, _a: dict[str, Any], _t: float | None) -> dict[str, Any]:
            return {"isError": True, "content": [{"type": "text", "text": "Invalid input"}]}

        res_handled = await fuzzer.fuzz_tool(_FakeCaller(handled_handler), tool)
        assert res_handled[0].status == FuzzStatus.ERROR_HANDLED
        assert res_handled[0].findings == []


@pytest.mark.integration
class TestLiveFuzzerIntegration:
    """Live schema-driven fuzzing tests against safe_server.py and vulnerable_server.py."""

    async def test_fuzz_safe_server_has_zero_findings(self, safe_server_path: Path) -> None:
        cfg = ScanConfig(active_fuzz=True, fuzz_max_cases_per_tool=5, fuzz_timeout_seconds=5.0)
        fuzzer = Fuzzer(cfg)
        transport = StdioTransport([sys.executable, str(safe_server_path)], timeout_seconds=10.0)
        async with MCPClient(transport, timeout_seconds=10.0) as client:
            snap = await client.collect_snapshot()
            results = await fuzzer.fuzz_snapshot(client, snap)

        assert len(results) > 0
        all_findings = [f for r in results for f in r.findings]
        assert all_findings == []

    async def test_fuzz_vulnerable_server_detects_secret_leak_and_traceback(
        self,
        vulnerable_server_path: Path,
    ) -> None:
        cfg = ScanConfig(active_fuzz=True, fuzz_max_cases_per_tool=6, fuzz_timeout_seconds=5.0)
        fuzzer = Fuzzer(cfg)
        transport = StdioTransport(
            [sys.executable, str(vulnerable_server_path)],
            timeout_seconds=10.0,
        )
        async with MCPClient(transport, timeout_seconds=10.0) as client:
            snap = await client.collect_snapshot()
            results = await fuzzer.fuzz_snapshot(
                client,
                snap,
                tool_names={"debug_status", "run_query"},
            )

        all_findings = [f for r in results for f in r.findings]
        rule_ids = {f.rule_id for f in all_findings}
        assert "MCP-022" in rule_ids
        assert "MCP-023" in rule_ids
        assert any(f.severity == Severity.CRITICAL for f in all_findings)
