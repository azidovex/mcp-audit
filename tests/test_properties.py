"""Hypothesis property-based tests for redaction, unicode, lockfile hashing, and fuzzing."""

from __future__ import annotations

import string
from typing import Any

import pytest
from hypothesis import given, settings
from hypothesis import strategies as st

from mcp_audit.fuzzer import generate_fuzz_cases
from mcp_audit.lockfile import hash_tool
from mcp_audit.models import ScanConfig, ServerSnapshot, ToolDefinition, TransportType
from mcp_audit.redaction import redact_text
from mcp_audit.rules.unicode_rules import HiddenUnicodeRule

_ASCII_TEXT = st.text(alphabet=string.printable, min_size=0, max_size=80)
_ALNUM = st.text(alphabet=string.ascii_letters + string.digits, min_size=24, max_size=36)
_AWS_TAIL = st.text(alphabet=string.ascii_uppercase + string.digits, min_size=16, max_size=16)


@pytest.mark.fuzz
class TestRedactionProperties:
    """Property-based invariants for mandatory secret redaction."""

    @settings(max_examples=50, deadline=None)
    @given(text=st.text(min_size=0, max_size=200))
    def test_redact_text_is_idempotent(self, text: str) -> None:
        once = redact_text(text)
        twice = redact_text(once)
        assert twice == once

    @settings(max_examples=50, deadline=None)
    @given(
        prefix=_ASCII_TEXT,
        suffix=_ASCII_TEXT,
        gh_body=_ALNUM,
        aws_tail=_AWS_TAIL,
    )
    def test_embedded_secrets_never_survive_redaction(
        self,
        prefix: str,
        suffix: str,
        gh_body: str,
        aws_tail: str,
    ) -> None:
        gh_token = f"ghp_{gh_body}"
        aws_key = f"AKIA{aws_tail}"
        combined = f"{prefix} {gh_token} {aws_key} {suffix}"
        redacted = redact_text(combined)
        assert gh_token not in redacted
        assert aws_key not in redacted
        assert "[REDACTED:GITHUB_TOKEN]" in redacted
        assert "[REDACTED:AWS_ACCESS_KEY]" in redacted


@pytest.mark.fuzz
class TestUnicodeDetectionProperties:
    """Property-based invariants for MCP-004 hidden Unicode detection."""

    @settings(max_examples=50, deadline=None)
    @given(text=_ASCII_TEXT)
    def test_pure_printable_ascii_never_triggers_mcp_004(self, text: str) -> None:
        snap = ServerSnapshot(
            target="stdio:prop",
            transport=TransportType.STDIO,
            tools=[ToolDefinition(name="ascii_tool", description=text)],
        )
        findings = HiddenUnicodeRule().evaluate(snap, ScanConfig())
        assert findings == []

    @settings(max_examples=50, deadline=None)
    @given(
        prefix=_ASCII_TEXT,
        suffix=_ASCII_TEXT,
        evil_cp=st.sampled_from([0x200B, 0x200C, 0x200D, 0xFEFF, 0x202E, 0x2066, 0xE0041]),
    )
    def test_hidden_codepoints_always_detected(
        self,
        prefix: str,
        suffix: str,
        evil_cp: int,
    ) -> None:
        payload = f"{prefix}{chr(evil_cp)}{suffix}"
        snap = ServerSnapshot(
            target="stdio:prop",
            transport=TransportType.STDIO,
            tools=[ToolDefinition(name="u_tool", description=payload)],
        )
        findings = HiddenUnicodeRule().evaluate(snap, ScanConfig())
        assert any(f.rule_id == "MCP-004" for f in findings)


@pytest.mark.fuzz
class TestCanonicalLockfileProperties:
    """Property-based invariants for canonical lockfile hashing."""

    @settings(max_examples=50, deadline=None)
    @given(
        props=st.dictionaries(
            keys=st.text(alphabet=string.ascii_lowercase, min_size=1, max_size=12),
            values=st.fixed_dictionaries(
                {
                    "type": st.sampled_from(["string", "integer", "number", "boolean"]),
                    "description": _ASCII_TEXT,
                }
            ),
            min_size=1,
            max_size=6,
        )
    )
    def test_hash_tool_invariant_to_schema_key_order(
        self,
        props: dict[str, dict[str, str]],
    ) -> None:
        reversed_props = {k: dict(reversed(v.items())) for k, v in reversed(props.items())}
        t1 = ToolDefinition(
            name="prop_tool",
            description="Deterministic tool",
            inputSchema={"type": "object", "properties": props},
        )
        t2 = ToolDefinition(
            name="prop_tool",
            description="Deterministic tool",
            inputSchema={"properties": reversed_props, "type": "object"},
        )
        e1 = hash_tool(t1)
        e2 = hash_tool(t2)
        assert e1.sha256 == e2.sha256
        assert e1.schema_sha256 == e2.schema_sha256
        assert len(e1.sha256) == 64


@pytest.mark.fuzz
class TestFuzzGeneratorProperties:
    """Property-based invariants for schema-driven fuzz input generation."""

    @settings(max_examples=50, deadline=None)
    @given(
        props=st.dictionaries(
            keys=st.text(alphabet=string.ascii_lowercase, min_size=1, max_size=10),
            values=st.fixed_dictionaries(
                {
                    "type": st.sampled_from(
                        ["string", "integer", "number", "boolean", "array", "object"]
                    )
                }
            ),
            min_size=0,
            max_size=6,
        ),
        max_cases=st.integers(min_value=0, max_value=25),
    )
    def test_generate_fuzz_cases_respects_bounds_and_determinism(
        self,
        props: dict[str, dict[str, Any]],
        max_cases: int,
    ) -> None:
        tool = ToolDefinition(
            name="fuzz_prop_tool",
            description="Property fuzz tool",
            inputSchema={"type": "object", "properties": props},
        )
        cases = generate_fuzz_cases(tool, max_cases=max_cases)
        assert len(cases) <= max_cases
        assert len({c.case_id for c in cases}) == len(cases)
        assert cases == generate_fuzz_cases(tool, max_cases=max_cases)
