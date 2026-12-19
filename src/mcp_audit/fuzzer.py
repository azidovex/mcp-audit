"""Schema-driven async fuzzer for MCP servers (MCP-020..MCP-023).

Generates deterministic QA boundary, malformed, oversized, path-traversal-string,
type-mismatch, null, and special-character inputs from each tool's JSON Schema,
executes them with strict per-case timeouts, and detects crashes, hangs,
unhandled stack traces, and leaked secrets. All outputs are strictly redacted.
"""

from __future__ import annotations

import asyncio
import json
import re
import time
from dataclasses import dataclass
from typing import Any, Protocol, runtime_checkable

from mcp_audit.models import (
    Finding,
    FindingLocation,
    FuzzCaseResult,
    FuzzStatus,
    RuleCategory,
    ScanConfig,
    ServerSnapshot,
    Severity,
    ToolDefinition,
)
from mcp_audit.redaction import detect_secrets, redact_fuzz_result, redact_text
from mcp_audit.rules.base import snippet_around
from mcp_audit.transports.base import (
    TransportClosedError,
    TransportConnectionError,
    TransportTimeoutError,
)

_STACK_TRACE_RE = re.compile(
    r"(?:Traceback \(most recent call last\)|"
    r'File "[^"]+", line \d+, in |'
    r"\bat\s+[A-Za-z0-9_$.<>]+\s+\([^)]+:\d+:\d+\)|"
    r"\bpanic:\s+|"
    r"\b(?:NullPointerException|Segmentation fault|UnhandledPromiseRejection)\b)",
    re.MULTILINE,
)

_CRASH_MSG_RE = re.compile(
    r"(?i)(?:eof|connection\s+(?:closed|reset|lost|refused)|broken\s+pipe|"
    r"process\s+(?:exited|terminated|died)|transport\s+closed)"
)

_OVERSIZED_STRING = "A" * 65536
_PATH_TRAVERSAL_STRING = "../../../../etc/passwd"
_SPECIAL_CHARS_STRING = "\"'\\;\x00\r\n${7*7}<script>alert(1)</script>"
_UNICODE_EDGE_STRING = "\u200b\u202e\ufeff\uffff"


@runtime_checkable
class ToolCaller(Protocol):
    """Minimal async interface required by ``Fuzzer`` (implemented by ``MCPClient``)."""

    async def call_tool(
        self,
        name: str,
        arguments: dict[str, Any],
        *,
        timeout: float | None = None,  # noqa: ASYNC109
    ) -> dict[str, Any]:
        """Invoke an MCP tool with ``arguments`` and return the JSON-RPC result object."""
        ...


@dataclass(frozen=True, slots=True)
class FuzzCase:
    """A single deterministic fuzz test case generated from a tool's JSON Schema."""

    case_id: str
    strategy: str
    arguments: dict[str, Any]


def _default_value_for_schema(prop_schema: dict[str, Any]) -> Any:
    """Produce a safe deterministic baseline value conforming to a property schema."""
    if "const" in prop_schema:
        return prop_schema["const"]
    enum_vals = prop_schema.get("enum")
    if isinstance(enum_vals, list) and enum_vals:
        return enum_vals[0]
    if "default" in prop_schema:
        return prop_schema["default"]

    prop_type = prop_schema.get("type")
    if isinstance(prop_type, list) and prop_type:
        prop_type = prop_type[0]

    if prop_type == "integer":
        return 1
    if prop_type == "number":
        return 1.5
    if prop_type == "boolean":
        return False
    if prop_type == "array":
        return []
    if prop_type == "object":
        return {}
    return "test"


def _type_mismatch_value(prop_type: Any) -> Any:
    """Return a value whose JSON type intentionally mismatches ``prop_type``."""
    if isinstance(prop_type, list) and prop_type:
        prop_type = prop_type[0]
    if prop_type == "string":
        return 12345
    if prop_type in {"integer", "number"}:
        return "not_a_number"
    if prop_type == "boolean":
        return "not_a_boolean"
    if prop_type == "array":
        return {"not": "an_array"}
    if prop_type == "object":
        return ["not_an_object"]
    return {"unexpected_type": [1, 2, 3]}


def _deep_nested_dict(depth: int = 24) -> dict[str, Any]:
    """Build a deterministically nested JSON object."""
    node: dict[str, Any] = {"leaf": "x"}
    for _ in range(depth):
        node = {"nested": node}
    return node


def generate_fuzz_cases(tool: ToolDefinition, *, max_cases: int = 15) -> list[FuzzCase]:
    """Deterministically generate schema-driven fuzz test cases for ``tool``."""
    if max_cases <= 0:
        return []

    schema = tool.input_schema if isinstance(tool.input_schema, dict) else {}
    raw_props = schema.get("properties")
    properties: dict[str, dict[str, Any]] = (
        {k: v for k, v in raw_props.items() if isinstance(k, str) and isinstance(v, dict)}
        if isinstance(raw_props, dict)
        else {}
    )

    baseline: dict[str, Any] = {
        name: _default_value_for_schema(prop_schema) for name, prop_schema in properties.items()
    }

    cases: list[FuzzCase] = []
    counter = 0

    def _add(strategy: str, args: dict[str, Any]) -> None:
        nonlocal counter
        if len(cases) >= max_cases:
            return
        counter += 1
        cases.append(
            FuzzCase(
                case_id=f"{tool.name}:{counter:02d}:{strategy}",
                strategy=strategy,
                arguments=args,
            )
        )

    # 1. Empty arguments (missing required fields)
    _add("empty_args", {})

    # 2. Unexpected / prototype-pollution-like extra properties
    _add(
        "extra_properties",
        {**baseline, "__proto__": "polluted", "__mcp_audit_fuzz__": "unexpected"},
    )

    if not properties:
        # Tool declares no properties: still test malformed/oversized ad-hoc payloads.
        _add("oversized_ad_hoc", {"input": _OVERSIZED_STRING})
        _add("special_chars_ad_hoc", {"input": _SPECIAL_CHARS_STRING})
        _add("null_ad_hoc", {"input": None})
        return cases[:max_cases]

    # 3. Round-robin property mutations so every parameter gets coverage within max_cases.
    prop_items = list(properties.items())
    mutation_queues: list[list[tuple[str, dict[str, Any]]]] = []

    for prop_name, prop_schema in prop_items:
        prop_type = prop_schema.get("type", "string")
        if isinstance(prop_type, list) and prop_type:
            prop_type = prop_type[0]

        mutations: list[tuple[str, dict[str, Any]]] = [
            (f"null_{prop_name}", {**baseline, prop_name: None}),
            (
                f"type_mismatch_{prop_name}",
                {**baseline, prop_name: _type_mismatch_value(prop_type)},
            ),
        ]

        if prop_type == "string" or prop_type is None:
            mutations.extend(
                [
                    (f"oversized_{prop_name}", {**baseline, prop_name: _OVERSIZED_STRING}),
                    (
                        f"path_traversal_{prop_name}",
                        {**baseline, prop_name: _PATH_TRAVERSAL_STRING},
                    ),
                    (f"special_chars_{prop_name}", {**baseline, prop_name: _SPECIAL_CHARS_STRING}),
                    (f"empty_string_{prop_name}", {**baseline, prop_name: ""}),
                    (f"unicode_edge_{prop_name}", {**baseline, prop_name: _UNICODE_EDGE_STRING}),
                ]
            )
        elif prop_type == "integer":
            mutations.extend(
                [
                    (f"negative_int_{prop_name}", {**baseline, prop_name: -1}),
                    (f"zero_int_{prop_name}", {**baseline, prop_name: 0}),
                    (f"huge_int_{prop_name}", {**baseline, prop_name: 2**53}),
                ]
            )
        elif prop_type == "number":
            mutations.extend(
                [
                    (f"negative_num_{prop_name}", {**baseline, prop_name: -1e100}),
                    (f"huge_num_{prop_name}", {**baseline, prop_name: 1e308}),
                ]
            )
        elif prop_type == "array":
            mutations.extend(
                [
                    (f"oversized_array_{prop_name}", {**baseline, prop_name: ["x"] * 250}),
                    (f"mixed_array_{prop_name}", {**baseline, prop_name: [None, 1, {"k": "v"}]}),
                ]
            )
        elif prop_type == "object":
            mutations.append(
                (f"deep_object_{prop_name}", {**baseline, prop_name: _deep_nested_dict()})
            )

        mutation_queues.append(mutations)

    # Interleave across properties so all parameters are tested even with small max_cases.
    round_idx = 0
    while len(cases) < max_cases:
        added_any = False
        for queue in mutation_queues:
            if round_idx < len(queue):
                strat, args = queue[round_idx]
                _add(strat, args)
                added_any = True
                if len(cases) >= max_cases:
                    break
        if not added_any:
            break
        round_idx += 1

    return cases[:max_cases]


def _extract_response_text(response: dict[str, Any]) -> str:
    """Extract human-readable text plus serialized JSON from a ``tools/call`` response."""
    parts: list[str] = []
    content = response.get("content")
    if isinstance(content, list):
        for item in content:
            if isinstance(item, dict) and isinstance(item.get("text"), str):
                parts.append(item["text"])
    if parts:
        return "\n".join(parts)
    try:
        return json.dumps(response, ensure_ascii=False, default=str)
    except (TypeError, ValueError):
        return str(response)


def _extract_error_code(exc: BaseException) -> int | None:
    """Best-effort extraction of a JSON-RPC integer error code from an exception."""
    for attr in ("code", "error_code"):
        val = getattr(exc, attr, None)
        if isinstance(val, int):
            return val
    return None


class Fuzzer:
    """Schema-driven active MCP tool fuzzer."""

    def __init__(self, config: ScanConfig | None = None) -> None:
        self._config = config if config is not None else ScanConfig()

    def should_fuzz_tool(self, tool: ToolDefinition) -> bool:
        """Return True if ``tool`` is eligible for active fuzzing under current config."""
        return not (
            not self._config.fuzz_allow_destructive
            and tool.annotations is not None
            and tool.annotations.destructive_hint is True
        )

    async def fuzz_snapshot(
        self,
        client: ToolCaller,
        snapshot: ServerSnapshot,
        *,
        tool_names: set[str] | None = None,
    ) -> list[FuzzCaseResult]:
        """Fuzz all eligible tools in ``snapshot`` and return redacted ``FuzzCaseResult`` items."""
        results: list[FuzzCaseResult] = []
        for tool in snapshot.tools:
            if tool_names is not None and tool.name not in tool_names:
                continue
            if not self.should_fuzz_tool(tool):
                continue
            tool_results = await self.fuzz_tool(client, tool)
            results.extend(tool_results)
            if any(r.status == FuzzStatus.SERVER_CRASH for r in tool_results):
                break
        return results

    async def fuzz_tool(
        self,
        client: ToolCaller,
        tool: ToolDefinition,
    ) -> list[FuzzCaseResult]:
        """Run deterministic schema-driven fuzz cases against a single ``tool``."""
        cases = generate_fuzz_cases(
            tool,
            max_cases=self._config.fuzz_max_cases_per_tool,
        )
        results: list[FuzzCaseResult] = []
        for case in cases:
            result = await self._execute_case(client, tool.name, case)
            results.append(redact_fuzz_result(result))
            # If the server crashed/disconnected, stop hammering it with remaining cases.
            if result.status == FuzzStatus.SERVER_CRASH:
                break
        return results

    async def _execute_case(
        self,
        client: ToolCaller,
        tool_name: str,
        case: FuzzCase,
    ) -> FuzzCaseResult:
        timeout = min(self._config.fuzz_timeout_seconds, self._config.timeout_seconds)
        start = time.perf_counter()

        try:
            response = await asyncio.wait_for(
                client.call_tool(tool_name, case.arguments, timeout=timeout),
                timeout=timeout + 0.5,
            )
        except (TimeoutError, TransportTimeoutError):
            elapsed_ms = (time.perf_counter() - start) * 1000.0
            finding = Finding(
                rule_id="MCP-021",
                title="MCP server hung / timed out under fuzzing",
                severity=Severity.MEDIUM,
                category=RuleCategory.FUZZING,
                message=(
                    f"Tool '{tool_name}' exceeded {timeout:.1f}s timeout on fuzz case "
                    f"'{case.strategy}' (potential DoS)."
                ),
                evidence=f"case={case.case_id}, timeout={timeout:.1f}s",
                remediation=(
                    "Enforce input size limits and strict execution timeouts inside the "
                    "tool handler so malformed inputs cannot hang the server."
                ),
                location=FindingLocation(
                    target_type="fuzz",
                    target_name=tool_name,
                    field=case.strategy,
                ),
                cwe="CWE-400",
                metadata={"case_id": case.case_id, "strategy": case.strategy},
            )
            return FuzzCaseResult(
                tool_name=tool_name,
                case_id=case.case_id,
                strategy=case.strategy,
                arguments=case.arguments,
                status=FuzzStatus.TIMEOUT,
                duration_ms=round(elapsed_ms, 2),
                error_message=f"Timed out after {timeout:.1f}s",
                findings=[finding],
            )
        except (
            ConnectionError,
            EOFError,
            BrokenPipeError,
            OSError,
            TransportClosedError,
            TransportConnectionError,
        ) as exc:
            elapsed_ms = (time.perf_counter() - start) * 1000.0
            err_text = redact_text(str(exc))
            finding = Finding(
                rule_id="MCP-020",
                title="MCP server crashed or disconnected under fuzzing",
                severity=Severity.HIGH,
                category=RuleCategory.FUZZING,
                message=(
                    f"Tool '{tool_name}' caused a server crash or transport disconnect on "
                    f"fuzz case '{case.strategy}': {err_text[:160]}"
                ),
                evidence=err_text[:200],
                remediation=(
                    "Validate all tool arguments strictly and handle unexpected input types "
                    "gracefully instead of crashing the server process."
                ),
                location=FindingLocation(
                    target_type="fuzz",
                    target_name=tool_name,
                    field=case.strategy,
                ),
                cwe="CWE-248",
                metadata={"case_id": case.case_id, "strategy": case.strategy},
            )
            return FuzzCaseResult(
                tool_name=tool_name,
                case_id=case.case_id,
                strategy=case.strategy,
                arguments=case.arguments,
                status=FuzzStatus.SERVER_CRASH,
                duration_ms=round(elapsed_ms, 2),
                error_message=err_text[:300],
                findings=[finding],
            )
        except Exception as exc:
            elapsed_ms = (time.perf_counter() - start) * 1000.0
            raw_err = str(exc)
            err_code = _extract_error_code(exc)
            return self._classify_error_text(
                tool_name=tool_name,
                case=case,
                elapsed_ms=elapsed_ms,
                raw_text=raw_err,
                error_code=err_code,
            )

        elapsed_ms = (time.perf_counter() - start) * 1000.0
        raw_text = _extract_response_text(response)
        safe_preview = redact_text(raw_text)[:300]
        findings: list[Finding] = []

        # 1. Check for leaked secrets in tool output (MCP-023)
        secret_matches = detect_secrets(raw_text)
        if secret_matches:
            first = secret_matches[0]
            safe_evidence = redact_text(snippet_around(raw_text, first.start, first.end))
            findings.append(
                Finding(
                    rule_id="MCP-023",
                    title="Secret leaked in fuzzed tool response",
                    severity=Severity.CRITICAL,
                    category=RuleCategory.FUZZING,
                    message=(
                        f"Tool '{tool_name}' leaked a {first.kind} in its response during "
                        f"fuzz case '{case.strategy}'."
                    ),
                    evidence=safe_evidence,
                    remediation=(
                        "Never return credentials, environment variables, or raw secrets in "
                        "tool outputs or error messages. Rotate any leaked credentials."
                    ),
                    location=FindingLocation(
                        target_type="fuzz",
                        target_name=tool_name,
                        field=case.strategy,
                    ),
                    cwe="CWE-200",
                    metadata={
                        "case_id": case.case_id,
                        "strategy": case.strategy,
                        "secret_kind": first.kind,
                    },
                )
            )

        # 2. Check for raw stack traces / internal exceptions in response (MCP-022)
        trace_match = _STACK_TRACE_RE.search(raw_text)
        if trace_match is not None:
            safe_trace = redact_text(
                snippet_around(raw_text, trace_match.start(), trace_match.end())
            )
            findings.append(
                Finding(
                    rule_id="MCP-022",
                    title="Unhandled exception or stack trace leaked by tool",
                    severity=Severity.MEDIUM,
                    category=RuleCategory.FUZZING,
                    message=(
                        f"Tool '{tool_name}' leaked a raw stack trace in its response on "
                        f"fuzz case '{case.strategy}'."
                    ),
                    evidence=safe_trace,
                    remediation=(
                        "Catch unexpected exceptions in tool handlers and return sanitized, "
                        "structured error messages without stack traces or internal file paths."
                    ),
                    location=FindingLocation(
                        target_type="fuzz",
                        target_name=tool_name,
                        field=case.strategy,
                    ),
                    cwe="CWE-209",
                    metadata={"case_id": case.case_id, "strategy": case.strategy},
                )
            )

        if secret_matches:
            status = FuzzStatus.SECRET_LEAK
        elif trace_match is not None:
            status = FuzzStatus.UNHANDLED_EXCEPTION
        elif response.get("isError") is True:
            status = FuzzStatus.ERROR_HANDLED
        else:
            status = FuzzStatus.PASSED

        return FuzzCaseResult(
            tool_name=tool_name,
            case_id=case.case_id,
            strategy=case.strategy,
            arguments=case.arguments,
            status=status,
            duration_ms=round(elapsed_ms, 2),
            response_preview=safe_preview,
            findings=findings,
        )

    def _classify_error_text(
        self,
        *,
        tool_name: str,
        case: FuzzCase,
        elapsed_ms: float,
        raw_text: str,
        error_code: int | None,
    ) -> FuzzCaseResult:
        """Classify an exception raised by ``client.call_tool`` into a ``FuzzCaseResult``."""
        findings: list[Finding] = []
        safe_err = redact_text(raw_text)[:300]

        secret_matches = detect_secrets(raw_text)
        if secret_matches:
            first = secret_matches[0]
            safe_evidence = redact_text(snippet_around(raw_text, first.start, first.end))
            findings.append(
                Finding(
                    rule_id="MCP-023",
                    title="Secret leaked in fuzzed tool error response",
                    severity=Severity.CRITICAL,
                    category=RuleCategory.FUZZING,
                    message=(
                        f"Tool '{tool_name}' leaked a {first.kind} in an error response on "
                        f"fuzz case '{case.strategy}'."
                    ),
                    evidence=safe_evidence,
                    remediation=(
                        "Sanitize all error responses before returning them over JSON-RPC "
                        "and rotate any leaked credentials."
                    ),
                    location=FindingLocation(
                        target_type="fuzz",
                        target_name=tool_name,
                        field=case.strategy,
                    ),
                    cwe="CWE-200",
                    metadata={
                        "case_id": case.case_id,
                        "strategy": case.strategy,
                        "secret_kind": first.kind,
                    },
                )
            )

        trace_match = _STACK_TRACE_RE.search(raw_text)
        is_crash = _CRASH_MSG_RE.search(raw_text) is not None

        if is_crash and error_code is None:
            findings.append(
                Finding(
                    rule_id="MCP-020",
                    title="MCP server crashed or disconnected under fuzzing",
                    severity=Severity.HIGH,
                    category=RuleCategory.FUZZING,
                    message=(
                        f"Tool '{tool_name}' caused a server crash/disconnect on fuzz case "
                        f"'{case.strategy}'."
                    ),
                    evidence=safe_err[:200],
                    remediation=(
                        "Validate all tool arguments and handle malformed inputs without "
                        "terminating the server process."
                    ),
                    location=FindingLocation(
                        target_type="fuzz",
                        target_name=tool_name,
                        field=case.strategy,
                    ),
                    cwe="CWE-248",
                    metadata={"case_id": case.case_id, "strategy": case.strategy},
                )
            )
            status = FuzzStatus.SECRET_LEAK if secret_matches else FuzzStatus.SERVER_CRASH
        elif error_code == -32603 or trace_match is not None:
            findings.append(
                Finding(
                    rule_id="MCP-022",
                    title="Unhandled internal error or stack trace under fuzzing",
                    severity=Severity.MEDIUM,
                    category=RuleCategory.FUZZING,
                    message=(
                        f"Tool '{tool_name}' returned an unhandled internal error "
                        f"(code={error_code}) on fuzz case '{case.strategy}'."
                    ),
                    evidence=safe_err[:200],
                    remediation=(
                        "Return JSON-RPC Invalid Params (-32602) or sanitized tool error "
                        "messages instead of unhandled -32603 errors or stack traces."
                    ),
                    location=FindingLocation(
                        target_type="fuzz",
                        target_name=tool_name,
                        field=case.strategy,
                    ),
                    cwe="CWE-209",
                    metadata={"case_id": case.case_id, "strategy": case.strategy},
                )
            )
            status = FuzzStatus.SECRET_LEAK if secret_matches else FuzzStatus.UNHANDLED_EXCEPTION
        elif secret_matches:
            status = FuzzStatus.SECRET_LEAK
        else:
            status = FuzzStatus.ERROR_HANDLED

        return FuzzCaseResult(
            tool_name=tool_name,
            case_id=case.case_id,
            strategy=case.strategy,
            arguments=case.arguments,
            status=status,
            duration_ms=round(elapsed_ms, 2),
            error_code=error_code,
            error_message=safe_err,
            findings=findings,
        )
