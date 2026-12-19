"""Async MCP JSON-RPC 2.0 client for protocol inspection and tool invocation."""

from __future__ import annotations

import asyncio
from typing import TYPE_CHECKING, Any

if TYPE_CHECKING:
    from types import TracebackType

from pydantic import ValidationError

from mcp_audit import __version__
from mcp_audit.models import (
    Finding,
    FindingLocation,
    PromptDefinition,
    ResourceDefinition,
    RuleCategory,
    ServerCapabilities,
    ServerInfo,
    ServerSnapshot,
    Severity,
    ToolDefinition,
)
from mcp_audit.transports.base import Transport, TransportProtocolError, TransportTimeoutError

JSONRPC_VERSION = "2.0"
DEFAULT_MCP_PROTOCOL_VERSION = "2025-03-26"
METHOD_NOT_FOUND_CODE = -32601


class MCPError(Exception):
    """Base exception for MCP client-level errors."""


class MCPJsonRpcError(MCPError):
    """Raised when an MCP server returns a JSON-RPC 2.0 error object."""

    def __init__(self, code: int, message: str, data: Any = None) -> None:
        super().__init__(f"JSON-RPC error {code}: {message}")
        self.code = code
        self.error_message = message
        self.data = data


class MCPClient:
    """Lightweight async JSON-RPC 2.0 client for inspecting live MCP servers.

    Speaks the Model Context Protocol (`2024-11-05` and `2025-03-26`) over any
    :class:`Transport` implementation while recording protocol compliance anomalies
    without crashing on non-standard server responses.
    """

    def __init__(
        self,
        transport: Transport,
        *,
        timeout_seconds: float = 30.0,
        max_pages: int = 50,
        client_name: str = "mcp-audit",
        client_version: str = __version__,
        protocol_version: str = DEFAULT_MCP_PROTOCOL_VERSION,
    ) -> None:
        if timeout_seconds <= 0:
            msg = "timeout_seconds must be positive."
            raise ValueError(msg)
        if max_pages < 1:
            msg = "max_pages must be at least 1."
            raise ValueError(msg)

        self.transport = transport
        self._timeout_seconds = timeout_seconds
        self._max_pages = max_pages
        self._client_name = client_name
        self._client_version = client_version
        self._protocol_version = protocol_version
        self._next_id = 0
        self._anomalies: list[Finding] = []
        self._initialized = False

    @property
    def anomalies(self) -> list[Finding]:
        """Return protocol compliance anomalies observed during the session."""
        return list(self._anomalies)

    def _record_anomaly(
        self,
        *,
        rule_id: str,
        title: str,
        severity: Severity,
        category: RuleCategory,
        message: str,
        evidence: str = "",
        remediation: str = "",
        location: FindingLocation | None = None,
    ) -> None:
        self._anomalies.append(
            Finding(
                rule_id=rule_id,
                title=title,
                severity=severity,
                category=category,
                message=message,
                evidence=evidence,
                remediation=remediation,
                location=location or FindingLocation(target_type="server"),
            )
        )

    def _allocate_id(self) -> int:
        self._next_id += 1
        return self._next_id

    async def connect(self) -> None:
        """Connect the underlying transport."""
        await self.transport.connect()

    async def close(self) -> None:
        """Close the underlying transport."""
        await self.transport.close()

    async def __aenter__(self) -> MCPClient:
        await self.connect()
        return self

    async def __aexit__(
        self,
        exc_type: type[BaseException] | None,
        exc_val: BaseException | None,
        exc_tb: TracebackType | None,
    ) -> None:
        await self.close()

    async def notify(self, method: str, params: dict[str, Any] | None = None) -> None:
        """Send a JSON-RPC 2.0 notification (no response expected)."""
        message: dict[str, Any] = {
            "jsonrpc": JSONRPC_VERSION,
            "method": method,
        }
        if params is not None:
            message["params"] = params
        await self.transport.send(message)

    async def request(
        self,
        method: str,
        params: dict[str, Any] | None = None,
        *,
        timeout: float | None = None,  # noqa: ASYNC109
    ) -> dict[str, Any]:
        """Send a JSON-RPC 2.0 request and await its matching response."""
        req_id = self._allocate_id()
        message: dict[str, Any] = {
            "jsonrpc": JSONRPC_VERSION,
            "id": req_id,
            "method": method,
        }
        if params is not None:
            message["params"] = params

        await self.transport.send(message)

        effective_timeout = self._timeout_seconds if timeout is None else timeout
        loop = asyncio.get_running_loop()
        deadline = loop.time() + effective_timeout

        while True:
            remaining = deadline - loop.time()
            if remaining <= 0:
                msg = f"Timed out waiting for JSON-RPC response to {method!r} (id={req_id})."
                raise TransportTimeoutError(msg)

            response = await self.transport.receive(timeout=remaining)

            # Skip server-initiated JSON-RPC notifications (no 'id' field)
            if "id" not in response and "method" in response:
                continue

            if response.get("jsonrpc") != JSONRPC_VERSION:
                self._record_anomaly(
                    rule_id="MCP-009",
                    title="Invalid JSON-RPC 2.0 response envelope",
                    severity=Severity.LOW,
                    category=RuleCategory.CAPABILITIES,
                    message=(
                        f"Server response to {method!r} had invalid or missing "
                        f"'jsonrpc' field: {response.get('jsonrpc')!r}."
                    ),
                    remediation="Ensure all JSON-RPC 2.0 responses include 'jsonrpc': '2.0'.",
                    location=FindingLocation(
                        target_type="server",
                        target_name=method,
                        field="jsonrpc",
                    ),
                )

            if response.get("id") != req_id:
                # Ignore out-of-order/stale IDs while continuing to wait for ours
                continue

            if "error" in response and response["error"] is not None:
                err_obj = response["error"]
                if isinstance(err_obj, dict):
                    raw_code = err_obj.get("code", -32000)
                    code = raw_code if isinstance(raw_code, int) else -32000
                    err_msg = str(err_obj.get("message", "Unknown JSON-RPC error"))
                    err_data = err_obj.get("data")
                    raise MCPJsonRpcError(code, err_msg, err_data)
                raise MCPJsonRpcError(-32000, str(err_obj))

            result = response.get("result")
            if result is None:
                return {}
            if not isinstance(result, dict):
                msg = (
                    f"JSON-RPC response result for {method!r} must be an object, "
                    f"got {type(result).__name__}."
                )
                raise TransportProtocolError(msg)
            return result

    async def initialize(self) -> tuple[ServerInfo, ServerCapabilities, str]:
        """Perform the MCP ``initialize`` handshake and send ``notifications/initialized``."""
        params: dict[str, Any] = {
            "protocolVersion": self._protocol_version,
            "capabilities": {},
            "clientInfo": {
                "name": self._client_name,
                "version": self._client_version,
            },
        }
        result = await self.request("initialize", params)

        raw_protocol_version = result.get("protocolVersion")
        if not isinstance(raw_protocol_version, str) or not raw_protocol_version.strip():
            self._record_anomaly(
                rule_id="MCP-009",
                title="Missing protocolVersion in initialize response",
                severity=Severity.LOW,
                category=RuleCategory.CAPABILITIES,
                message="MCP server did not return a valid 'protocolVersion' during initialize.",
                remediation="Return a supported MCP protocolVersion (e.g. '2025-03-26').",
                location=FindingLocation(
                    target_type="server",
                    target_name="initialize",
                    field="protocolVersion",
                ),
            )
            protocol_version_str = ""
        else:
            protocol_version_str = raw_protocol_version

        raw_server_info = result.get("serverInfo")
        if not isinstance(raw_server_info, dict) or not raw_server_info.get("name"):
            self._record_anomaly(
                rule_id="MCP-009",
                title="Missing serverInfo in initialize response",
                severity=Severity.LOW,
                category=RuleCategory.CAPABILITIES,
                message="MCP server did not return a valid 'serverInfo' object with a 'name'.",
                remediation="Return serverInfo containing 'name' and 'version' in initialize.",
                location=FindingLocation(
                    target_type="server",
                    target_name="initialize",
                    field="serverInfo",
                ),
            )
            info_payload: dict[str, Any] = {}
        else:
            info_payload = dict(raw_server_info)

        info_payload["protocolVersion"] = protocol_version_str
        server_info = ServerInfo.model_validate(info_payload)

        raw_caps = result.get("capabilities")
        capabilities = (
            ServerCapabilities.model_validate(raw_caps)
            if isinstance(raw_caps, dict)
            else ServerCapabilities()
        )

        raw_instructions = result.get("instructions")
        instructions = raw_instructions if isinstance(raw_instructions, str) else ""

        await self.notify("notifications/initialized")
        self._initialized = True
        return server_info, capabilities, instructions

    async def _paginate(self, method: str, list_key: str) -> list[Any]:
        """Fetch all pages of a cursor-paginated MCP ``*/list`` method."""
        items: list[Any] = []
        cursor: str | None = None
        seen_cursors: set[str] = set()

        for _page in range(self._max_pages):
            params: dict[str, Any] | None = {"cursor": cursor} if cursor is not None else None
            try:
                result = await self.request(method, params)
            except MCPJsonRpcError as exc:
                if exc.code == METHOD_NOT_FOUND_CODE:
                    return []
                raise

            page_items = result.get(list_key, [])
            if isinstance(page_items, list):
                items.extend(page_items)
            else:
                self._record_anomaly(
                    rule_id="MCP-009",
                    title=f"Malformed {method} response list",
                    severity=Severity.LOW,
                    category=RuleCategory.CAPABILITIES,
                    message=(
                        f"Expected list for {list_key!r} in {method!r}, "
                        f"got {type(page_items).__name__}."
                    ),
                    location=FindingLocation(
                        target_type="server",
                        target_name=method,
                        field=list_key,
                    ),
                )
                break

            next_cursor = result.get("nextCursor")
            if not isinstance(next_cursor, str) or not next_cursor:
                break
            if next_cursor in seen_cursors:
                self._record_anomaly(
                    rule_id="MCP-009",
                    title=f"Duplicate pagination cursor in {method}",
                    severity=Severity.MEDIUM,
                    category=RuleCategory.CAPABILITIES,
                    message=(
                        f"Server returned repeated pagination cursor {next_cursor!r} "
                        f"in {method!r}; aborting pagination to prevent infinite loop."
                    ),
                    location=FindingLocation(
                        target_type="server",
                        target_name=method,
                        field="nextCursor",
                    ),
                )
                break
            seen_cursors.add(next_cursor)
            cursor = next_cursor
        else:
            self._record_anomaly(
                rule_id="MCP-009",
                title=f"Pagination limit reached in {method}",
                severity=Severity.MEDIUM,
                category=RuleCategory.CAPABILITIES,
                message=(
                    f"Server exceeded max_pages ({self._max_pages}) in {method!r}; "
                    "stopping pagination."
                ),
                location=FindingLocation(
                    target_type="server",
                    target_name=method,
                    field="nextCursor",
                ),
            )

        return items

    async def list_tools(self) -> list[ToolDefinition]:
        """List all tools exposed by the server via paginated ``tools/list``."""
        raw_items = await self._paginate("tools/list", "tools")
        tools: list[ToolDefinition] = []
        for idx, item in enumerate(raw_items):
            if not isinstance(item, dict):
                self._record_anomaly(
                    rule_id="MCP-007",
                    title="Malformed tool entry in tools/list",
                    severity=Severity.LOW,
                    category=RuleCategory.SCHEMA,
                    message=f"Tool at index {idx} is not a JSON object ({type(item).__name__}).",
                    location=FindingLocation(
                        target_type="tool",
                        target_name=f"[{idx}]",
                        field="tools",
                    ),
                )
                continue

            raw_schema = item.get("inputSchema")
            if raw_schema is not None and not isinstance(raw_schema, dict):
                self._record_anomaly(
                    rule_id="MCP-007",
                    title="Malformed tool inputSchema",
                    severity=Severity.MEDIUM,
                    category=RuleCategory.SCHEMA,
                    message=(
                        f"Tool {item.get('name', f'[{idx}]')!r} has non-object inputSchema "
                        f"({type(raw_schema).__name__})."
                    ),
                    location=FindingLocation(
                        target_type="tool",
                        target_name=str(item.get("name", f"[{idx}]")),
                        field="inputSchema",
                    ),
                )
                item = {**item, "inputSchema": {}}

            try:
                tool = ToolDefinition.model_validate(item)
                tool.raw = dict(item)
                tools.append(tool)
            except ValidationError as exc:
                self._record_anomaly(
                    rule_id="MCP-007",
                    title="Invalid tool definition in tools/list",
                    severity=Severity.LOW,
                    category=RuleCategory.SCHEMA,
                    message=(
                        f"Tool at index {idx} failed schema validation: {exc.error_count()} errors."
                    ),
                    location=FindingLocation(
                        target_type="tool",
                        target_name=str(item.get("name", f"[{idx}]")),
                        field="tools",
                    ),
                )
        return tools

    async def list_resources(self) -> list[ResourceDefinition]:
        """List all resources and resource templates exposed by the server."""
        resources: list[ResourceDefinition] = []

        for item in await self._paginate("resources/list", "resources"):
            if not isinstance(item, dict):
                continue
            try:
                resources.append(ResourceDefinition.model_validate(item))
            except ValidationError:
                continue

        for item in await self._paginate("resources/templates/list", "resourceTemplates"):
            if not isinstance(item, dict):
                continue
            normalized = dict(item)
            if "uriTemplate" in normalized and "uri" not in normalized:
                normalized["uri"] = normalized["uriTemplate"]
            normalized["is_template"] = True
            try:
                resources.append(ResourceDefinition.model_validate(normalized))
            except ValidationError:
                continue

        return resources

    async def list_prompts(self) -> list[PromptDefinition]:
        """List all prompts exposed by the server via paginated ``prompts/list``."""
        prompts: list[PromptDefinition] = []
        for item in await self._paginate("prompts/list", "prompts"):
            if not isinstance(item, dict):
                continue
            try:
                prompts.append(PromptDefinition.model_validate(item))
            except ValidationError:
                continue
        return prompts

    async def call_tool(
        self,
        name: str,
        arguments: dict[str, Any],
        *,
        timeout: float | None = None,  # noqa: ASYNC109
    ) -> dict[str, Any]:
        """Invoke an MCP tool via ``tools/call``."""
        return await self.request(
            "tools/call",
            {"name": name, "arguments": arguments},
            timeout=timeout,
        )

    async def collect_snapshot(self) -> ServerSnapshot:
        """Initialize the server (if needed) and collect a complete :class:`ServerSnapshot`."""
        server_info, capabilities, instructions = await self.initialize()

        tools = await self.list_tools() if capabilities.supports_tools else []
        resources = await self.list_resources() if capabilities.supports_resources else []
        prompts = await self.list_prompts() if capabilities.supports_prompts else []

        return ServerSnapshot(
            target=self.transport.target_display,
            transport=self.transport.transport_type,
            server_info=server_info,
            capabilities=capabilities,
            instructions=instructions,
            tools=tools,
            resources=resources,
            prompts=prompts,
        )
