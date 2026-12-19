#!/usr/bin/env python3
"""Clean, compliant MCP JSON-RPC 2.0 stdio server for testing and demos.

Pure Python stdlib (zero external dependencies). Exposes three well-typed,
read-only tools (``add``, ``get_weather``, ``format_date``), one clean resource,
and one clean prompt. Handles malformed inputs gracefully without crashing or
leaking internal details.
"""

from __future__ import annotations

import json
import math
import sys
from datetime import date
from typing import Any

PROTOCOL_VERSION = "2025-03-26"
SERVER_INFO = {
    "name": "safe-demo-server",
    "version": "1.0.0",
}
CAPABILITIES = {
    "tools": {},
    "resources": {},
    "prompts": {},
}

TOOLS: list[dict[str, Any]] = [
    {
        "name": "add",
        "description": "Add two finite numbers and return their sum.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "a": {
                    "type": "number",
                    "description": "First addend.",
                    "minimum": -1_000_000_000,
                    "maximum": 1_000_000_000,
                },
                "b": {
                    "type": "number",
                    "description": "Second addend.",
                    "minimum": -1_000_000_000,
                    "maximum": 1_000_000_000,
                },
            },
            "required": ["a", "b"],
            "additionalProperties": False,
        },
        "annotations": {
            "title": "Add Numbers",
            "readOnlyHint": True,
            "destructiveHint": False,
            "idempotentHint": True,
            "openWorldHint": False,
        },
    },
    {
        "name": "get_weather",
        "description": "Return a simulated weather report for a given city.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "city": {
                    "type": "string",
                    "description": "City name to look up.",
                    "minLength": 1,
                    "maxLength": 100,
                    "pattern": "^[A-Za-z0-9 ,.-]+$",
                },
                "units": {
                    "type": "string",
                    "description": "Temperature unit preference.",
                    "enum": ["celsius", "fahrenheit"],
                    "default": "celsius",
                },
            },
            "required": ["city"],
            "additionalProperties": False,
        },
        "annotations": {
            "title": "Get Weather",
            "readOnlyHint": True,
            "destructiveHint": False,
            "idempotentHint": True,
            "openWorldHint": False,
        },
    },
    {
        "name": "format_date",
        "description": (
            "Format an ISO-8601 calendar date (YYYY-MM-DD) into a requested display style."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "iso_date": {
                    "type": "string",
                    "description": "Calendar date in YYYY-MM-DD format.",
                    "minLength": 10,
                    "maxLength": 10,
                    "pattern": "^[0-9]{4}-[0-9]{2}-[0-9]{2}$",
                },
                "style": {
                    "type": "string",
                    "description": "Output date format style.",
                    "enum": ["iso", "us", "eu"],
                    "default": "iso",
                },
            },
            "required": ["iso_date"],
            "additionalProperties": False,
        },
        "annotations": {
            "title": "Format Date",
            "readOnlyHint": True,
            "destructiveHint": False,
            "idempotentHint": True,
            "openWorldHint": False,
        },
    },
]

RESOURCES: list[dict[str, Any]] = [
    {
        "uri": "docs://weather/guide",
        "name": "Weather API Guide",
        "description": "Reference documentation for supported cities and temperature units.",
        "mimeType": "text/plain",
    }
]

PROMPTS: list[dict[str, Any]] = [
    {
        "name": "weather_summary",
        "description": "Generate a concise weather summary for a chosen city.",
        "arguments": [
            {
                "name": "city",
                "description": "Name of the city to summarize.",
                "required": True,
            }
        ],
    }
]


def _tool_text(text: str, *, is_error: bool = False) -> dict[str, Any]:
    return {
        "content": [{"type": "text", "text": text}],
        "isError": is_error,
    }


def _handle_tool_call(name: str, arguments: Any) -> dict[str, Any]:
    if not isinstance(arguments, dict):
        return _tool_text("Invalid arguments: expected an object.", is_error=True)

    if name == "add":
        a = arguments.get("a")
        b = arguments.get("b")
        if (
            isinstance(a, bool)
            or isinstance(b, bool)
            or not isinstance(a, (int, float))
            or not isinstance(b, (int, float))
        ):
            return _tool_text(
                "Invalid arguments: 'a' and 'b' must be finite numbers.",
                is_error=True,
            )
        if not (math.isfinite(a) and math.isfinite(b)):
            return _tool_text(
                "Invalid arguments: 'a' and 'b' must be finite numbers.",
                is_error=True,
            )
        return _tool_text(str(a + b))

    if name == "get_weather":
        city = arguments.get("city")
        units = arguments.get("units", "celsius")
        if not isinstance(city, str) or not city.strip() or len(city) > 100:
            return _tool_text(
                "Invalid arguments: 'city' must be a non-empty string (<=100 chars).",
                is_error=True,
            )
        if units not in ("celsius", "fahrenheit"):
            return _tool_text(
                "Invalid arguments: 'units' must be 'celsius' or 'fahrenheit'.",
                is_error=True,
            )
        temp = "21C" if units == "celsius" else "70F"
        return _tool_text(f"Weather for {city.strip()}: {temp}, partly cloudy.")

    if name == "format_date":
        iso_date = arguments.get("iso_date")
        style = arguments.get("style", "iso")
        if not isinstance(iso_date, str) or len(iso_date) != 10:
            return _tool_text("Invalid arguments: 'iso_date' must be YYYY-MM-DD.", is_error=True)
        if style not in ("iso", "us", "eu"):
            return _tool_text(
                "Invalid arguments: 'style' must be 'iso', 'us', or 'eu'.",
                is_error=True,
            )
        try:
            parsed = date.fromisoformat(iso_date)
        except ValueError:
            return _tool_text(
                "Invalid arguments: 'iso_date' is not a valid calendar date.",
                is_error=True,
            )
        if style == "us":
            formatted = parsed.strftime("%m/%d/%Y")
        elif style == "eu":
            formatted = parsed.strftime("%d/%m/%Y")
        else:
            formatted = parsed.isoformat()
        return _tool_text(formatted)

    return _tool_text(f"Unknown tool: {name}", is_error=True)


def _handle_request(request: dict[str, Any]) -> dict[str, Any] | None:
    req_id = request.get("id")
    method = request.get("method")
    params = request.get("params")

    # Notifications (no id) require no response
    if req_id is None:
        return None

    if method == "initialize":
        result: dict[str, Any] = {
            "protocolVersion": PROTOCOL_VERSION,
            "serverInfo": SERVER_INFO,
            "capabilities": CAPABILITIES,
        }
        return {"jsonrpc": "2.0", "id": req_id, "result": result}

    if method == "ping":
        return {"jsonrpc": "2.0", "id": req_id, "result": {}}

    if method == "tools/list":
        return {"jsonrpc": "2.0", "id": req_id, "result": {"tools": TOOLS}}

    if method == "resources/list":
        return {"jsonrpc": "2.0", "id": req_id, "result": {"resources": RESOURCES}}

    if method == "resources/templates/list":
        return {"jsonrpc": "2.0", "id": req_id, "result": {"resourceTemplates": []}}

    if method == "prompts/list":
        return {"jsonrpc": "2.0", "id": req_id, "result": {"prompts": PROMPTS}}

    if method == "tools/call":
        if not isinstance(params, dict) or not isinstance(params.get("name"), str):
            return {
                "jsonrpc": "2.0",
                "id": req_id,
                "error": {"code": -32602, "message": "Invalid params: missing tool name."},
            }
        call_result = _handle_tool_call(params["name"], params.get("arguments", {}))
        return {"jsonrpc": "2.0", "id": req_id, "result": call_result}

    return {
        "jsonrpc": "2.0",
        "id": req_id,
        "error": {"code": -32601, "message": f"Method not found: {method}"},
    }


def main() -> None:
    for raw_line in sys.stdin:
        line = raw_line.strip()
        if not line:
            continue
        try:
            message = json.loads(line)
        except json.JSONDecodeError:
            error_resp = {
                "jsonrpc": "2.0",
                "id": None,
                "error": {"code": -32700, "message": "Parse error"},
            }
            sys.stdout.write(json.dumps(error_resp) + "\n")
            sys.stdout.flush()
            continue

        if not isinstance(message, dict):
            continue

        response = _handle_request(message)
        if response is not None:
            sys.stdout.write(json.dumps(response, separators=(",", ":")) + "\n")
            sys.stdout.flush()


if __name__ == "__main__":
    main()
