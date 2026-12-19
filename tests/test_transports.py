"""Unit and integration tests for stdio and HTTP/SSE transports."""

from __future__ import annotations

import asyncio
import json
import os
import sys
from typing import TYPE_CHECKING

import httpx
import pytest

from mcp_audit.models import TransportType
from mcp_audit.transports import (
    HttpTransport,
    StdioTransport,
    Transport,
    TransportClosedError,
    TransportConnectionError,
    TransportPayloadTooLargeError,
    TransportProtocolError,
    TransportSSRFError,
    TransportTimeoutError,
    redact_arg_for_display,
    redact_url_for_display,
    validate_ip_address,
    validate_url_ssrf,
)
from mcp_audit.transports.http import _parse_sse_events

if TYPE_CHECKING:
    from pathlib import Path


@pytest.mark.unit
class TestTransportDisplayHelpers:
    """Tests for URL and CLI argument redaction helpers."""

    def test_redact_url_for_display(self) -> None:
        url = "https://user:secretpass@mcp.example.com/rpc?api_key=abc123&mode=fast"
        redacted = redact_url_for_display(url)
        assert "secretpass" not in redacted
        assert "abc123" not in redacted
        assert "[REDACTED:CREDENTIALS]@mcp.example.com" in redacted
        assert "mode=fast" in redacted

        assert redact_url_for_display("http://[invalid") == "[REDACTED:INVALID_URL]"

    def test_redact_arg_for_display(self) -> None:
        assert redact_arg_for_display("--api-key=supersecret") == "--api-key=[REDACTED:SECRET]"
        assert redact_arg_for_display("sk-proj-1234567890abcdef") == "[REDACTED:SECRET]"
        assert redact_arg_for_display("ghp_1234567890abcdef1234567890abcdef") == "[REDACTED:SECRET]"
        assert redact_arg_for_display("AKIAIOSFODNN7EXAMPLE") == "[REDACTED:SECRET]"
        assert redact_arg_for_display("--port=8080") == "--port=8080"

    def test_transport_protocol_conformance(self) -> None:
        stdio = StdioTransport([sys.executable, "-c", "pass"])
        http = HttpTransport("https://127.0.0.1:8080/mcp", allow_private_ips=True)
        assert isinstance(stdio, Transport)
        assert isinstance(http, Transport)


@pytest.mark.integration
class TestStdioTransport:
    """Tests for hardened StdioTransport subprocess handling."""

    def test_init_validation_and_command_parsing(self) -> None:
        with pytest.raises(ValueError, match="must not be empty"):
            StdioTransport("")
        with pytest.raises(ValueError, match="timeout_seconds"):
            StdioTransport(["python"], timeout_seconds=0)
        with pytest.raises(ValueError, match="max_response_bytes"):
            StdioTransport(["python"], max_response_bytes=0)

        t = StdioTransport("python -m my_server --token=secret123")
        assert t.argv == ["python", "-m", "my_server", "--token=secret123"]
        assert "secret123" not in t.target_display
        assert t.pid is None
        assert t.returncode is None

    async def test_no_shell_injection(self, tmp_path: Path) -> None:
        marker = tmp_path / "pwned.txt"
        script = (
            "import json, sys; "
            "print(json.dumps({'jsonrpc': '2.0', 'id': 1, 'result': sys.argv[1:]}), flush=True)"
        )
        injected_arg = f"; touch {marker} && echo pwned"
        async with StdioTransport([sys.executable, "-c", script, injected_arg]) as transport:
            msg = await transport.receive(timeout=5.0)
            assert msg["result"] == [injected_arg]
        assert not marker.exists()

    async def test_sanitized_env_blocks_host_secrets_by_default(
        self,
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        monkeypatch.setenv("AWS_SECRET_ACCESS_KEY", "super-secret-ci-key")
        script = (
            "import json, os; "
            "print(json.dumps({'aws': os.environ.get('AWS_SECRET_ACCESS_KEY'), "
            "'custom': os.environ.get('CUSTOM_OK')}), flush=True)"
        )
        async with StdioTransport(
            [sys.executable, "-c", script],
            env={"CUSTOM_OK": "yes"},
        ) as transport:
            msg = await transport.receive(timeout=5.0)
            assert msg["aws"] is None
            assert msg["custom"] == "yes"

        async with StdioTransport(
            [sys.executable, "-c", script],
            inherit_env=True,
        ) as transport:
            msg = await transport.receive(timeout=5.0)
            assert msg["aws"] == "super-secret-ci-key"

    async def test_round_trip_and_stderr_capture(self) -> None:
        script = (
            "import json, sys\n"
            "sys.stderr.write('booting server\\n'); sys.stderr.flush()\n"
            "for line in sys.stdin:\n"
            "    req = json.loads(line)\n"
            "    sys.stdout.write('\\n')\n"
            "    resp = {'jsonrpc': '2.0', 'id': req['id'], 'result': 'ok'}\n"
            "    sys.stdout.write(json.dumps(resp) + '\\n')\n"
            "    sys.stdout.flush()\n"
        )
        async with StdioTransport([sys.executable, "-c", script], timeout_seconds=5.0) as t:
            assert t.pid is not None
            await t.send({"jsonrpc": "2.0", "id": 1, "method": "ping"})
            resp = await t.receive()
            assert resp == {"jsonrpc": "2.0", "id": 1, "result": "ok"}
            await asyncio.sleep(0.05)
            assert "booting server" in t.stderr_tail

    async def test_oversized_payload_cap(self) -> None:
        script = (
            "import sys; sys.stdout.write('{\"a\":\"' + 'x'*500 + '\"}\\n'); sys.stdout.flush()"
        )
        async with StdioTransport(
            [sys.executable, "-c", script],
            max_response_bytes=128,
            timeout_seconds=5.0,
        ) as t:
            with pytest.raises(TransportPayloadTooLargeError):
                await t.receive()

    async def test_protocol_errors_and_timeout_and_eof(self) -> None:
        # Invalid JSON
        async with StdioTransport([sys.executable, "-c", "print('not json', flush=True)"]) as t:
            with pytest.raises(TransportProtocolError, match="Invalid JSON-RPC frame"):
                await t.receive(timeout=5.0)

        # Non-object JSON
        async with StdioTransport([sys.executable, "-c", "print('[1, 2]', flush=True)"]) as t:
            with pytest.raises(TransportProtocolError, match="Expected JSON object"):
                await t.receive(timeout=5.0)

        # Immediate EOF
        async with StdioTransport([sys.executable, "-c", "pass"]) as t:
            with pytest.raises(TransportClosedError):
                await t.receive(timeout=5.0)

        # Timeout
        async with StdioTransport([sys.executable, "-c", "import time; time.sleep(10)"]) as t:
            with pytest.raises(TransportTimeoutError):
                await t.receive(timeout=0.1)

    async def test_spawn_failure_and_closed_operations(self) -> None:
        t = StdioTransport(["/nonexistent/binary/mcp-audit-test"])
        with pytest.raises(TransportConnectionError):
            await t.connect()
        with pytest.raises(TransportClosedError):
            await t.send({"jsonrpc": "2.0"})
        with pytest.raises(TransportClosedError):
            await t.receive()

    async def test_process_group_teardown_kills_sigterm_ignoring_grandchild(self) -> None:
        # Child ignores SIGTERM and spawns a grandchild that also sleeps.
        script = (
            "import json, signal, subprocess, sys, time\n"
            "signal.signal(signal.SIGTERM, signal.SIG_IGN)\n"
            "child = subprocess.Popen([sys.executable, '-c', 'import time; time.sleep(60)'])\n"
            "print(json.dumps({'child_pid': child.pid}), flush=True)\n"
            "time.sleep(60)\n"
        )
        transport = StdioTransport(
            [sys.executable, "-c", script],
            timeout_seconds=5.0,
            shutdown_grace_seconds=0.15,
        )
        await transport.connect()
        parent_pid = transport.pid
        assert parent_pid is not None
        msg = await transport.receive(timeout=5.0)
        grandchild_pid = int(msg["child_pid"])

        await transport.close()
        await asyncio.sleep(0.1)

        # Both parent and grandchild must be gone (no zombie / orphan leak).
        for pid in (parent_pid, grandchild_pid):
            with pytest.raises(ProcessLookupError):
                os.kill(pid, 0)


@pytest.mark.unit
class TestSSRFAndSSEHelpers:
    """Tests for SSRF IP/URL validation and SSE parsing."""

    @pytest.mark.parametrize(
        "ip_str",
        [
            "169.254.169.254",
            "::ffff:169.254.169.254",
            "100.100.100.200",
            "fd00:ec2::254",
            "fe80::1",
            "0.0.0.0",  # noqa: S104
            "::",
            "224.0.0.1",
            "not-an-ip",
        ],
    )
    def test_always_blocked_ips_rejected_even_with_allow_private(self, ip_str: str) -> None:
        with pytest.raises(TransportSSRFError):
            validate_ip_address(ip_str, allow_private_ips=True)

    @pytest.mark.parametrize("ip_str", ["127.0.0.1", "10.0.0.1", "192.168.1.5", "::1"])
    def test_private_ips_controlled_by_flag(self, ip_str: str) -> None:
        with pytest.raises(TransportSSRFError):
            validate_ip_address(ip_str, allow_private_ips=False)
        validate_ip_address(ip_str, allow_private_ips=True)

    def test_public_ip_allowed(self) -> None:
        validate_ip_address("93.184.216.34", allow_private_ips=False)

    async def test_validate_url_ssrf_schemes_and_metadata_hosts(self) -> None:
        with pytest.raises(TransportSSRFError, match="unsupported URL scheme"):
            await validate_url_ssrf("file:///etc/passwd")
        with pytest.raises(TransportSSRFError, match="missing a hostname"):
            await validate_url_ssrf("http:///path")
        with pytest.raises(TransportSSRFError, match="cloud metadata hostname"):
            await validate_url_ssrf("http://metadata.google.internal/computeMetadata/v1/")
        await validate_url_ssrf("http://127.0.0.1:8080/mcp", allow_private_ips=True)

    def test_parse_sse_events(self) -> None:
        raw = (
            ": keep-alive comment\n"
            "event: endpoint\n"
            "data: /messages?session=1\n\n"
            'data: {"a": 1}\n'
            "data: \n\n"
            "event: message\n"
            'data: {"b": 2}'
        )
        events = _parse_sse_events(raw)
        assert events == [
            ("endpoint", "/messages?session=1"),
            ("message", '{"a": 1}\n'),
            ("message", '{"b": 2}'),
        ]


@pytest.mark.unit
class TestHttpTransport:
    """Tests for HttpTransport Streamable HTTP & legacy SSE using mocked httpx transport."""

    def test_init_validation(self) -> None:
        with pytest.raises(ValueError, match="does not support"):
            HttpTransport("http://127.0.0.1/mcp", transport_type=TransportType.STDIO)
        with pytest.raises(ValueError, match="timeout_seconds"):
            HttpTransport("http://127.0.0.1/mcp", timeout_seconds=-1)
        with pytest.raises(ValueError, match="max_response_bytes"):
            HttpTransport("http://127.0.0.1/mcp", max_response_bytes=0)

    async def test_streamable_http_json_and_session_header(self) -> None:
        seen_sessions: list[str | None] = []

        def handler(request: httpx.Request) -> httpx.Response:
            seen_sessions.append(request.headers.get("mcp-session-id"))
            body = json.loads(request.content.decode("utf-8"))
            if body["method"] == "initialize":
                return httpx.Response(
                    200,
                    json={"jsonrpc": "2.0", "id": body["id"], "result": {"ok": True}},
                    headers={"Mcp-Session-Id": "sess-42"},
                )
            if body["method"] == "notifications/initialized":
                return httpx.Response(202, content=b"")
            return httpx.Response(
                200,
                json=[
                    {"jsonrpc": "2.0", "id": body["id"], "result": {"tools": []}},
                ],
            )

        mock = httpx.MockTransport(handler)
        async with HttpTransport(
            "http://127.0.0.1:8000/mcp",
            allow_private_ips=True,
            http_transport=mock,
        ) as t:
            await t.send({"jsonrpc": "2.0", "id": 1, "method": "initialize"})
            resp1 = await t.receive()
            assert resp1["result"] == {"ok": True}
            assert t.session_id == "sess-42"

            await t.send({"jsonrpc": "2.0", "method": "notifications/initialized"})
            await t.send({"jsonrpc": "2.0", "id": 2, "method": "tools/list"})
            resp2 = await t.receive()
            assert resp2["result"] == {"tools": []}

        assert seen_sessions == [None, "sess-42", "sess-42"]

    async def test_streamable_http_inline_sse_response(self) -> None:
        def handler(_request: httpx.Request) -> httpx.Response:
            sse_body = 'event: message\ndata: {"jsonrpc":"2.0","id":1,"result":{"v":1}}\n\n'
            return httpx.Response(
                200,
                content=sse_body.encode("utf-8"),
                headers={"Content-Type": "text/event-stream"},
            )

        async with HttpTransport(
            "http://127.0.0.1:8000/mcp",
            allow_private_ips=True,
            http_transport=httpx.MockTransport(handler),
        ) as t:
            await t.send({"jsonrpc": "2.0", "id": 1, "method": "ping"})
            assert (await t.receive())["result"] == {"v": 1}

    async def test_redirect_guard_blocks_by_default_and_checks_ssrf_when_enabled(self) -> None:
        def redirect_to_imds(_request: httpx.Request) -> httpx.Response:
            return httpx.Response(
                302,
                headers={"Location": "http://169.254.169.254/latest/meta-data/"},
            )

        async with HttpTransport(
            "http://127.0.0.1:8000/mcp",
            allow_private_ips=True,
            follow_redirects=False,
            http_transport=httpx.MockTransport(redirect_to_imds),
        ) as t:
            with pytest.raises(TransportSSRFError, match="follow_redirects=False"):
                await t.send({"jsonrpc": "2.0", "id": 1, "method": "ping"})

        async with HttpTransport(
            "http://127.0.0.1:8000/mcp",
            allow_private_ips=True,
            follow_redirects=True,
            http_transport=httpx.MockTransport(redirect_to_imds),
        ) as t:
            with pytest.raises(TransportSSRFError, match="link-local/metadata"):
                await t.send({"jsonrpc": "2.0", "id": 1, "method": "ping"})

    async def test_response_size_cap_and_error_handling(self) -> None:
        def oversized_header(_request: httpx.Request) -> httpx.Response:
            return httpx.Response(200, content=b"{}", headers={"Content-Length": "999999"})

        async with HttpTransport(
            "http://127.0.0.1:8000/mcp",
            allow_private_ips=True,
            max_response_bytes=64,
            http_transport=httpx.MockTransport(oversized_header),
        ) as t:
            with pytest.raises(TransportPayloadTooLargeError):
                await t.send({"jsonrpc": "2.0", "id": 1, "method": "ping"})

        def oversized_body(_request: httpx.Request) -> httpx.Response:
            return httpx.Response(200, content=b'{"x":"' + b"a" * 200 + b'"}')

        async with HttpTransport(
            "http://127.0.0.1:8000/mcp",
            allow_private_ips=True,
            max_response_bytes=64,
            http_transport=httpx.MockTransport(oversized_body),
        ) as t:
            with pytest.raises(TransportPayloadTooLargeError):
                await t.send({"jsonrpc": "2.0", "id": 1, "method": "ping"})

        def timeout_handler(_request: httpx.Request) -> httpx.Response:
            raise httpx.ReadTimeout("timed out")

        async with HttpTransport(
            "http://127.0.0.1:8000/mcp",
            allow_private_ips=True,
            http_transport=httpx.MockTransport(timeout_handler),
        ) as t:
            with pytest.raises(TransportTimeoutError):
                await t.send({"jsonrpc": "2.0", "id": 1, "method": "ping"})

        def bad_status(_request: httpx.Request) -> httpx.Response:
            return httpx.Response(500, content=b"internal error")

        async with HttpTransport(
            "http://127.0.0.1:8000/mcp",
            allow_private_ips=True,
            http_transport=httpx.MockTransport(bad_status),
        ) as t:
            with pytest.raises(TransportProtocolError, match="status 500"):
                await t.send({"jsonrpc": "2.0", "id": 1, "method": "ping"})

    async def test_legacy_sse_endpoint_discovery_and_message_delivery(self) -> None:
        posted_urls: list[str] = []

        def handler(request: httpx.Request) -> httpx.Response:
            if request.method == "GET":
                stream_data = (
                    "event: endpoint\n"
                    "data: /messages?sid=abc\n\n"
                    "event: message\n"
                    'data: {"jsonrpc":"2.0","id":1,"result":{"via":"sse"}}\n\n'
                )
                return httpx.Response(
                    200,
                    content=stream_data.encode("utf-8"),
                    headers={"Content-Type": "text/event-stream"},
                )
            posted_urls.append(str(request.url))
            return httpx.Response(202, content=b"")

        async with HttpTransport(
            "http://127.0.0.1:8000/sse",
            transport_type=TransportType.SSE,
            allow_private_ips=True,
            http_transport=httpx.MockTransport(handler),
        ) as t:
            await t.send({"jsonrpc": "2.0", "id": 1, "method": "ping"})
            resp = await t.receive(timeout=2.0)
            assert resp["result"] == {"via": "sse"}

        assert posted_urls == ["http://127.0.0.1:8000/messages?sid=abc"]

    async def test_http_dns_redirects_errors_and_sse_edge_cases(
        self,
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        import socket

        # 1. DNS resolution via mocked getaddrinfo
        loop = asyncio.get_running_loop()

        async def fake_gai_ok(*_args: object, **_kwargs: object) -> list[object]:
            return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.216.34", 443))]

        monkeypatch.setattr(loop, "getaddrinfo", fake_gai_ok)
        await validate_url_ssrf("https://public.example.com/mcp", allow_private_ips=False)

        async def fake_gai_fail(*_args: object, **_kwargs: object) -> list[object]:
            raise socket.gaierror("NXDOMAIN")

        monkeypatch.setattr(loop, "getaddrinfo", fake_gai_fail)
        with pytest.raises(TransportConnectionError, match="DNS resolution failed"):
            await validate_url_ssrf("https://nonexistent.invalid/mcp")

        # 2. Missing Location header & redirect loop > 5 & invalid JSON / non-object JSON
        def missing_loc(_req: httpx.Request) -> httpx.Response:
            return httpx.Response(302)

        async with HttpTransport(
            "http://127.0.0.1:8000/mcp",
            allow_private_ips=True,
            follow_redirects=True,
            http_transport=httpx.MockTransport(missing_loc),
        ) as t:
            with pytest.raises(TransportProtocolError, match="missing Location"):
                await t.send({"jsonrpc": "2.0", "id": 1, "method": "ping"})

        def endless_redir(_req: httpx.Request) -> httpx.Response:
            return httpx.Response(302, headers={"Location": "http://127.0.0.1:8000/mcp"})

        async with HttpTransport(
            "http://127.0.0.1:8000/mcp",
            allow_private_ips=True,
            follow_redirects=True,
            http_transport=httpx.MockTransport(endless_redir),
        ) as t:
            with pytest.raises(TransportSSRFError, match="Too many HTTP redirects"):
                await t.send({"jsonrpc": "2.0", "id": 1, "method": "ping"})

        def bad_json(_req: httpx.Request) -> httpx.Response:
            return httpx.Response(200, content=b"not-json")

        async with HttpTransport(
            "http://127.0.0.1:8000/mcp",
            allow_private_ips=True,
            http_transport=httpx.MockTransport(bad_json),
        ) as t:
            with pytest.raises(TransportProtocolError, match="Invalid JSON"):
                await t.send({"jsonrpc": "2.0", "id": 1, "method": "ping"})

        def scalar_json(_req: httpx.Request) -> httpx.Response:
            return httpx.Response(200, content=b"42")

        async with HttpTransport(
            "http://127.0.0.1:8000/mcp",
            allow_private_ips=True,
            http_transport=httpx.MockTransport(scalar_json),
        ) as t:
            with pytest.raises(TransportProtocolError, match="Expected JSON object"):
                await t.send({"jsonrpc": "2.0", "id": 1, "method": "ping"})
            with pytest.raises(TransportTimeoutError):
                await t.receive(timeout=0.05)

        # Closed send/receive
        with pytest.raises(TransportClosedError):
            await t.send({"jsonrpc": "2.0"})
        with pytest.raises(TransportClosedError):
            await t.receive()

        # 3. Legacy SSE HTTP 500 error on connect
        def sse_500(_req: httpx.Request) -> httpx.Response:
            return httpx.Response(500, content=b"fail")

        sse_t = HttpTransport(
            "http://127.0.0.1:8000/sse",
            transport_type=TransportType.SSE,
            allow_private_ips=True,
            http_transport=httpx.MockTransport(sse_500),
        )
        with pytest.raises(TransportConnectionError, match="HTTP 500"):
            await sse_t.connect()
