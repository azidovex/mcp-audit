"""Hardened async JSON-RPC 2.0 transport over Streamable HTTP and legacy SSE."""

from __future__ import annotations

import asyncio
import contextlib
import ipaddress
import json
import socket
from typing import TYPE_CHECKING, Any
from urllib.parse import urljoin, urlsplit, urlunsplit

import httpx

if TYPE_CHECKING:
    from collections.abc import Mapping
    from types import TracebackType

from mcp_audit.models import TransportType
from mcp_audit.transports.base import (
    TransportClosedError,
    TransportConnectionError,
    TransportPayloadTooLargeError,
    TransportProtocolError,
    TransportSSRFError,
    TransportTimeoutError,
    redact_url_for_display,
)

_ALLOWED_SCHEMES: frozenset[str] = frozenset({"http", "https"})
_BLOCKED_METADATA_HOSTS: frozenset[str] = frozenset(
    {
        "metadata.google.internal",
        "metadata.goog",
        "instance-data",
        "instance-data.ec2.internal",
    }
)
_ALWAYS_BLOCKED_NETWORKS: tuple[ipaddress.IPv4Network | ipaddress.IPv6Network, ...] = (
    ipaddress.ip_network("169.254.0.0/16"),  # IPv4 link-local / cloud IMDS (169.254.169.254)
    ipaddress.ip_network("100.64.0.0/10"),  # CGNAT / Alibaba Cloud IMDS (100.100.100.200)
    ipaddress.ip_network("0.0.0.0/8"),  # Unspecified IPv4
    ipaddress.ip_network("fe80::/10"),  # IPv6 link-local
    ipaddress.ip_network("fd00:ec2::254/128"),  # AWS IPv6 IMDS
    ipaddress.ip_network("::/128"),  # Unspecified IPv6
)
_NAT64_WELL_KNOWN_PREFIX = ipaddress.ip_network("64:ff9b::/96")
_NAT64_LOCAL_PREFIX = ipaddress.ip_network("64:ff9b:1::/48")
_CROSS_ORIGIN_STRIP_HEADERS: frozenset[str] = frozenset(
    {
        "authorization",
        "cookie",
        "mcp-session-id",
        "proxy-authorization",
    }
)
_REDIRECT_STATUS_CODES: frozenset[int] = frozenset({301, 302, 303, 307, 308})
_MAX_REDIRECT_HOPS = 5


def _extract_embedded_ips(
    raw_ip: ipaddress.IPv4Address | ipaddress.IPv6Address,
) -> list[ipaddress.IPv4Address | ipaddress.IPv6Address]:
    """Return ``raw_ip`` plus any embedded IPv4 addresses (IPv4-mapped, NAT64, 6to4, Teredo)."""
    candidates: list[ipaddress.IPv4Address | ipaddress.IPv6Address] = [raw_ip]
    if isinstance(raw_ip, ipaddress.IPv6Address):
        if raw_ip.ipv4_mapped is not None:
            candidates.append(raw_ip.ipv4_mapped)
        if raw_ip.sixtofour is not None:
            candidates.append(raw_ip.sixtofour)
        if raw_ip.teredo is not None:
            server_ip, client_ip = raw_ip.teredo
            candidates.append(server_ip)
            candidates.append(client_ip)
        if raw_ip in _NAT64_WELL_KNOWN_PREFIX or raw_ip in _NAT64_LOCAL_PREFIX:
            embedded_v4 = ipaddress.IPv4Address(int(raw_ip) & 0xFFFFFFFF)
            candidates.append(embedded_v4)
    return candidates


def _validate_single_ip(
    parsed: ipaddress.IPv4Address | ipaddress.IPv6Address,
    *,
    allow_private_ips: bool,
) -> None:
    """Validate one parsed IPv4 or IPv6 address against SSRF policy."""
    for net in _ALWAYS_BLOCKED_NETWORKS:
        if parsed.version == net.version and parsed in net:
            msg = f"SSRF guard blocked link-local/metadata IP address: {parsed}"
            raise TransportSSRFError(msg)

    if parsed.is_multicast or parsed.is_unspecified:
        msg = f"SSRF guard blocked non-routable IP address: {parsed}"
        raise TransportSSRFError(msg)

    if not allow_private_ips and (
        parsed.is_private or parsed.is_loopback or parsed.is_link_local or parsed.is_reserved
    ):
        msg = (
            f"SSRF guard blocked private/loopback IP address: {parsed} "
            "(pass allow_private_ips=True for local development/testing)."
        )
        raise TransportSSRFError(msg)


def validate_ip_address(ip_str: str, *, allow_private_ips: bool = False) -> None:
    """Validate an IP address string (and any embedded IPv4 translations) against SSRF policy."""
    try:
        raw_ip = ipaddress.ip_address(ip_str)
    except ValueError as exc:
        msg = f"Invalid IP address in target URL: {ip_str!r}"
        raise TransportSSRFError(msg) from exc

    for candidate in _extract_embedded_ips(raw_ip):
        _validate_single_ip(candidate, allow_private_ips=allow_private_ips)


async def validate_url_ssrf(url: str, *, allow_private_ips: bool = False) -> list[str]:
    """Validate URL scheme, host, and all DNS-resolved IP addresses against SSRF policy.

    Returns the list of validated IP address strings so callers can pin connections and avoid
    DNS rebinding TOCTOU windows.
    """
    parts = urlsplit(url)
    scheme = parts.scheme.lower()
    if scheme not in _ALLOWED_SCHEMES:
        msg = f"SSRF guard blocked unsupported URL scheme: {scheme!r} (only http/https allowed)."
        raise TransportSSRFError(msg)

    hostname = parts.hostname
    if not hostname:
        msg = f"Target URL is missing a hostname: {redact_url_for_display(url)!r}"
        raise TransportSSRFError(msg)

    normalized_host = hostname.rstrip(".").lower()
    if normalized_host in _BLOCKED_METADATA_HOSTS:
        msg = f"SSRF guard blocked cloud metadata hostname: {normalized_host!r}"
        raise TransportSSRFError(msg)

    # Direct IP literal check first (avoids unnecessary DNS lookup)
    try:
        ipaddress.ip_address(normalized_host)
    except ValueError:
        pass
    else:
        validate_ip_address(normalized_host, allow_private_ips=allow_private_ips)
        return [normalized_host]

    port = parts.port or (443 if scheme == "https" else 80)
    loop = asyncio.get_running_loop()
    try:
        addr_infos = await loop.getaddrinfo(hostname, port, type=socket.SOCK_STREAM)
    except socket.gaierror as exc:
        msg = f"DNS resolution failed for {hostname!r}: {exc}"
        raise TransportConnectionError(msg) from exc

    if not addr_infos:
        msg = f"DNS resolution returned no addresses for {hostname!r}."
        raise TransportConnectionError(msg)

    resolved_ips: list[str] = []
    for info in addr_infos:
        sockaddr = info[4]
        ip_str = str(sockaddr[0])
        validate_ip_address(ip_str, allow_private_ips=allow_private_ips)
        if ip_str not in resolved_ips:
            resolved_ips.append(ip_str)
    return resolved_ips


def _origin_of(url: str) -> tuple[str, str, int]:
    """Return canonical ``(scheme, hostname, port)`` tuple for origin comparison."""
    parts = urlsplit(url)
    scheme = parts.scheme.lower()
    host = (parts.hostname or "").rstrip(".").lower()
    port = parts.port or (443 if scheme == "https" else 80)
    return (scheme, host, port)


def _strip_cross_origin_headers(
    headers: dict[str, str],
    previous_url: str,
    next_url: str,
) -> dict[str, str]:
    """Strip sensitive auth/session headers when following a cross-origin redirect."""
    if _origin_of(previous_url) == _origin_of(next_url):
        return dict(headers)
    return {k: v for k, v in headers.items() if k.lower() not in _CROSS_ORIGIN_STRIP_HEADERS}


def _build_pinned_request(
    url: str,
    resolved_ips: list[str],
    headers: dict[str, str],
    *,
    pin_ip: bool,
) -> tuple[str, dict[str, str], dict[str, Any]]:
    """Return ``(request_url, request_headers, request_extensions)`` pinned to a validated IP.

    Pinning eliminates the DNS rebinding TOCTOU gap between ``validate_url_ssrf()`` and the
    actual TCP connect, while preserving ``Host`` and TLS ``sni_hostname``.
    """
    req_headers = dict(headers)
    extensions: dict[str, Any] = {}
    if not pin_ip or not resolved_ips:
        return url, req_headers, extensions

    parts = urlsplit(url)
    hostname = parts.hostname
    if not hostname:
        return url, req_headers, extensions

    # If the URL already uses an IP literal, no rewriting is needed.
    try:
        ipaddress.ip_address(hostname)
    except ValueError:
        pass
    else:
        return url, req_headers, extensions

    pinned_ip = resolved_ips[0]
    formatted_ip = f"[{pinned_ip}]" if ":" in pinned_ip else pinned_ip
    default_port = 443 if parts.scheme.lower() == "https" else 80

    userinfo = ""
    if parts.username is not None:
        userinfo = parts.username
        if parts.password is not None:
            userinfo += f":{parts.password}"
        userinfo += "@"

    port_suffix = f":{parts.port}" if parts.port is not None else ""
    pinned_netloc = f"{userinfo}{formatted_ip}{port_suffix}"
    pinned_url = urlunsplit((parts.scheme, pinned_netloc, parts.path, parts.query, parts.fragment))

    has_host = any(k.lower() == "host" for k in req_headers)
    if not has_host:
        host_header = (
            f"{hostname}:{parts.port}"
            if parts.port is not None and parts.port != default_port
            else hostname
        )
        req_headers["Host"] = host_header

    if parts.scheme.lower() == "https":
        extensions["sni_hostname"] = hostname.encode("idna")

    return pinned_url, req_headers, extensions


def _parse_sse_events(body: str) -> list[tuple[str, str]]:
    """Parse an SSE payload into ``(event_name, data)`` tuples."""
    events: list[tuple[str, str]] = []
    event_name = "message"
    data_lines: list[str] = []

    for raw_line in body.splitlines():
        line = raw_line.rstrip("\r")
        if line == "":
            if data_lines:
                events.append((event_name, "\n".join(data_lines)))
                event_name = "message"
                data_lines = []
            continue
        if line.startswith(":"):
            continue
        if line.startswith("event:"):
            event_name = line[len("event:") :].strip() or "message"
        elif line.startswith("data:"):
            data_value = line[len("data:") :]
            if data_value.startswith(" "):
                data_value = data_value[1:]
            data_lines.append(data_value)

    if data_lines:
        events.append((event_name, "\n".join(data_lines)))
    return events


class HttpTransport:
    """Hardened async MCP transport over Streamable HTTP (2025-03-26) or legacy SSE (2024-11-05).

    Security invariants:
    - Resolves DNS and validates every resolved IP (including IPv4-mapped, NAT64, 6to4, and
      Teredo translations) against SSRF policy before connecting.
    - Pins connections to the validated IP (preserving ``Host`` and TLS SNI) to prevent DNS
      rebinding TOCTOU attacks, and sets ``trust_env=False`` to block proxy env SSRF bypasses.
    - Blocks link-local/cloud metadata IPs unconditionally; blocks private/loopback IPs by default
      unless ``allow_private_ips=True`` is explicitly enabled.
    - Disables blind redirects by default (``follow_redirects=False``); when enabled, validates
      every redirect hop against SSRF policy and strips auth/session headers on cross-origin hops.
    - Enforces strict connect/read/write/pool timeouts and caps response body sizes to
      ``max_response_bytes``.
    """

    def __init__(
        self,
        url: str,
        *,
        transport_type: TransportType = TransportType.STREAMABLE_HTTP,
        headers: Mapping[str, str] | None = None,
        timeout_seconds: float = 30.0,
        connect_timeout_seconds: float = 10.0,
        max_response_bytes: int = 10 * 1024 * 1024,
        allow_private_ips: bool = False,
        follow_redirects: bool = False,
        http_transport: httpx.AsyncBaseTransport | None = None,
    ) -> None:
        if transport_type not in (TransportType.STREAMABLE_HTTP, TransportType.SSE):
            msg = f"HttpTransport does not support transport_type={transport_type!r}."
            raise ValueError(msg)
        if timeout_seconds <= 0:
            msg = "timeout_seconds must be positive."
            raise ValueError(msg)
        if max_response_bytes <= 0:
            msg = "max_response_bytes must be positive."
            raise ValueError(msg)

        self._url = url
        self.transport_type: TransportType = transport_type
        self.target_display: str = redact_url_for_display(url)
        self._headers: dict[str, str] = dict(headers) if headers else {}
        self._timeout_seconds = timeout_seconds
        self._connect_timeout_seconds = connect_timeout_seconds
        self._max_response_bytes = max_response_bytes
        self._allow_private_ips = allow_private_ips
        self._follow_redirects = follow_redirects
        self._custom_http_transport = http_transport

        self._client: httpx.AsyncClient | None = None
        self._session_id: str | None = None
        self._inbox: asyncio.Queue[dict[str, Any]] = asyncio.Queue()
        self._post_url: str = url
        self._sse_task: asyncio.Task[None] | None = None
        self._sse_endpoint_ready: asyncio.Event = asyncio.Event()
        self._sse_error: Exception | None = None
        self._closed = False

    @property
    def session_id(self) -> str | None:
        """Return the ``Mcp-Session-Id`` assigned by the server, if any."""
        return self._session_id

    async def connect(self) -> None:
        """Validate target URL against SSRF policy and initialize the HTTP client."""
        if self._client is not None:
            return

        self._closed = False
        self._sse_error = None
        self._sse_endpoint_ready.clear()

        await validate_url_ssrf(self._url, allow_private_ips=self._allow_private_ips)

        timeout = httpx.Timeout(
            connect=self._connect_timeout_seconds,
            read=self._timeout_seconds,
            write=self._connect_timeout_seconds,
            pool=self._connect_timeout_seconds,
        )
        self._client = httpx.AsyncClient(
            timeout=timeout,
            follow_redirects=False,  # Always enforce redirects manually with SSRF checks
            trust_env=False,  # Prevent HTTP_PROXY/HTTPS_PROXY env vars from bypassing SSRF guard
            transport=self._custom_http_transport,
        )

        if self.transport_type == TransportType.SSE:
            self._sse_task = asyncio.create_task(
                self._run_legacy_sse_loop(),
                name="mcp-audit-sse-reader",
            )
            try:
                await asyncio.wait_for(
                    self._sse_endpoint_ready.wait(),
                    timeout=self._timeout_seconds,
                )
            except TimeoutError as exc:
                await self.close()
                msg = (
                    f"Timed out waiting for SSE endpoint event from {self.target_display} "
                    f"after {self._timeout_seconds}s."
                )
                raise TransportTimeoutError(msg) from exc
            if self._sse_error is not None:
                err = self._sse_error
                await self.close()
                raise err

    async def _run_legacy_sse_loop(self) -> None:
        """Maintain a legacy SSE GET stream, discovering the POST endpoint and queuing messages."""
        assert self._client is not None
        current_url = self._url
        current_headers = {**self._headers, "Accept": "text/event-stream"}
        pin_ip = self._custom_http_transport is None

        try:
            for _hop in range(_MAX_REDIRECT_HOPS + 1):
                resolved_ips = await validate_url_ssrf(
                    current_url,
                    allow_private_ips=self._allow_private_ips,
                )
                req_url, req_headers, extensions = _build_pinned_request(
                    current_url,
                    resolved_ips,
                    current_headers,
                    pin_ip=pin_ip,
                )
                async with self._client.stream(
                    "GET",
                    req_url,
                    headers=req_headers,
                    extensions=extensions or None,
                ) as response:
                    if response.status_code in _REDIRECT_STATUS_CODES:
                        location = response.headers.get("location")
                        if not self._follow_redirects:
                            self._sse_error = TransportSSRFError(
                                f"Redirect ({response.status_code}) blocked by transport policy "
                                "(follow_redirects=False)."
                            )
                            self._sse_endpoint_ready.set()
                            return
                        if not location:
                            self._sse_error = TransportProtocolError(
                                f"HTTP {response.status_code} redirect missing Location header."
                            )
                            self._sse_endpoint_ready.set()
                            return
                        next_url = urljoin(current_url, location)
                        current_headers = _strip_cross_origin_headers(
                            current_headers,
                            current_url,
                            next_url,
                        )
                        current_url = next_url
                        continue

                    if response.status_code >= 400:
                        self._sse_error = TransportConnectionError(
                            f"SSE endpoint {self.target_display} returned HTTP "
                            f"{response.status_code}."
                        )
                        self._sse_endpoint_ready.set()
                        return

                    event_name = "message"
                    data_lines: list[str] = []
                    event_bytes = 0

                    async for raw_line in response.aiter_lines():
                        line = raw_line.rstrip("\r")
                        if line == "":
                            if data_lines:
                                payload = "\n".join(data_lines)
                                await self._handle_sse_event(event_name, payload)
                                event_name = "message"
                                data_lines = []
                                event_bytes = 0
                            continue
                        if line.startswith(":"):
                            continue
                        if line.startswith("event:"):
                            event_name = line[len("event:") :].strip() or "message"
                        elif line.startswith("data:"):
                            data_value = line[len("data:") :]
                            if data_value.startswith(" "):
                                data_value = data_value[1:]
                            event_bytes += len(data_value.encode("utf-8"))
                            if event_bytes > self._max_response_bytes:
                                self._sse_error = TransportPayloadTooLargeError(
                                    f"SSE event exceeded max_response_bytes "
                                    f"({self._max_response_bytes})."
                                )
                                self._sse_endpoint_ready.set()
                                return
                            data_lines.append(data_value)

                    if data_lines:
                        await self._handle_sse_event(event_name, "\n".join(data_lines))

                    if not self._sse_endpoint_ready.is_set():
                        self._sse_error = TransportConnectionError(
                            f"SSE stream from {self.target_display} closed before "
                            "sending an endpoint event."
                        )
                        self._sse_endpoint_ready.set()
                    return

            self._sse_error = TransportSSRFError(
                f"Too many HTTP redirects (>{_MAX_REDIRECT_HOPS}) from {self.target_display}."
            )
            self._sse_endpoint_ready.set()
        except asyncio.CancelledError:
            raise
        except httpx.TimeoutException as exc:
            self._sse_error = TransportTimeoutError(f"SSE stream timed out: {exc}")
            self._sse_endpoint_ready.set()
        except httpx.HTTPError as exc:
            self._sse_error = TransportConnectionError(f"SSE connection error: {exc}")
            self._sse_endpoint_ready.set()
        except Exception as exc:
            self._sse_error = exc
            self._sse_endpoint_ready.set()

    async def _handle_sse_event(self, event_name: str, data: str) -> None:
        """Process a single SSE event from either legacy SSE or Streamable HTTP."""
        if event_name == "endpoint":
            endpoint_url = urljoin(self._url, data.strip())
            await validate_url_ssrf(endpoint_url, allow_private_ips=self._allow_private_ips)
            self._post_url = endpoint_url
            self._sse_endpoint_ready.set()
            return

        if not data.strip():
            return
        try:
            decoded = json.loads(data)
        except json.JSONDecodeError as exc:
            msg = f"Invalid JSON in SSE {event_name!r} event: {exc}"
            raise TransportProtocolError(msg) from exc

        if isinstance(decoded, dict):
            await self._inbox.put(decoded)
        elif isinstance(decoded, list):
            for item in decoded:
                if isinstance(item, dict):
                    await self._inbox.put(item)

    async def _read_bounded_response(self, response: httpx.Response) -> bytes:
        """Stream an HTTP response body while enforcing ``max_response_bytes``."""
        content_length = response.headers.get("content-length")
        if content_length is not None:
            with contextlib.suppress(ValueError):
                declared = int(content_length)
                if declared > self._max_response_bytes:
                    msg = (
                        f"HTTP response Content-Length ({declared} bytes) exceeded "
                        f"max_response_bytes ({self._max_response_bytes})."
                    )
                    raise TransportPayloadTooLargeError(msg)

        buffer = bytearray()
        async for chunk in response.aiter_bytes():
            buffer.extend(chunk)
            if len(buffer) > self._max_response_bytes:
                msg = (
                    f"HTTP response body exceeded max_response_bytes ({self._max_response_bytes})."
                )
                raise TransportPayloadTooLargeError(msg)
        return bytes(buffer)

    async def _post_with_ssrf_and_size_guards(
        self,
        url: str,
        payload: bytes,
        headers: dict[str, str],
    ) -> tuple[int, httpx.Headers, bytes]:
        """POST JSON payload with SSRF checks, IP pinning, and bounded streaming response read."""
        assert self._client is not None
        current_url = url
        current_headers = dict(headers)
        pin_ip = self._custom_http_transport is None

        for _hop in range(_MAX_REDIRECT_HOPS + 1):
            resolved_ips = await validate_url_ssrf(
                current_url,
                allow_private_ips=self._allow_private_ips,
            )
            req_url, req_headers, extensions = _build_pinned_request(
                current_url,
                resolved_ips,
                current_headers,
                pin_ip=pin_ip,
            )
            try:
                async with self._client.stream(
                    "POST",
                    req_url,
                    content=payload,
                    headers=req_headers,
                    extensions=extensions or None,
                ) as response:
                    if response.status_code in _REDIRECT_STATUS_CODES:
                        location = response.headers.get("location")
                        if not self._follow_redirects:
                            msg = (
                                f"Redirect ({response.status_code}) blocked by transport policy "
                                "(follow_redirects=False)."
                            )
                            raise TransportSSRFError(msg)
                        if not location:
                            msg = f"HTTP {response.status_code} redirect missing Location header."
                            raise TransportProtocolError(msg)
                        next_url = urljoin(current_url, location)
                        current_headers = _strip_cross_origin_headers(
                            current_headers,
                            current_url,
                            next_url,
                        )
                        current_url = next_url
                        continue

                    body = await self._read_bounded_response(response)
                    return response.status_code, response.headers, body
            except httpx.TimeoutException as exc:
                msg = (
                    f"HTTP request to {self.target_display} timed out "
                    f"after {self._timeout_seconds}s: {exc}"
                )
                raise TransportTimeoutError(msg) from exc
            except httpx.HTTPError as exc:
                msg = f"HTTP request to {self.target_display} failed: {exc}"
                raise TransportConnectionError(msg) from exc

        msg = f"Too many HTTP redirects (>{_MAX_REDIRECT_HOPS}) from {self.target_display}."
        raise TransportSSRFError(msg)

    async def send(self, message: dict[str, Any]) -> None:
        """Send a JSON-RPC 2.0 message over HTTP POST and enqueue any inline response(s)."""
        if self._client is None or self._closed:
            msg = "Cannot send on a closed or unconnected HttpTransport."
            raise TransportClosedError(msg)

        headers = {
            **self._headers,
            "Content-Type": "application/json",
            "Accept": "application/json, text/event-stream",
        }
        if self._session_id:
            headers["Mcp-Session-Id"] = self._session_id

        payload = json.dumps(message, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
        target_url = self._post_url if self.transport_type == TransportType.SSE else self._url
        status_code, resp_headers, body = await self._post_with_ssrf_and_size_guards(
            target_url,
            payload,
            headers,
        )

        new_session_id = resp_headers.get("mcp-session-id")
        if new_session_id:
            self._session_id = new_session_id

        if status_code == 202 or not body.strip():
            return

        if status_code >= 400:
            preview = body[:300].decode("utf-8", errors="replace")
            msg = f"MCP HTTP server returned status {status_code}: {preview!r}"
            raise TransportProtocolError(msg)

        content_type = resp_headers.get("content-type", "").lower()
        if "text/event-stream" in content_type:
            events = _parse_sse_events(body.decode("utf-8", errors="replace"))
            for event_name, data in events:
                await self._handle_sse_event(event_name, data)
            return

        try:
            decoded = json.loads(body.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            preview = body[:200].decode("utf-8", errors="replace")
            msg = f"Invalid JSON response from MCP HTTP server: {exc} (preview={preview!r})"
            raise TransportProtocolError(msg) from exc

        if isinstance(decoded, dict):
            await self._inbox.put(decoded)
        elif isinstance(decoded, list):
            for item in decoded:
                if isinstance(item, dict):
                    await self._inbox.put(item)
        else:
            msg = f"Expected JSON object or array from HTTP server, got {type(decoded).__name__}."
            raise TransportProtocolError(msg)

    async def receive(self, timeout: float | None = None) -> dict[str, Any]:  # noqa: ASYNC109
        """Dequeue the next JSON-RPC 2.0 message received over HTTP or SSE."""
        if self._closed and self._inbox.empty():
            msg = "Cannot receive on a closed HttpTransport."
            raise TransportClosedError(msg)

        if self._sse_error is not None and self._inbox.empty():
            raise self._sse_error

        effective_timeout = self._timeout_seconds if timeout is None else timeout
        try:
            return await asyncio.wait_for(self._inbox.get(), timeout=effective_timeout)
        except TimeoutError as exc:
            if self._sse_error is not None:
                raise self._sse_error from exc
            msg = f"Timed out waiting for MCP HTTP response after {effective_timeout}s."
            raise TransportTimeoutError(msg) from exc

    async def close(self) -> None:
        """Close the HTTP client and cancel any background SSE reader task."""
        self._closed = True
        if self._sse_task is not None:
            self._sse_task.cancel()
            with contextlib.suppress(asyncio.CancelledError):
                await self._sse_task
            self._sse_task = None

        if self._client is not None:
            await self._client.aclose()
            self._client = None

    async def __aenter__(self) -> HttpTransport:
        await self.connect()
        return self

    async def __aexit__(
        self,
        exc_type: type[BaseException] | None,
        exc_val: BaseException | None,
        exc_tb: TracebackType | None,
    ) -> None:
        await self.close()
