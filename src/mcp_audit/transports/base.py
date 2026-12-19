"""Base transport protocol, exceptions, and display-redaction helpers."""

from __future__ import annotations

import re
from typing import TYPE_CHECKING, Any, Protocol, runtime_checkable
from urllib.parse import parse_qsl, urlencode, urlsplit, urlunsplit

if TYPE_CHECKING:
    from types import TracebackType

    from mcp_audit.models import TransportType

_SENSITIVE_QUERY_KEYS: frozenset[str] = frozenset(
    {
        "api_key",
        "apikey",
        "auth",
        "authorization",
        "key",
        "password",
        "passwd",
        "secret",
        "token",
        "access_token",
    }
)

_SENSITIVE_ARG_PATTERNS: tuple[re.Pattern[str], ...] = (
    re.compile(r"(--?(?:api[-_]?key|token|secret|password|auth)=)(\S+)", re.IGNORECASE),
    re.compile(r"\b(sk-(?:proj-|ant-|live-|test-)?[A-Za-z0-9_-]{12,})\b"),
    re.compile(r"\b(gh[pousr]_[A-Za-z0-9_]{20,})\b"),
    re.compile(r"\b(AKIA[0-9A-Z]{16})\b"),
)


class TransportError(Exception):
    """Base exception for all MCP transport failures."""


class TransportConnectionError(TransportError):
    """Raised when a transport fails to establish a connection or spawn a server."""


class TransportTimeoutError(TransportError):
    """Raised when a transport read, write, or connect operation exceeds its timeout."""


class TransportClosedError(TransportError):
    """Raised when a transport closes unexpectedly (EOF or process termination)."""


class TransportPayloadTooLargeError(TransportError):
    """Raised when a response frame or body exceeds ``max_response_bytes``."""


class TransportSSRFError(TransportError):
    """Raised when a target URL or resolved IP address is blocked by SSRF policy."""


class TransportProtocolError(TransportError):
    """Raised when a transport receives malformed JSON or invalid framing."""


def redact_url_for_display(url: str) -> str:
    """Return a display-safe URL with embedded credentials and sensitive query params masked."""
    try:
        parts = urlsplit(url)
    except ValueError:
        return "[REDACTED:INVALID_URL]"

    netloc = parts.netloc
    if "@" in netloc:
        _, host_part = netloc.rsplit("@", 1)
        netloc = f"[REDACTED:CREDENTIALS]@{host_part}"

    query = parts.query
    if query:
        pairs = parse_qsl(query, keep_blank_values=True)
        redacted_pairs = [
            (k, "[REDACTED:QUERY_SECRET]" if k.lower() in _SENSITIVE_QUERY_KEYS else v)
            for k, v in pairs
        ]
        query = urlencode(redacted_pairs)

    return urlunsplit((parts.scheme, netloc, parts.path, query, ""))


def redact_arg_for_display(arg: str) -> str:
    """Mask obvious credentials in a CLI argument before storing in ``target_display``."""
    redacted = arg
    for pattern in _SENSITIVE_ARG_PATTERNS:
        if pattern.groups == 2:
            redacted = pattern.sub(r"\1[REDACTED:SECRET]", redacted)
        else:
            redacted = pattern.sub("[REDACTED:SECRET]", redacted)
    return redacted


@runtime_checkable
class Transport(Protocol):
    """Async bidirectional JSON-RPC 2.0 message transport protocol."""

    transport_type: TransportType
    target_display: str

    async def connect(self) -> None:
        """Establish the underlying transport connection."""
        ...

    async def send(self, message: dict[str, Any]) -> None:
        """Send a single JSON-RPC 2.0 message."""
        ...

    async def receive(self, timeout: float | None = None) -> dict[str, Any]:  # noqa: ASYNC109
        """Receive the next JSON-RPC 2.0 message."""
        ...

    async def close(self) -> None:
        """Close the transport and release all OS/network resources."""
        ...

    async def __aenter__(self) -> Transport:
        """Connect and return the transport."""
        ...

    async def __aexit__(
        self,
        exc_type: type[BaseException] | None,
        exc_val: BaseException | None,
        exc_tb: TracebackType | None,
    ) -> None:
        """Ensure the transport is cleanly closed on context exit."""
        ...
