"""Hardened async JSON-RPC 2.0 subprocess transport over newline-delimited stdio."""

from __future__ import annotations

import asyncio
import contextlib
import json
import os
import shlex
import signal
from typing import TYPE_CHECKING, Any

if TYPE_CHECKING:
    from collections.abc import Mapping, Sequence
    from pathlib import Path
    from types import TracebackType

from mcp_audit.models import TransportType
from mcp_audit.transports.base import (
    TransportClosedError,
    TransportConnectionError,
    TransportPayloadTooLargeError,
    TransportProtocolError,
    TransportTimeoutError,
    redact_arg_for_display,
)

DEFAULT_SAFE_ENV_KEYS: frozenset[str] = frozenset(
    {
        "CONDA_PREFIX",
        "HOME",
        "LANG",
        "LC_ALL",
        "LC_CTYPE",
        "LOGNAME",
        "NODE_PATH",
        "PATH",
        "PYTHONPATH",
        "TEMP",
        "TERM",
        "TMP",
        "TMPDIR",
        "USER",
        "VIRTUAL_ENV",
    }
)

_MAX_STDERR_CAPTURE_BYTES = 8192
_READ_CHUNK_BYTES = 65536


def _build_sanitized_env(
    extra_env: Mapping[str, str] | None = None,
    *,
    inherit_env: bool = False,
) -> dict[str, str]:
    """Construct a sanitized child environment that avoids leaking host secrets."""
    if inherit_env:
        child_env = dict(os.environ)
    else:
        child_env = {k: v for k, v in os.environ.items() if k in DEFAULT_SAFE_ENV_KEYS}

    if extra_env:
        child_env.update(extra_env)
    return child_env


def _parse_command(command: str | Sequence[str]) -> list[str]:
    """Parse a command string or sequence into an argv list without using a shell."""
    argv = shlex.split(command) if isinstance(command, str) else [str(part) for part in command]

    if not argv:
        msg = "StdioTransport command must not be empty."
        raise ValueError(msg)
    return argv


class StdioTransport:
    """Safe async subprocess transport for newline-delimited JSON-RPC 2.0 over stdio.

    Security invariants:
    - Never invokes a shell (always uses ``asyncio.create_subprocess_exec``).
    - Spawns the child in a new POSIX session / process group (``start_new_session=True``).
    - Tears down the entire process group with SIGTERM -> grace wait -> SIGKILL on close.
    - Sanitizes child environment variables by default to prevent leaking host/CI secrets.
    - Caps inbound line sizes to ``max_response_bytes`` to prevent memory-exhaustion DoS.
    """

    def __init__(
        self,
        command: str | Sequence[str],
        *,
        env: Mapping[str, str] | None = None,
        inherit_env: bool = False,
        cwd: str | Path | None = None,
        timeout_seconds: float = 30.0,
        max_response_bytes: int = 10 * 1024 * 1024,
        shutdown_grace_seconds: float = 2.0,
    ) -> None:
        if timeout_seconds <= 0:
            msg = "timeout_seconds must be positive."
            raise ValueError(msg)
        if max_response_bytes <= 0:
            msg = "max_response_bytes must be positive."
            raise ValueError(msg)

        self._argv: list[str] = _parse_command(command)
        self._extra_env: dict[str, str] | None = dict(env) if env is not None else None
        self._inherit_env = inherit_env
        self._cwd = str(cwd) if cwd is not None else None
        self._timeout_seconds = timeout_seconds
        self._max_response_bytes = max_response_bytes
        self._shutdown_grace_seconds = shutdown_grace_seconds

        self.transport_type: TransportType = TransportType.STDIO
        safe_argv = [redact_arg_for_display(part) for part in self._argv]
        self.target_display: str = f"stdio:{shlex.join(safe_argv)}"

        self._process: asyncio.subprocess.Process | None = None
        self._pgid: int | None = None
        self._read_buffer = bytearray()
        self._stderr_buffer = bytearray()
        self._stderr_task: asyncio.Task[None] | None = None
        self._closed = False

    @property
    def argv(self) -> list[str]:
        """Return a copy of the parsed command argv."""
        return list(self._argv)

    @property
    def pid(self) -> int | None:
        """Return the child PID if running, otherwise None."""
        return self._process.pid if self._process is not None else None

    @property
    def returncode(self) -> int | None:
        """Return the child process exit code if terminated, otherwise None."""
        return self._process.returncode if self._process is not None else None

    @property
    def stderr_tail(self) -> str:
        """Return up to the last 8 KiB of child stderr decoded as UTF-8."""
        return self._stderr_buffer.decode("utf-8", errors="replace")

    async def connect(self) -> None:
        """Spawn the MCP server subprocess in an isolated process group."""
        if self._process is not None:
            return

        self._closed = False
        self._read_buffer.clear()
        self._stderr_buffer.clear()
        child_env = _build_sanitized_env(self._extra_env, inherit_env=self._inherit_env)

        try:
            self._process = await asyncio.create_subprocess_exec(
                *self._argv,
                stdin=asyncio.subprocess.PIPE,
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.PIPE,
                env=child_env,
                cwd=self._cwd,
                start_new_session=True,
            )
        except OSError as exc:
            msg = f"Failed to spawn MCP stdio server ({self.target_display}): {exc}"
            raise TransportConnectionError(msg) from exc

        if os.name == "posix":
            with contextlib.suppress(ProcessLookupError, PermissionError, OSError):
                self._pgid = os.getpgid(self._process.pid)

        if self._process.stderr is not None:
            self._stderr_task = asyncio.create_task(
                self._drain_stderr(self._process.stderr),
                name=f"mcp-audit-stderr-{self._process.pid}",
            )

    async def _drain_stderr(self, stream: asyncio.StreamReader) -> None:
        """Continuously drain child stderr into a bounded ring buffer to prevent pipe deadlock."""
        try:
            while True:
                chunk = await stream.read(4096)
                if not chunk:
                    break
                self._stderr_buffer.extend(chunk)
                if len(self._stderr_buffer) > _MAX_STDERR_CAPTURE_BYTES:
                    overflow = len(self._stderr_buffer) - _MAX_STDERR_CAPTURE_BYTES
                    del self._stderr_buffer[:overflow]
        except asyncio.CancelledError:
            raise
        except OSError:
            return

    async def send(self, message: dict[str, Any]) -> None:
        """Serialize and write a newline-delimited JSON-RPC 2.0 message to child stdin."""
        proc = self._process
        if proc is None or proc.stdin is None or self._closed:
            msg = "Cannot send on a closed or unconnected StdioTransport."
            raise TransportClosedError(msg)
        if proc.returncode is not None:
            msg = f"MCP stdio server already exited with code {proc.returncode}."
            raise TransportClosedError(msg)

        payload = (json.dumps(message, separators=(",", ":"), ensure_ascii=False) + "\n").encode(
            "utf-8"
        )
        try:
            proc.stdin.write(payload)
            await asyncio.wait_for(proc.stdin.drain(), timeout=self._timeout_seconds)
        except TimeoutError as exc:
            msg = f"Timed out writing to MCP stdio server after {self._timeout_seconds}s."
            raise TransportTimeoutError(msg) from exc
        except (BrokenPipeError, ConnectionResetError, OSError) as exc:
            msg = f"Failed writing to MCP stdio server stdin: {exc}"
            raise TransportClosedError(msg) from exc

    async def _read_bounded_line(self, stream: asyncio.StreamReader) -> bytes:
        """Read a single newline-delimited frame while enforcing ``max_response_bytes``."""
        while True:
            newline_idx = self._read_buffer.find(b"\n")
            if newline_idx != -1:
                line = bytes(self._read_buffer[:newline_idx])
                del self._read_buffer[: newline_idx + 1]
                if len(line) > self._max_response_bytes:
                    msg = (
                        f"MCP stdio response line ({len(line)} bytes) exceeded "
                        f"max_response_bytes ({self._max_response_bytes})."
                    )
                    raise TransportPayloadTooLargeError(msg)
                return line

            if len(self._read_buffer) > self._max_response_bytes:
                self._read_buffer.clear()
                msg = (
                    f"MCP stdio response exceeded max_response_bytes ({self._max_response_bytes})."
                )
                raise TransportPayloadTooLargeError(msg)

            remaining = self._max_response_bytes - len(self._read_buffer) + 1
            read_size = min(_READ_CHUNK_BYTES, remaining)
            chunk = await stream.read(read_size)
            if not chunk:
                if self._read_buffer:
                    line = bytes(self._read_buffer)
                    self._read_buffer.clear()
                    if len(line) > self._max_response_bytes:
                        msg = (
                            f"MCP stdio response exceeded max_response_bytes "
                            f"({self._max_response_bytes})."
                        )
                        raise TransportPayloadTooLargeError(msg)
                    return line

                proc = self._process
                exit_code = proc.returncode if proc is not None else None
                stderr_hint = self.stderr_tail.strip()
                detail = f"exit_code={exit_code}"
                if stderr_hint:
                    detail += f", stderr={stderr_hint[-300:]!r}"
                msg = f"MCP stdio server closed stdout unexpectedly ({detail})."
                raise TransportClosedError(msg)

            self._read_buffer.extend(chunk)

    async def receive(self, timeout: float | None = None) -> dict[str, Any]:  # noqa: ASYNC109
        """Read and parse the next JSON-RPC 2.0 message from child stdout."""
        proc = self._process
        if proc is None or proc.stdout is None or self._closed:
            msg = "Cannot receive on a closed or unconnected StdioTransport."
            raise TransportClosedError(msg)

        effective_timeout = self._timeout_seconds if timeout is None else timeout
        loop = asyncio.get_running_loop()
        deadline = loop.time() + effective_timeout

        while True:
            remaining = deadline - loop.time()
            if remaining <= 0:
                msg = f"Timed out waiting for MCP stdio response after {effective_timeout}s."
                raise TransportTimeoutError(msg)

            try:
                raw_line = await asyncio.wait_for(
                    self._read_bounded_line(proc.stdout),
                    timeout=remaining,
                )
            except TimeoutError as exc:
                msg = f"Timed out waiting for MCP stdio response after {effective_timeout}s."
                raise TransportTimeoutError(msg) from exc

            stripped = raw_line.strip()
            if not stripped:
                continue

            try:
                decoded = json.loads(stripped.decode("utf-8"))
            except (UnicodeDecodeError, json.JSONDecodeError) as exc:
                preview = stripped[:200].decode("utf-8", errors="replace")
                msg = f"Invalid JSON-RPC frame from stdio server: {exc} (preview={preview!r})"
                raise TransportProtocolError(msg) from exc

            if not isinstance(decoded, dict):
                msg = f"Expected JSON object from stdio server, got {type(decoded).__name__}."
                raise TransportProtocolError(msg)

            return decoded

    async def close(self) -> None:
        """Terminate the entire child process group cleanly and reap the process."""
        self._closed = True
        proc = self._process
        pgid = self._pgid
        self._process = None
        self._pgid = None

        if proc is not None and proc.stdin is not None and not proc.stdin.is_closing():
            with contextlib.suppress(OSError):
                proc.stdin.close()

        if proc is not None or pgid is not None:
            await self._terminate_process_group(proc, pgid)

        if self._stderr_task is not None:
            self._stderr_task.cancel()
            with contextlib.suppress(asyncio.CancelledError):
                await self._stderr_task
            self._stderr_task = None

    @staticmethod
    def _is_pgid_alive(pgid: int) -> bool:
        """Return True if any process in POSIX process group ``pgid`` still exists."""
        if os.name != "posix":
            return False
        try:
            os.killpg(pgid, 0)
        except ProcessLookupError:
            return False
        except PermissionError:
            return True
        except OSError:
            return False
        return True

    async def _wait_for_group_exit(
        self,
        proc: asyncio.subprocess.Process | None,
        pgid: int | None,
        grace_seconds: float,
    ) -> bool:
        """Wait up to ``grace_seconds`` for both ``proc`` and its process group to exit."""
        loop = asyncio.get_running_loop()
        deadline = loop.time() + grace_seconds

        if proc is not None and proc.returncode is None:
            remaining = max(0.0, deadline - loop.time())
            try:
                await asyncio.wait_for(proc.wait(), timeout=remaining)
            except TimeoutError:
                return False

        if pgid is None:
            return True

        while self._is_pgid_alive(pgid):
            if loop.time() >= deadline:
                return False
            await asyncio.sleep(0.025)
        return True

    async def _terminate_process_group(
        self,
        proc: asyncio.subprocess.Process | None,
        pgid: int | None,
    ) -> None:
        """Send SIGTERM to the entire process group, wait briefly, then SIGKILL if any survive."""
        if pgid is None and proc is not None and os.name == "posix":
            with contextlib.suppress(ProcessLookupError, PermissionError, OSError):
                pgid = os.getpgid(proc.pid)

        # Step 1: SIGTERM the whole process group (even if parent already exited)
        if pgid is not None:
            with contextlib.suppress(ProcessLookupError, PermissionError, OSError):
                os.killpg(pgid, signal.SIGTERM)
        elif proc is not None and proc.returncode is None:
            with contextlib.suppress(ProcessLookupError, OSError):
                proc.terminate()

        # Step 2: Grace wait until parent AND all grandchildren in pgid have exited
        if await self._wait_for_group_exit(proc, pgid, self._shutdown_grace_seconds):
            return

        # Step 3: Escalate to SIGKILL for any stubborn parent or grandchild processes
        if pgid is not None:
            with contextlib.suppress(ProcessLookupError, PermissionError, OSError):
                os.killpg(pgid, signal.SIGKILL)
        elif proc is not None and proc.returncode is None:
            with contextlib.suppress(ProcessLookupError, OSError):
                proc.kill()

        if proc is not None and proc.returncode is None:
            with contextlib.suppress(OSError):
                await proc.wait()

        if pgid is not None:
            await self._wait_for_group_exit(None, pgid, 0.5)

    async def __aenter__(self) -> StdioTransport:
        await self.connect()
        return self

    async def __aexit__(
        self,
        exc_type: type[BaseException] | None,
        exc_val: BaseException | None,
        exc_tb: TracebackType | None,
    ) -> None:
        await self.close()
