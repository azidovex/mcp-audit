"""High-level orchestration engine for mcp-audit scans, config audits, and lockfile diffs."""

from __future__ import annotations

import json
import time
import tomllib
from datetime import UTC, datetime
from pathlib import Path
from typing import TYPE_CHECKING
from urllib.parse import urlsplit

from pydantic import ValidationError

from mcp_audit import __version__
from mcp_audit.client import MCPClient, MCPError
from mcp_audit.fuzzer import Fuzzer
from mcp_audit.lockfile import (
    create_lockfile,
    diff_snapshot_against_lockfile,
    load_lockfile,
    save_lockfile,
)
from mcp_audit.models import (
    DiffResult,
    Finding,
    FindingLocation,
    FuzzCaseResult,
    Lockfile,
    RuleCategory,
    ScanConfig,
    ScanResult,
    ServerSnapshot,
    Severity,
    TransportType,
)
from mcp_audit.redaction import redact_diff_result, redact_scan_result, redact_text
from mcp_audit.rules import (
    RuleRegistry,
    audit_config_file,
    build_default_registry,
    extract_server_entries,
    load_custom_rules_file,
)
from mcp_audit.transports import HttpTransport, StdioTransport, Transport, TransportError

if TYPE_CHECKING:
    from collections.abc import Mapping, Sequence

DEFAULT_CONFIG_FILENAME = ".mcp-audit.toml"


def load_scan_config(path: str | Path | None = None) -> ScanConfig:
    """Load ``.mcp-audit.toml`` into a validated ``ScanConfig``.

    If ``path`` is ``None``, automatically loads ``.mcp-audit.toml`` from the current
    working directory when present, otherwise returns default ``ScanConfig()``.
    Raises ``FileNotFoundError`` if an explicit ``path`` does not exist, or ``ValueError``
    if the TOML syntax or configuration schema is invalid.
    """
    if path is None:
        default_path = Path(DEFAULT_CONFIG_FILENAME)
        if not default_path.is_file():
            return ScanConfig()
        cfg_path = default_path
    else:
        cfg_path = Path(path)
        if not cfg_path.is_file():
            raise FileNotFoundError(f"Configuration file not found: '{cfg_path}'")

    raw_bytes = cfg_path.read_bytes()
    try:
        parsed = tomllib.loads(raw_bytes.decode("utf-8"))
    except (UnicodeDecodeError, tomllib.TOMLDecodeError) as exc:
        raise ValueError(f"Invalid TOML in configuration file '{cfg_path}': {exc}") from exc

    try:
        return ScanConfig.model_validate(parsed)
    except ValidationError as exc:
        raise ValueError(f"Invalid configuration in '{cfg_path}': {exc}") from exc


def detect_transport_type(
    target: str | Sequence[str],
    explicit: TransportType | None = None,
) -> TransportType:
    """Infer ``TransportType`` from ``target`` unless ``explicit`` is provided."""
    if explicit is not None:
        return explicit
    if isinstance(target, str):
        stripped = target.strip()
        if stripped.startswith(("http://", "https://")):
            path = urlsplit(stripped).path.rstrip("/").lower()
            if path.endswith("/sse"):
                return TransportType.SSE
            return TransportType.STREAMABLE_HTTP
    return TransportType.STDIO


def build_transport(
    target: str | Sequence[str],
    *,
    transport: TransportType | None = None,
    config: ScanConfig | None = None,
    env: Mapping[str, str] | None = None,
    headers: Mapping[str, str] | None = None,
) -> Transport:
    """Construct a hardened ``StdioTransport`` or ``HttpTransport`` for ``target``."""
    cfg = config if config is not None else ScanConfig()
    resolved_type = detect_transport_type(target, explicit=transport)

    if resolved_type == TransportType.STDIO:
        return StdioTransport(
            target,
            env=env,
            timeout_seconds=cfg.timeout_seconds,
            max_response_bytes=cfg.max_response_bytes,
        )

    if not isinstance(target, str):
        raise ValueError("HTTP/SSE transport requires a URL string target.")

    return HttpTransport(
        target,
        transport_type=resolved_type,
        headers=headers,
        timeout_seconds=cfg.timeout_seconds,
        max_response_bytes=cfg.max_response_bytes,
        allow_private_ips=cfg.allow_private_ips,
        follow_redirects=cfg.follow_redirects,
    )


def apply_config_filters(
    findings: Sequence[Finding],
    config: ScanConfig,
) -> list[Finding]:
    """Filter findings by ``ignored_rules`` / ``allowed_tools`` and apply ``severity_overrides``."""
    ignored = set(config.ignored_rules)
    allowed_tools = set(config.allowed_tools)
    filtered: list[Finding] = []

    for finding in findings:
        rule_id = finding.rule_id.upper()
        if rule_id in ignored:
            continue
        if (
            finding.location.target_type in {"tool", "fuzz"}
            and finding.location.target_name in allowed_tools
        ):
            continue
        override = config.severity_overrides.get(rule_id)
        if override is not None and override != finding.severity:
            finding = finding.model_copy(update={"severity": override})
        filtered.append(finding)

    return filtered


def _resolve_rule_registry(
    config: ScanConfig,
    registry: RuleRegistry | None,
) -> RuleRegistry:
    """Build or reuse a ``RuleRegistry`` and attach custom YAML rules if configured."""
    if registry is not None:
        return registry
    rule_registry = build_default_registry()
    if config.rules_file is not None:
        for custom_rule in load_custom_rules_file(config.rules_file):
            rule_registry.register(custom_rule)
    return rule_registry


def scan_snapshot(
    snapshot: ServerSnapshot,
    *,
    config: ScanConfig | None = None,
    registry: RuleRegistry | None = None,
) -> ScanResult:
    """Run static security rules against an already-collected ``ServerSnapshot``."""
    cfg = config if config is not None else ScanConfig()
    rule_registry = _resolve_rule_registry(cfg, registry)

    started_at = datetime.now(UTC)
    t0 = time.perf_counter()

    findings = rule_registry.evaluate_all(snapshot, cfg)
    finished_at = datetime.now(UTC)
    duration_ms = (time.perf_counter() - t0) * 1000.0

    result = ScanResult(
        mcp_audit_version=__version__,
        target=snapshot.target,
        transport=snapshot.transport,
        snapshot=snapshot,
        findings=findings,
        started_at=started_at,
        finished_at=finished_at,
    )
    if cfg.redact_secrets:
        result = redact_scan_result(result)
    result.compute_summary(duration_ms=duration_ms)
    return result


async def scan_server(
    target: str | Sequence[str],
    *,
    transport: TransportType | None = None,
    config: ScanConfig | None = None,
    env: Mapping[str, str] | None = None,
    headers: Mapping[str, str] | None = None,
    lockfile_path: str | Path | None = None,
    registry: RuleRegistry | None = None,
    fuzz_tools: set[str] | None = None,
) -> ScanResult:
    """Connect to a live MCP server, run static rules, optional fuzzing, and optional lock diff."""
    cfg = config if config is not None else ScanConfig()
    rule_registry = _resolve_rule_registry(cfg, registry)

    started_at = datetime.now(UTC)
    t0 = time.perf_counter()

    server_transport = build_transport(
        target,
        transport=transport,
        config=cfg,
        env=env,
        headers=headers,
    )

    findings: list[Finding] = []
    fuzz_results: list[FuzzCaseResult] = []
    diff_result: DiffResult | None = None

    async with MCPClient(
        server_transport,
        timeout_seconds=cfg.timeout_seconds,
        max_pages=cfg.max_pages,
    ) as client:
        snapshot = await client.collect_snapshot()

        # 1. Static rule evaluation + client-captured protocol anomalies
        findings.extend(rule_registry.evaluate_all(snapshot, cfg))
        findings.extend(apply_config_filters(client.anomalies, cfg))

        # 2. Optional lockfile rug-pull diff
        effective_lock = lockfile_path if lockfile_path is not None else cfg.lockfile_path
        if effective_lock is not None:
            lock_path = Path(effective_lock)
            lockfile = load_lockfile(lock_path)
            raw_diff = diff_snapshot_against_lockfile(
                snapshot,
                lockfile,
                lockfile_path=str(lock_path),
            )
            filtered_diff_findings = apply_config_filters(raw_diff.findings, cfg)
            diff_result = raw_diff.model_copy(update={"findings": filtered_diff_findings})
            findings.extend(filtered_diff_findings)

        # 3. Optional active schema-driven fuzzing
        if cfg.active_fuzz:
            fuzzer = Fuzzer(cfg)
            fuzz_results = await fuzzer.fuzz_snapshot(client, snapshot, tool_names=fuzz_tools)
            for case_res in fuzz_results:
                findings.extend(apply_config_filters(case_res.findings, cfg))

    finished_at = datetime.now(UTC)
    duration_ms = (time.perf_counter() - t0) * 1000.0

    result = ScanResult(
        mcp_audit_version=__version__,
        target=snapshot.target,
        transport=snapshot.transport,
        snapshot=snapshot,
        findings=findings,
        fuzz_results=fuzz_results,
        diff_result=diff_result,
        started_at=started_at,
        finished_at=finished_at,
    )
    # Mandatory final redaction pass across every Finding, FuzzCaseResult, DiffResult, and target.
    result = redact_scan_result(result)
    result.compute_summary(duration_ms=duration_ms)
    return result


def scan_config_file(
    path: str | Path,
    *,
    config: ScanConfig | None = None,
) -> ScanResult:
    """Audit a single IDE/agent MCP client JSON configuration file."""
    return scan_config_paths([path], config=config)


def scan_config_paths(
    paths: Sequence[str | Path],
    *,
    config: ScanConfig | None = None,
) -> ScanResult:
    """Audit one or more IDE/agent MCP client JSON configuration files."""
    cfg = config if config is not None else ScanConfig()
    started_at = datetime.now(UTC)
    t0 = time.perf_counter()

    resolved_paths = [Path(p) for p in paths]
    all_findings: list[Finding] = []
    for cfg_path in resolved_paths:
        file_findings = audit_config_file(cfg_path)
        all_findings.extend(apply_config_filters(file_findings, cfg))

    finished_at = datetime.now(UTC)
    duration_ms = (time.perf_counter() - t0) * 1000.0

    target_label = (
        str(resolved_paths[0])
        if len(resolved_paths) == 1
        else f"{len(resolved_paths)} config files"
    )
    result = ScanResult(
        mcp_audit_version=__version__,
        target=redact_text(target_label),
        transport=None,
        snapshot=None,
        findings=all_findings,
        started_at=started_at,
        finished_at=finished_at,
    )
    result = redact_scan_result(result)
    result.compute_summary(duration_ms=duration_ms)
    return result


async def create_lock(
    target: str | Sequence[str],
    *,
    output_path: str | Path | None = None,
    transport: TransportType | None = None,
    config: ScanConfig | None = None,
    env: Mapping[str, str] | None = None,
    headers: Mapping[str, str] | None = None,
) -> Lockfile:
    """Inspect a live MCP server, build its ``Lockfile``, and optionally write it to disk."""
    cfg = config if config is not None else ScanConfig()
    server_transport = build_transport(
        target,
        transport=transport,
        config=cfg,
        env=env,
        headers=headers,
    )
    async with MCPClient(
        server_transport,
        timeout_seconds=cfg.timeout_seconds,
        max_pages=cfg.max_pages,
    ) as client:
        snapshot = await client.collect_snapshot()

    lockfile = create_lockfile(snapshot)
    if output_path is not None:
        save_lockfile(lockfile, output_path)
    return lockfile


async def diff_lock(
    target: str | Sequence[str],
    lockfile_path: str | Path,
    *,
    transport: TransportType | None = None,
    config: ScanConfig | None = None,
    env: Mapping[str, str] | None = None,
    headers: Mapping[str, str] | None = None,
) -> DiffResult:
    """Compare a live MCP server against a pinned ``.mcp-audit-lock.json`` lockfile."""
    cfg = config if config is not None else ScanConfig()
    lock_path = Path(lockfile_path)
    lockfile = load_lockfile(lock_path)

    server_transport = build_transport(
        target,
        transport=transport,
        config=cfg,
        env=env,
        headers=headers,
    )
    async with MCPClient(
        server_transport,
        timeout_seconds=cfg.timeout_seconds,
        max_pages=cfg.max_pages,
    ) as client:
        snapshot = await client.collect_snapshot()

    diff = diff_snapshot_against_lockfile(snapshot, lockfile, lockfile_path=str(lock_path))
    filtered_findings = apply_config_filters(diff.findings, cfg)
    diff = diff.model_copy(update={"findings": filtered_findings})
    return redact_diff_result(diff)


def _parse_batch_server_entry(
    server_name: str,
    entry: dict[str, object],
) -> tuple[str | list[str], TransportType | None, dict[str, str] | None, dict[str, str] | None]:
    """Extract transport target, type, env, and headers from one MCP config server entry."""
    raw_cmd = entry.get("command")
    if isinstance(raw_cmd, str) and raw_cmd.strip():
        raw_args = entry.get("args")
        args = [str(a) for a in raw_args] if isinstance(raw_args, list) else []
        raw_env = entry.get("env")
        env_map: dict[str, str] | None = None
        if isinstance(raw_env, dict):
            env_map = {str(k): str(v) for k, v in raw_env.items() if isinstance(k, str)}
        return [raw_cmd, *args], TransportType.STDIO, env_map, None

    for key in ("url", "serverUrl", "httpUrl", "endpoint"):
        raw_url = entry.get(key)
        if isinstance(raw_url, str) and raw_url.strip():
            url_str = raw_url.strip()
            explicit_type = entry.get("type")
            transport_type: TransportType | None = None
            if isinstance(explicit_type, str) and explicit_type.strip().lower() == "sse":
                transport_type = TransportType.SSE
            raw_headers = entry.get("headers")
            header_map: dict[str, str] | None = None
            if isinstance(raw_headers, dict):
                header_map = {str(k): str(v) for k, v in raw_headers.items() if isinstance(k, str)}
            return url_str, transport_type, None, header_map

    raise ValueError(
        f"Server entry '{server_name}' defines neither a stdio 'command' nor a remote 'url'."
    )


def _load_batch_config(config_path: str | Path) -> tuple[Path, dict[str, dict[str, object]]]:
    """Read and parse a multi-server MCP JSON configuration file synchronously."""
    cfg_path = Path(config_path)
    if not cfg_path.is_file():
        raise FileNotFoundError(f"MCP config file not found: '{cfg_path}'")
    raw_text = cfg_path.read_text(encoding="utf-8")
    try:
        parsed = json.loads(raw_text)
    except json.JSONDecodeError as exc:
        raise ValueError(f"Invalid JSON in MCP config file '{cfg_path}': {exc}") from exc
    if not isinstance(parsed, dict):
        raise ValueError(f"Expected JSON object at root of '{cfg_path}'.")
    return cfg_path, extract_server_entries(parsed)


async def scan_batch(
    config_path: str | Path,
    *,
    config: ScanConfig | None = None,
    registry: RuleRegistry | None = None,
) -> ScanResult:
    """Discover and scan every MCP server declared in an IDE/workspace JSON config file.

    Each server is scanned in isolation with the same transport hardening as ``scan_server``.
    If an individual server fails to start, times out, or returns a protocol error, the error
    is recorded as a finding and remaining servers continue to be scanned.
    """
    cfg = config if config is not None else ScanConfig()
    cfg_path, servers = _load_batch_config(config_path)
    started_at = datetime.now(UTC)
    t0 = time.perf_counter()

    aggregated_findings: list[Finding] = []
    aggregated_fuzz: list[FuzzCaseResult] = []
    tools_total = 0
    resources_total = 0
    prompts_total = 0
    fuzz_total = 0

    for server_name, entry in servers.items():
        try:
            target_val, transport_type, entry_env, entry_headers = _parse_batch_server_entry(
                server_name, entry
            )
            server_result = await scan_server(
                target_val,
                transport=transport_type,
                config=cfg,
                env=entry_env,
                headers=entry_headers,
                registry=registry,
            )
            tools_total += server_result.summary.tools_scanned
            resources_total += server_result.summary.resources_scanned
            prompts_total += server_result.summary.prompts_scanned
            fuzz_total += server_result.summary.fuzz_cases_run
            aggregated_fuzz.extend(server_result.fuzz_results)

            for finding in server_result.findings:
                attributed_location = finding.location.model_copy(
                    update={
                        "target_name": f"{server_name}:{finding.location.target_name}",
                        "file_path": str(cfg_path),
                    }
                )
                attributed_meta = {**finding.metadata, "server_name": server_name}
                aggregated_findings.append(
                    finding.model_copy(
                        update={
                            "message": f"[{server_name}] {finding.message}",
                            "location": attributed_location,
                            "metadata": attributed_meta,
                        }
                    )
                )
        except (TransportError, MCPError, OSError, ValueError, TimeoutError) as exc:
            aggregated_findings.append(
                Finding(
                    rule_id="MCP-009",
                    title=f"Batch scan failed for server '{server_name}'",
                    severity=Severity.INFO,
                    category=RuleCategory.CAPABILITIES,
                    message=(
                        f"Failed to scan MCP server '{server_name}' from '{cfg_path}': "
                        f"{redact_text(str(exc))}"
                    ),
                    evidence=redact_text(str(exc))[:200],
                    remediation=(
                        "Verify the server command/URL, timeout, and network configuration "
                        "for this entry."
                    ),
                    location=FindingLocation(
                        target_type="server",
                        target_name=server_name,
                        field="batch_scan",
                        file_path=str(cfg_path),
                    ),
                    cwe="CWE-754",
                    metadata={"server_name": server_name, "batch_error": True},
                )
            )

    finished_at = datetime.now(UTC)
    duration_ms = (time.perf_counter() - t0) * 1000.0

    result = ScanResult(
        mcp_audit_version=__version__,
        target=redact_text(f"batch:{cfg_path} ({len(servers)} servers)"),
        transport=None,
        snapshot=None,
        findings=aggregated_findings,
        fuzz_results=aggregated_fuzz,
        started_at=started_at,
        finished_at=finished_at,
    )
    if cfg.redact_secrets:
        result = redact_scan_result(result)
    result.compute_summary(duration_ms=duration_ms)
    result.summary = result.summary.model_copy(
        update={
            "tools_scanned": tools_total,
            "resources_scanned": resources_total,
            "prompts_scanned": prompts_total,
            "fuzz_cases_run": fuzz_total,
        }
    )
    return result
