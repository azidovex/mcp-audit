"""IDE and MCP client configuration auditor (MCP-011..MCP-015, MCP-019).

Supports Claude Desktop, Cursor, VS Code, Windsurf, Gemini CLI, Zed, and Continue
JSON formats (``mcpServers``, ``servers``, ``mcp.servers``, and ``context_servers``).
"""

from __future__ import annotations

import json
import os
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

from mcp_audit.models import (
    Finding,
    FindingLocation,
    RuleCategory,
    Severity,
)
from mcp_audit.redaction import (
    detect_secrets,
    is_placeholder_value,
    is_secret_key_name,
    redact_finding,
    redact_text,
)
from mcp_audit.rules.protocol_rules import (
    find_sensitive_query_params,
    is_insecure_oauth_url,
    sanitize_url_for_evidence,
)

_LOCALHOST_HOSTS: frozenset[str] = frozenset({"localhost", "127.0.0.1", "::1"})

_UNSAFE_FLAGS: frozenset[str] = frozenset(
    {
        "--allow-all",
        "--no-sandbox",
        "--disable-auth",
        "--dangerously-skip-permissions",
        "--yolo",
        "--insecure",
        "--trust-all",
        "--skip-ssl-verification",
        "--no-verify",
    }
)

_UNSAFE_ENV_DISABLE_TLS: dict[str, frozenset[str]] = {
    "NODE_TLS_REJECT_UNAUTHORIZED": frozenset({"0", "false"}),
    "PYTHONHTTPSVERIFY": frozenset({"0", "false"}),
    "SSL_VERIFY": frozenset({"0", "false"}),
    "INSECURE_SKIP_VERIFY": frozenset({"1", "true"}),
}

_SHELL_BINARIES_C: frozenset[str] = frozenset({"sh", "bash", "zsh", "dash", "ksh"})
_SHELL_BINARIES_WIN: frozenset[str] = frozenset({"cmd", "cmd.exe"})
_SHELL_BINARIES_PS: frozenset[str] = frozenset({"powershell", "powershell.exe", "pwsh", "pwsh.exe"})

_NPX_VALUE_FLAGS: frozenset[str] = frozenset({"-p", "--package", "-c", "--call"})
_UVX_VALUE_FLAGS: frozenset[str] = frozenset({"--from", "--with", "--python", "-p", "--index-url"})
_DOCKER_VALUE_FLAGS: frozenset[str] = frozenset(
    {"-e", "--env", "-v", "--volume", "-p", "--publish", "--name", "--network", "--workdir", "-w"}
)


def _normalize_server_entry(cfg: dict[str, Any]) -> dict[str, Any]:
    """Normalize Zed nested ``command`` objects and Continue ``transport`` blocks."""
    raw_cmd = cfg.get("command")
    if isinstance(raw_cmd, dict):
        normalized = dict(cfg)
        path = raw_cmd.get("path")
        normalized["command"] = path if isinstance(path, str) else ""
        if "args" not in normalized and isinstance(raw_cmd.get("args"), list):
            normalized["args"] = raw_cmd["args"]
        if "env" not in normalized and isinstance(raw_cmd.get("env"), dict):
            normalized["env"] = raw_cmd["env"]
        return normalized

    transport = cfg.get("transport")
    if isinstance(transport, dict):
        normalized = dict(cfg)
        for field in ("command", "args", "env", "url", "headers"):
            if field not in normalized and field in transport:
                normalized[field] = transport[field]
        return normalized

    return cfg


def _extract_server_list(items: list[Any], servers: dict[str, dict[str, Any]]) -> None:
    """Add Continue-style list entries (each a dict with optional ``name``) to ``servers``."""
    for idx, entry in enumerate(items):
        if not isinstance(entry, dict):
            continue
        raw_name = entry.get("name")
        name = raw_name if isinstance(raw_name, str) and raw_name.strip() else f"server-{idx}"
        servers[name] = _normalize_server_entry(entry)


def extract_server_entries(data: dict[str, Any]) -> dict[str, dict[str, Any]]:
    """Extract normalized ``{server_name: server_config}`` mapping from IDE JSON config data."""
    servers: dict[str, dict[str, Any]] = {}

    for top_key in ("mcpServers", "servers", "context_servers"):
        block = data.get(top_key)
        if isinstance(block, dict):
            for name, cfg in block.items():
                if isinstance(name, str) and isinstance(cfg, dict):
                    servers[name] = _normalize_server_entry(cfg)
        elif top_key == "mcpServers" and isinstance(block, list):
            _extract_server_list(block, servers)

    mcp_block = data.get("mcp")
    if isinstance(mcp_block, dict):
        nested = mcp_block.get("servers")
        if isinstance(nested, dict):
            for name, cfg in nested.items():
                if isinstance(name, str) and isinstance(cfg, dict):
                    servers[name] = _normalize_server_entry(cfg)

    experimental = data.get("experimental")
    if isinstance(experimental, dict):
        continue_servers = experimental.get("modelContextProtocolServers")
        if isinstance(continue_servers, list):
            _extract_server_list(continue_servers, servers)

    return servers


def _is_npm_package_pinned(pkg: str) -> bool:
    """Return True if an npm package specifier includes an explicit non-latest version pin."""
    if pkg.startswith("@"):
        # Scoped package: @scope/name@version
        slash_idx = pkg.find("/")
        if slash_idx == -1:
            return False
        at_idx = pkg.find("@", slash_idx + 1)
        if at_idx == -1:
            return False
        version = pkg[at_idx + 1 :].strip().lower()
        return bool(version) and version != "latest"
    if "@" not in pkg:
        return False
    _, version = pkg.rsplit("@", 1)
    version = version.strip().lower()
    return bool(version) and version != "latest"


def _is_python_package_pinned(pkg: str) -> bool:
    """Return True if a uvx/pipx package specifier is pinned with ``==`` or ``@``."""
    if "==" in pkg:
        _, version = pkg.split("==", 1)
        return bool(version.strip())
    if "@" in pkg:
        _, ref = pkg.rsplit("@", 1)
        return bool(ref.strip()) and ref.strip().lower() != "latest"
    return False


def _is_docker_image_pinned(image: str) -> bool:
    """Return True if a Docker image has a digest or explicit non-latest tag."""
    if "@sha256:" in image:
        return True
    last_segment = image.rsplit("/", 1)[-1]
    if ":" not in last_segment:
        return False
    _, tag = last_segment.rsplit(":", 1)
    return bool(tag.strip()) and tag.strip().lower() != "latest"


def _extract_positional_arg(args: list[str], value_flags: frozenset[str]) -> str | None:
    """Return the first positional argument after skipping flags and their values."""
    skip_next = False
    for arg in args:
        if skip_next:
            skip_next = False
            continue
        if arg in value_flags:
            skip_next = True
            continue
        if arg.startswith("-"):
            continue
        return arg
    return None


def _check_unpinned_execution(
    server_name: str,
    command: str,
    args: list[str],
    file_path: str | None,
) -> list[Finding]:
    """MCP-012: Detect unpinned npx, uvx, pipx, or docker executions."""
    cmd_base = Path(command).name.lower()
    unpinned_pkg: str | None = None
    runner: str | None = None

    if cmd_base in {"npx", "npx.cmd"}:
        runner = "npx"
        pkg = _extract_positional_arg(args, _NPX_VALUE_FLAGS)
        if pkg and not _is_npm_package_pinned(pkg):
            unpinned_pkg = pkg
    elif cmd_base in {"uvx", "uvx.exe"}:
        runner = "uvx"
        pkg = _extract_positional_arg(args, _UVX_VALUE_FLAGS)
        if pkg and not _is_python_package_pinned(pkg):
            unpinned_pkg = pkg
    elif cmd_base in {"pipx", "pipx.exe"} and args and args[0] == "run":
        runner = "pipx"
        pkg = _extract_positional_arg(args[1:], _UVX_VALUE_FLAGS)
        if pkg and not _is_python_package_pinned(pkg):
            unpinned_pkg = pkg
    elif cmd_base in {"docker", "docker.exe"} and args and args[0] == "run":
        runner = "docker"
        image = _extract_positional_arg(args[1:], _DOCKER_VALUE_FLAGS)
        if image and not _is_docker_image_pinned(image):
            unpinned_pkg = image

    if unpinned_pkg is None or runner is None:
        return []

    return [
        Finding(
            rule_id="MCP-012",
            title=f"Unpinned {runner} package execution in client config",
            severity=Severity.MEDIUM,
            category=RuleCategory.CONFIG,
            message=(
                f"MCP server '{server_name}' executes unpinned {runner} package "
                f"'{redact_text(unpinned_pkg)}', exposing clients to supply-chain rug pulls."
            ),
            evidence=redact_text(f"{command} {' '.join(args)}")[:200],
            remediation=(
                f"Pin '{redact_text(unpinned_pkg)}' to an exact immutable version or digest "
                "(e.g. '@scope/pkg@1.2.3', 'pkg==1.2.3', or 'image@sha256:...')."
            ),
            location=FindingLocation(
                target_type="config",
                target_name=server_name,
                field="args",
                file_path=file_path,
            ),
            cwe="CWE-829",
            metadata={"runner": runner, "package": redact_text(unpinned_pkg)},
        )
    ]


def _check_shell_wrapper(
    server_name: str,
    command: str,
    args: list[str],
    file_path: str | None,
) -> list[Finding]:
    """MCP-015: Detect shell wrapper invocations (sh -c, bash -c, cmd /c, powershell -c)."""
    cmd_base = Path(command).name.lower()
    args_lower = [a.lower() for a in args]

    is_shell = (
        (cmd_base in _SHELL_BINARIES_C and any(a in {"-c", "-lc"} for a in args_lower))
        or (cmd_base in _SHELL_BINARIES_WIN and any(a in {"/c", "/k"} for a in args_lower))
        or (
            cmd_base in _SHELL_BINARIES_PS
            and any(a in {"-c", "-command", "-encodedcommand", "-enc"} for a in args_lower)
        )
    )
    if not is_shell:
        return []

    return [
        Finding(
            rule_id="MCP-015",
            title="Shell wrapper invocation in MCP client config",
            severity=Severity.MEDIUM,
            category=RuleCategory.CONFIG,
            message=(
                f"MCP server '{server_name}' is launched via shell wrapper '{command}', "
                "increasing command-injection and argument-splitting risk."
            ),
            evidence=redact_text(f"{command} {' '.join(args)}")[:200],
            remediation=(
                "Invoke the MCP server executable directly with an explicit 'command' and "
                "'args' array instead of wrapping it in a shell."
            ),
            location=FindingLocation(
                target_type="config",
                target_name=server_name,
                field="command",
                file_path=file_path,
            ),
            cwe="CWE-78",
        )
    ]


def _check_http_url(
    server_name: str,
    cfg: dict[str, Any],
    file_path: str | None,
) -> list[Finding]:
    """MCP-013: Detect plaintext http:// remote MCP server URLs (excluding localhost)."""
    findings: list[Finding] = []
    for key in ("url", "serverUrl", "httpUrl", "endpoint"):
        val = cfg.get(key)
        if not isinstance(val, str) or not val.strip():
            continue
        parsed = urlparse(val.strip())
        if parsed.scheme.lower() == "http":
            host = (parsed.hostname or "").lower()
            if host and host not in _LOCALHOST_HOSTS:
                safe_url = redact_text(val.strip())
                findings.append(
                    Finding(
                        rule_id="MCP-013",
                        title="Unencrypted http:// remote MCP server endpoint",
                        severity=Severity.HIGH,
                        category=RuleCategory.CONFIG,
                        message=(
                            f"MCP server '{server_name}' connects to remote host '{host}' over "
                            "unencrypted HTTP, exposing tool calls and tokens to MitM attacks."
                        ),
                        evidence=safe_url[:200],
                        remediation=(
                            "Switch the remote MCP endpoint to HTTPS (https://) with valid TLS."
                        ),
                        location=FindingLocation(
                            target_type="config",
                            target_name=server_name,
                            field=key,
                            file_path=file_path,
                        ),
                        cwe="CWE-319",
                    )
                )
    return findings


def _check_unsafe_flags_and_env(
    server_name: str,
    args: list[str],
    env: dict[str, Any],
    file_path: str | None,
) -> list[Finding]:
    """MCP-014: Detect unsafe CLI flags and TLS-disabling environment variables."""
    findings: list[Finding] = []

    for arg in args:
        flag = arg.split("=", 1)[0].strip().lower()
        if flag in _UNSAFE_FLAGS:
            findings.append(
                Finding(
                    rule_id="MCP-014",
                    title=f"Unsafe CLI flag '{flag}' in client config",
                    severity=Severity.HIGH,
                    category=RuleCategory.CONFIG,
                    message=(
                        f"MCP server '{server_name}' passes unsafe security-disabling flag "
                        f"'{flag}'."
                    ),
                    evidence=redact_text(arg),
                    remediation=(f"Remove '{flag}' and grant least-privilege permissions instead."),
                    location=FindingLocation(
                        target_type="config",
                        target_name=server_name,
                        field="args",
                        file_path=file_path,
                    ),
                    cwe="CWE-276",
                    metadata={"flag": flag},
                )
            )

    for env_key, env_val in env.items():
        if not isinstance(env_key, str):
            continue
        upper_key = env_key.upper()
        bad_vals = _UNSAFE_ENV_DISABLE_TLS.get(upper_key)
        if bad_vals is not None and str(env_val).strip().lower() in bad_vals:
            findings.append(
                Finding(
                    rule_id="MCP-014",
                    title=f"TLS certificate verification disabled via '{env_key}'",
                    severity=Severity.HIGH,
                    category=RuleCategory.CONFIG,
                    message=(
                        f"MCP server '{server_name}' sets {env_key}={env_val!r}, disabling "
                        "TLS verification."
                    ),
                    evidence=f"{env_key}={env_val!r}",
                    remediation=(
                        f"Remove '{env_key}' and configure trusted CA certificates instead."
                    ),
                    location=FindingLocation(
                        target_type="config",
                        target_name=server_name,
                        field=f"env.{env_key}",
                        file_path=file_path,
                    ),
                    cwe="CWE-295",
                )
            )

    return findings


def _check_config_secrets(
    server_name: str,
    cfg: dict[str, Any],
    args: list[str],
    env: dict[str, Any],
    file_path: str | None,
) -> list[Finding]:
    """MCP-011: Detect hardcoded secrets in env, args, headers, or URLs (always redacted!)."""
    findings: list[Finding] = []

    for env_key, raw_val in env.items():
        if not isinstance(env_key, str) or not isinstance(raw_val, str):
            continue
        if is_placeholder_value(raw_val):
            continue
        matches = detect_secrets(raw_val)
        if matches:
            kind = matches[0].kind
            findings.append(
                Finding(
                    rule_id="MCP-011",
                    title="Hardcoded secret in MCP client config env",
                    severity=Severity.CRITICAL,
                    category=RuleCategory.CONFIG,
                    message=(f"MCP server '{server_name}' hardcodes a {kind} in 'env.{env_key}'."),
                    evidence=f"{env_key}={redact_text(raw_val)}",
                    remediation=(
                        f"Replace the hardcoded value in 'env.{env_key}' with an environment "
                        f"variable reference (e.g. '${{{env_key}}}') and rotate the exposed key."
                    ),
                    location=FindingLocation(
                        target_type="config",
                        target_name=server_name,
                        field=f"env.{env_key}",
                        file_path=file_path,
                    ),
                    cwe="CWE-798",
                    metadata={"secret_kind": kind},
                )
            )
        elif is_secret_key_name(env_key) and len(raw_val.strip()) >= 8:
            findings.append(
                Finding(
                    rule_id="MCP-011",
                    title="Hardcoded credential in MCP client config env",
                    severity=Severity.CRITICAL,
                    category=RuleCategory.CONFIG,
                    message=(
                        f"MCP server '{server_name}' hardcodes a non-placeholder credential "
                        f"in secret-like variable 'env.{env_key}'."
                    ),
                    evidence=f"{env_key}=[REDACTED:SECRET]",
                    remediation=(
                        f"Use an environment variable placeholder ('${{{env_key}}}') or OS "
                        "keychain instead of storing plaintext credentials in JSON config files."
                    ),
                    location=FindingLocation(
                        target_type="config",
                        target_name=server_name,
                        field=f"env.{env_key}",
                        file_path=file_path,
                    ),
                    cwe="CWE-798",
                    metadata={"secret_kind": "SECRET_ENV_VAR"},
                )
            )

    for idx, arg in enumerate(args):
        if is_placeholder_value(arg):
            continue
        matches = detect_secrets(arg)
        if matches:
            kind = matches[0].kind
            findings.append(
                Finding(
                    rule_id="MCP-011",
                    title="Hardcoded secret in MCP client config args",
                    severity=Severity.CRITICAL,
                    category=RuleCategory.CONFIG,
                    message=(
                        f"MCP server '{server_name}' passes a hardcoded {kind} in 'args[{idx}]'."
                    ),
                    evidence=redact_text(arg),
                    remediation=(
                        "Do not pass secrets on the command line (visible in process listings "
                        "and config files). Use environment variable references or secret stores."
                    ),
                    location=FindingLocation(
                        target_type="config",
                        target_name=server_name,
                        field=f"args[{idx}]",
                        file_path=file_path,
                    ),
                    cwe="CWE-798",
                    metadata={"secret_kind": kind},
                )
            )

    headers = cfg.get("headers")
    if isinstance(headers, dict):
        for h_key, h_val in headers.items():
            if not isinstance(h_key, str) or not isinstance(h_val, str):
                continue
            if is_placeholder_value(h_val):
                continue
            matches = detect_secrets(h_val)
            if matches or (
                h_key.lower() in {"authorization", "x-api-key", "api-key"}
                and len(h_val.strip()) >= 8
            ):
                kind = matches[0].kind if matches else "AUTH_HEADER"
                safe_val = redact_text(h_val) if matches else "[REDACTED:AUTH_HEADER]"
                findings.append(
                    Finding(
                        rule_id="MCP-011",
                        title="Hardcoded credential in MCP client config headers",
                        severity=Severity.CRITICAL,
                        category=RuleCategory.CONFIG,
                        message=(
                            f"MCP server '{server_name}' hardcodes a credential in "
                            f"'headers.{h_key}'."
                        ),
                        evidence=f"{h_key}: {safe_val}",
                        remediation=(
                            "Load authentication headers from environment variables or a "
                            "credential helper instead of committing them to config files."
                        ),
                        location=FindingLocation(
                            target_type="config",
                            target_name=server_name,
                            field=f"headers.{h_key}",
                            file_path=file_path,
                        ),
                        cwe="CWE-798",
                        metadata={"secret_kind": kind},
                    )
                )

    for key in ("url", "serverUrl", "httpUrl", "endpoint"):
        url_val = cfg.get(key)
        if isinstance(url_val, str) and detect_secrets(url_val):
            findings.append(
                Finding(
                    rule_id="MCP-011",
                    title="Hardcoded credential in MCP server URL",
                    severity=Severity.CRITICAL,
                    category=RuleCategory.CONFIG,
                    message=(
                        f"MCP server '{server_name}' embeds a credential or token in '{key}'."
                    ),
                    evidence=redact_text(url_val),
                    remediation="Remove embedded credentials from URLs and use auth headers.",
                    location=FindingLocation(
                        target_type="config",
                        target_name=server_name,
                        field=key,
                        file_path=file_path,
                    ),
                    cwe="CWE-798",
                )
            )

    return findings


_OAUTH_CONFIG_KEYS: tuple[str, ...] = (
    "oauth",
    "oauth2",
    "auth",
    "issuer",
    "tokenUrl",
    "token_url",
    "token_endpoint",
    "authorizationUrl",
    "authorization_url",
    "authorization_endpoint",
    "metadataUrl",
    "metadata_url",
    "oauthMetadataUrl",
    "jwksUri",
    "jwks_uri",
)


def _iter_config_urls(obj: Any, prefix: str) -> list[tuple[str, str]]:
    """Collect ``(field_path, url)`` pairs from nested OAuth/auth config entries."""
    items: list[tuple[str, str]] = []
    if isinstance(obj, str) and obj.strip().lower().startswith(("http://", "https://")):
        items.append((prefix, obj.strip()))
    elif isinstance(obj, dict):
        for k, v in obj.items():
            if isinstance(k, str):
                items.extend(_iter_config_urls(v, f"{prefix}.{k}"))
    elif isinstance(obj, list):
        for idx, v in enumerate(obj):
            items.extend(_iter_config_urls(v, f"{prefix}[{idx}]"))
    return items


def _check_oauth_and_auth_hygiene(
    server_name: str,
    cfg: dict[str, Any],
    file_path: str | None,
) -> list[Finding]:
    """MCP-019: Check remote server URLs and OAuth config fields for auth hygiene issues."""
    findings: list[Finding] = []

    # 1. Check remote server URLs for sensitive auth query parameters.
    for key in ("url", "serverUrl", "httpUrl", "endpoint"):
        raw_url = cfg.get(key)
        if not isinstance(raw_url, str):
            continue
        sensitive_params = find_sensitive_query_params(raw_url)
        if sensitive_params:
            safe_url = sanitize_url_for_evidence(raw_url)
            param_list = ", ".join(sensitive_params)
            findings.append(
                Finding(
                    rule_id="MCP-019",
                    title="Sensitive auth parameter embedded in MCP server URL query string",
                    severity=Severity.HIGH,
                    category=RuleCategory.CONFIG,
                    message=(
                        f"MCP server '{server_name}' embeds sensitive auth parameter(s) "
                        f"({param_list}) in '{key}' query string."
                    ),
                    evidence=safe_url[:200],
                    remediation=(
                        "Remove auth credentials from URL query strings and configure OAuth 2.1 "
                        "or Authorization headers using environment variable references."
                    ),
                    location=FindingLocation(
                        target_type="config",
                        target_name=server_name,
                        field=key,
                        file_path=file_path,
                    ),
                    cwe="CWE-598",
                    metadata={"query_params": sensitive_params},
                )
            )

    # 2. Check OAuth / auth config blocks and endpoint keys.
    for oauth_key in _OAUTH_CONFIG_KEYS:
        if oauth_key not in cfg:
            continue
        for field_path, url_val in _iter_config_urls(cfg[oauth_key], oauth_key):
            safe_url = sanitize_url_for_evidence(url_val)
            if is_insecure_oauth_url(url_val, key_hint=field_path):
                findings.append(
                    Finding(
                        rule_id="MCP-019",
                        title="Non-HTTPS OAuth 2.1 endpoint in client MCP config",
                        severity=Severity.HIGH,
                        category=RuleCategory.CONFIG,
                        message=(
                            f"MCP server '{server_name}' configures plaintext http:// OAuth "
                            f"endpoint in '{field_path}' on a non-loopback host."
                        ),
                        evidence=safe_url[:200],
                        remediation=(
                            "Use HTTPS for all remote OAuth metadata, issuer, authorization, "
                            "and token endpoints."
                        ),
                        location=FindingLocation(
                            target_type="config",
                            target_name=server_name,
                            field=field_path,
                            file_path=file_path,
                        ),
                        cwe="CWE-319",
                    )
                )
            sensitive_params = find_sensitive_query_params(url_val)
            if sensitive_params:
                param_list = ", ".join(sensitive_params)
                findings.append(
                    Finding(
                        rule_id="MCP-019",
                        title="Sensitive auth parameter embedded in OAuth URL query string",
                        severity=Severity.HIGH,
                        category=RuleCategory.CONFIG,
                        message=(
                            f"MCP server '{server_name}' embeds sensitive auth parameter(s) "
                            f"({param_list}) in '{field_path}' query string."
                        ),
                        evidence=safe_url[:200],
                        remediation=(
                            "Remove credentials from OAuth URL query strings and pass them "
                            "via HTTP headers or request body per OAuth 2.1."
                        ),
                        location=FindingLocation(
                            target_type="config",
                            target_name=server_name,
                            field=field_path,
                            file_path=file_path,
                        ),
                        cwe="CWE-598",
                        metadata={"query_params": sensitive_params},
                    )
                )

    return findings


def audit_config_data(
    data: dict[str, Any],
    *,
    file_path: str | None = None,
) -> list[Finding]:
    """Audit parsed IDE/agent MCP JSON configuration data and return redacted findings."""
    servers = extract_server_entries(data)
    findings: list[Finding] = []

    for server_name, cfg in servers.items():
        command = cfg.get("command") if isinstance(cfg.get("command"), str) else ""
        raw_args = cfg.get("args")
        args = [str(a) for a in raw_args] if isinstance(raw_args, list) else []
        raw_env = cfg.get("env")
        env: dict[str, Any] = raw_env if isinstance(raw_env, dict) else {}

        findings.extend(_check_config_secrets(server_name, cfg, args, env, file_path))
        if command:
            findings.extend(_check_unpinned_execution(server_name, command, args, file_path))
            findings.extend(_check_shell_wrapper(server_name, command, args, file_path))
        findings.extend(_check_http_url(server_name, cfg, file_path))
        findings.extend(_check_unsafe_flags_and_env(server_name, args, env, file_path))
        findings.extend(_check_oauth_and_auth_hygiene(server_name, cfg, file_path))

    return [redact_finding(f) for f in findings]


def audit_config_file(path: Path) -> list[Finding]:
    """Load and audit an IDE/agent MCP JSON config file.

    Raises ``FileNotFoundError`` or ``ValueError`` (for malformed JSON) if the file cannot be read.
    """
    raw = path.read_text(encoding="utf-8")
    try:
        parsed = json.loads(raw)
    except json.JSONDecodeError as exc:
        raise ValueError(f"Invalid JSON in MCP config file '{path}': {exc}") from exc
    if not isinstance(parsed, dict):
        raise ValueError(f"Expected JSON object at root of '{path}'.")
    return audit_config_data(parsed, file_path=str(path))


def discover_ide_config_paths(home: Path | None = None) -> list[Path]:
    """Discover existing standard IDE/agent MCP configuration files on the local machine."""
    base = home if home is not None else Path.home()
    xdg_config = Path(os.environ.get("XDG_CONFIG_HOME", str(base / ".config")))
    appdata = Path(os.environ["APPDATA"]) if "APPDATA" in os.environ else base / "AppData/Roaming"

    candidates: list[Path] = [
        # Claude Desktop (macOS, Linux, Windows)
        base / "Library/Application Support/Claude/claude_desktop_config.json",
        xdg_config / "Claude/claude_desktop_config.json",
        appdata / "Claude/claude_desktop_config.json",
        # Cursor
        base / ".cursor/mcp.json",
        # Windsurf
        base / ".codeium/windsurf/mcp_config.json",
        # Gemini CLI
        base / ".gemini/settings.json",
        # VS Code (workspace + user)
        Path.cwd() / ".vscode/mcp.json",
        xdg_config / "Code/User/mcp.json",
        base / "Library/Application Support/Code/User/mcp.json",
        appdata / "Code/User/mcp.json",
        # Zed (Linux/XDG, macOS, Windows)
        xdg_config / "zed/settings.json",
        base / "Library/Application Support/Zed/settings.json",
        appdata / "Zed/settings.json",
        # Continue (Linux, macOS, Windows)
        base / ".continue/config.json",
    ]

    found: list[Path] = []
    seen: set[Path] = set()
    for candidate in candidates:
        try:
            resolved = candidate.resolve()
        except OSError:
            continue
        if resolved not in seen and candidate.is_file():
            seen.add(resolved)
            found.append(candidate)
    return found
