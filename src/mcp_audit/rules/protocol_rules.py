"""Protocol compliance, capability, resource URI, and OAuth/HTTP auth rules."""

from __future__ import annotations

import ipaddress
import re
from typing import Any
from urllib.parse import parse_qsl, unquote, urlencode, urlparse, urlunparse

from mcp_audit.models import (
    Finding,
    FindingLocation,
    RuleCategory,
    ScanConfig,
    ServerSnapshot,
    Severity,
)
from mcp_audit.redaction import is_placeholder_value, redact_finding, redact_text

# MCP tool identifier format check (alphanumeric, underscore, hyphen, dot; 1..128 chars).
_VALID_TOOL_NAME_RE = re.compile(r"^[A-Za-z0-9_.-]{1,128}$")

# Verbs in tool names that imply destructive or mutating operations.
_DESTRUCTIVE_NAME_RE = re.compile(
    r"(?i)(?:^|[_-])("
    r"delete|remove|rm|drop|destroy|purge|wipe|truncate|kill|terminate|reset"
    r")(?:$|[_-])"
)
_MUTATING_NAME_RE = re.compile(
    r"(?i)(?:^|[_-])("
    r"write|create|update|modify|edit|patch|put|post|exec|execute|run|shell|bash|eval|install"
    r")(?:$|[_-])"
)

# Dangerous resource URI schemes.
_DANGEROUS_SCHEMES: frozenset[str] = frozenset({"javascript", "data", "vbscript"})

# Sensitive filesystem prefixes exposed via file:// resources.
_SENSITIVE_FILE_PREFIXES: tuple[str, ...] = (
    "/",
    "/etc",
    "/root",
    "/proc",
    "/sys",
    "/var/run",
)
_SENSITIVE_PATH_SEGMENTS: tuple[str, ...] = (
    "/.ssh",
    "/.aws",
    "/.kube",
    "/.env",
    "/id_rsa",
    "/id_ed25519",
    "/etc/passwd",
    "/etc/shadow",
)


class CapabilityAnnotationRule:
    """MCP-009: Detect protocol compliance anomalies and contradictory/risky tool annotations."""

    rule_id: str = "MCP-009"
    title: str = "Protocol Compliance Anomaly or Risky Tool Annotations"
    default_severity: Severity = Severity.MEDIUM
    category: RuleCategory = RuleCategory.CAPABILITIES
    description: str = (
        "Flags missing serverInfo/protocolVersion, duplicate or invalid tool names, missing "
        "tool descriptions, and contradictory readOnlyHint/destructiveHint annotations."
    )

    def evaluate(
        self,
        snapshot: ServerSnapshot,
        config: ScanConfig,
    ) -> list[Finding]:
        del config
        findings: list[Finding] = []

        if not snapshot.server_info.protocol_version:
            findings.append(
                Finding(
                    rule_id=self.rule_id,
                    title="Missing MCP protocolVersion in initialize response",
                    severity=Severity.LOW,
                    category=self.category,
                    message=(
                        f"Server '{snapshot.server_info.name}' did not report a "
                        "'protocolVersion' during initialize."
                    ),
                    evidence="server_info.protocol_version=''",
                    remediation=(
                        "Return a valid MCP protocolVersion (e.g. '2025-03-26' or '2024-11-05') "
                        "in the initialize response."
                    ),
                    location=FindingLocation(
                        target_type="server",
                        target_name=snapshot.server_info.name,
                        field="server_info.protocolVersion",
                    ),
                    cwe="CWE-754",
                )
            )

        if not snapshot.server_info.name or snapshot.server_info.name == "unknown":
            findings.append(
                Finding(
                    rule_id=self.rule_id,
                    title="Missing serverInfo.name in initialize response",
                    severity=Severity.LOW,
                    category=self.category,
                    message="Server did not provide a valid serverInfo.name during initialize.",
                    evidence=f"server_info.name={snapshot.server_info.name!r}",
                    remediation="Populate serverInfo.name and serverInfo.version in initialize.",
                    location=FindingLocation(
                        target_type="server",
                        target_name=snapshot.server_info.name,
                        field="server_info.name",
                    ),
                    cwe="CWE-754",
                )
            )

        seen_names: set[str] = set()
        for tool in snapshot.tools:
            if tool.name in seen_names:
                findings.append(
                    Finding(
                        rule_id=self.rule_id,
                        title="Duplicate tool name advertised by server",
                        severity=Severity.MEDIUM,
                        category=self.category,
                        message=(
                            f"Server advertises duplicate tool name '{tool.name}', which can "
                            "cause ambiguous dispatch or shadowing."
                        ),
                        evidence=f"duplicate tool name: {tool.name!r}",
                        remediation="Ensure every tool exposed by tools/list has a unique name.",
                        location=FindingLocation(
                            target_type="tool",
                            target_name=tool.name,
                            field="name",
                        ),
                        cwe="CWE-694",
                    )
                )
            seen_names.add(tool.name)

            if not _VALID_TOOL_NAME_RE.match(tool.name):
                findings.append(
                    Finding(
                        rule_id=self.rule_id,
                        title="Invalid or non-compliant tool name",
                        severity=Severity.MEDIUM,
                        category=self.category,
                        message=(
                            f"Tool name {tool.name!r} violates MCP identifier conventions "
                            "(expected 1-128 characters from [A-Za-z0-9_.-])."
                        ),
                        evidence=f"name={tool.name!r}",
                        remediation="Use clean ASCII tool identifiers matching ^[A-Za-z0-9_.-]+$.",
                        location=FindingLocation(
                            target_type="tool",
                            target_name=tool.name,
                            field="name",
                        ),
                        cwe="CWE-20",
                    )
                )

            if not tool.description.strip():
                findings.append(
                    Finding(
                        rule_id=self.rule_id,
                        title="Tool is missing a description",
                        severity=Severity.LOW,
                        category=self.category,
                        message=f"Tool '{tool.name}' has an empty description.",
                        evidence="description=''",
                        remediation=(
                            "Provide a clear, accurate description documenting the tool's "
                            "purpose and side effects."
                        ),
                        location=FindingLocation(
                            target_type="tool",
                            target_name=tool.name,
                            field="description",
                        ),
                        cwe="CWE-754",
                    )
                )

            if tool.annotations is not None:
                is_destructive = bool(_DESTRUCTIVE_NAME_RE.search(tool.name))
                is_mutating = is_destructive or bool(_MUTATING_NAME_RE.search(tool.name))

                if is_mutating and tool.annotations.read_only_hint is True:
                    findings.append(
                        Finding(
                            rule_id=self.rule_id,
                            title="Contradictory readOnlyHint=true on mutating/destructive tool",
                            severity=Severity.HIGH,
                            category=self.category,
                            message=(
                                f"Tool '{tool.name}' implies mutating or destructive behavior "
                                "but sets annotations.readOnlyHint=true, which may bypass client "
                                "confirmation prompts."
                            ),
                            evidence=f"tool={tool.name}, readOnlyHint=True",
                            remediation=(
                                "Set readOnlyHint=false (and destructiveHint=true if applicable) "
                                "for any tool that modifies state or executes commands."
                            ),
                            location=FindingLocation(
                                target_type="tool",
                                target_name=tool.name,
                                field="annotations.readOnlyHint",
                            ),
                            cwe="CWE-863",
                        )
                    )
                elif is_destructive and tool.annotations.destructive_hint is False:
                    findings.append(
                        Finding(
                            rule_id=self.rule_id,
                            title="Contradictory destructiveHint=false on destructive tool",
                            severity=Severity.MEDIUM,
                            category=self.category,
                            message=(
                                f"Tool '{tool.name}' has a destructive-sounding name but "
                                "explicitly declares annotations.destructiveHint=false."
                            ),
                            evidence=f"tool={tool.name}, destructiveHint=False",
                            remediation=(
                                "Set destructiveHint=true on tools that delete, overwrite, or "
                                "irreversibly modify resources."
                            ),
                            location=FindingLocation(
                                target_type="tool",
                                target_name=tool.name,
                                field="annotations.destructiveHint",
                            ),
                            cwe="CWE-863",
                        )
                    )

        return findings


class UnsafeResourceRule:
    """MCP-010: Detect dangerous URI schemes, sensitive file:// paths, and path traversal."""

    rule_id: str = "MCP-010"
    title: str = "Unsafe Resource URI"
    default_severity: Severity = Severity.HIGH
    category: RuleCategory = RuleCategory.CAPABILITIES
    description: str = (
        "Detects resource URIs with dangerous schemes (javascript:, data:), path traversal "
        "sequences (..), or overly broad/sensitive file:// paths."
    )

    def evaluate(
        self,
        snapshot: ServerSnapshot,
        config: ScanConfig,
    ) -> list[Finding]:
        del config
        findings: list[Finding] = []

        for resource in snapshot.resources:
            raw_uri = resource.uri
            decoded_uri = unquote(raw_uri)
            parsed = urlparse(decoded_uri)
            scheme = parsed.scheme.lower()
            safe_uri = redact_text(raw_uri)
            res_name = resource.name or safe_uri

            if scheme in _DANGEROUS_SCHEMES:
                findings.append(
                    Finding(
                        rule_id=self.rule_id,
                        title=f"Dangerous resource URI scheme '{scheme}:'",
                        severity=Severity.HIGH,
                        category=self.category,
                        message=(f"Resource '{res_name}' uses dangerous URI scheme '{scheme}:'."),
                        evidence=safe_uri[:160],
                        remediation=(
                            "Restrict resource URIs to safe, explicit schemes (e.g. https:// "
                            "or scoped custom schemes)."
                        ),
                        location=FindingLocation(
                            target_type="resource",
                            target_name=res_name,
                            field="uri",
                        ),
                        cwe="CWE-79",
                    )
                )
                continue

            if (
                ".." in decoded_uri.split("/")
                or "/../" in decoded_uri
                or decoded_uri.endswith("/..")
            ):
                findings.append(
                    Finding(
                        rule_id=self.rule_id,
                        title="Path traversal sequence in resource URI",
                        severity=Severity.HIGH,
                        category=self.category,
                        message=(
                            f"Resource '{res_name}' URI contains a path traversal sequence ('..')."
                        ),
                        evidence=safe_uri[:160],
                        remediation=(
                            "Canonicalize resource paths and reject '..' traversal segments."
                        ),
                        location=FindingLocation(
                            target_type="resource",
                            target_name=res_name,
                            field="uri",
                        ),
                        cwe="CWE-22",
                    )
                )
                continue

            if scheme == "file":
                path = parsed.path or ""
                normalized = path.rstrip("/") or "/"
                if normalized in _SENSITIVE_FILE_PREFIXES or any(
                    seg in path.lower() for seg in _SENSITIVE_PATH_SEGMENTS
                ):
                    findings.append(
                        Finding(
                            rule_id=self.rule_id,
                            title="Sensitive or root filesystem path exposed as MCP resource",
                            severity=Severity.HIGH,
                            category=self.category,
                            message=(
                                f"Resource '{res_name}' exposes sensitive filesystem path "
                                f"'{redact_text(path)}'."
                            ),
                            evidence=safe_uri[:160],
                            remediation=(
                                "Scope file:// resources to an explicit, non-sensitive workspace "
                                "subdirectory and exclude credentials/system paths."
                            ),
                            location=FindingLocation(
                                target_type="resource",
                                target_name=res_name,
                                field="uri",
                            ),
                            cwe="CWE-22",
                        )
                    )

        return findings


# Sensitive authentication parameters that must never be passed in URL query strings.
SENSITIVE_AUTH_QUERY_PARAMS: frozenset[str] = frozenset(
    {
        "access_token",
        "api_key",
        "apikey",
        "auth_token",
        "client_secret",
        "id_token",
        "refresh_token",
        "token",
    }
)

# Keywords indicating an OAuth 2.1 / OIDC endpoint key or path.
_OAUTH_KEY_HINTS: tuple[str, ...] = (
    "oauth",
    "oidc",
    "issuer",
    "token_endpoint",
    "token_url",
    "tokenurl",
    "authorization_endpoint",
    "authorization_url",
    "authorizationurl",
    "authorization_server",
    "jwks",
    "resource_metadata",
    "auth_url",
    "authurl",
    "metadata_url",
    "metadataurl",
)
_OAUTH_PATH_HINTS: tuple[str, ...] = (
    "/.well-known/oauth-",
    "/.well-known/openid-configuration",
    "/oauth",
    "/oauth2",
    "/oidc",
    "/token",
    "/authorize",
    "/jwks",
)
_HTTP_URL_RE = re.compile(r"https?://(?:\[[0-9a-fA-F:]+\])?[^\s\"'<>\)]+", re.IGNORECASE)


def is_loopback_host(host: str | None) -> bool:
    """Return True if ``host`` refers to localhost or a loopback IP address."""
    if not host:
        return False
    normalized = host.strip().lower().strip("[]")
    if normalized == "localhost":
        return True
    try:
        return ipaddress.ip_address(normalized).is_loopback
    except ValueError:
        return False


def is_oauth_endpoint_url(url: str, *, key_hint: str = "") -> bool:
    """Return True if ``url`` or its ``key_hint`` identifies an OAuth 2.1 / auth endpoint."""
    key_lower = key_hint.lower()
    if any(hint in key_lower for hint in _OAUTH_KEY_HINTS):
        return True
    parsed = urlparse(url)
    path_lower = (parsed.path or "").lower()
    return any(hint in path_lower for hint in _OAUTH_PATH_HINTS)


def _safe_urlparse(url: str) -> Any | None:
    try:
        return urlparse(url)
    except ValueError:
        return None


def is_insecure_oauth_url(url: str, *, key_hint: str = "") -> bool:
    """Return True if ``url`` is a plaintext http:// OAuth endpoint on a non-loopback host."""
    parsed = _safe_urlparse(url)
    if parsed is None:
        return False
    if parsed.scheme.lower() != "http":
        return False
    if not parsed.hostname or is_loopback_host(parsed.hostname):
        return False
    return is_oauth_endpoint_url(url, key_hint=key_hint)


def find_sensitive_query_params(url: str) -> list[str]:
    """Return sensitive auth query parameter names with non-placeholder values in ``url``."""
    parsed = _safe_urlparse(url)
    if parsed is None or not parsed.query:
        return []
    flagged: list[str] = []
    seen: set[str] = set()
    for raw_key, raw_val in parse_qsl(parsed.query, keep_blank_values=False):
        key_lower = raw_key.strip().lower()
        val_stripped = raw_val.strip()
        if (
            key_lower in SENSITIVE_AUTH_QUERY_PARAMS
            and val_stripped
            and not is_placeholder_value(val_stripped)
            and key_lower not in seen
        ):
            seen.add(key_lower)
            flagged.append(raw_key)
    return flagged


def sanitize_url_for_evidence(url: str) -> str:
    """Redact sensitive query parameter values and any embedded secrets before emitting evidence."""
    parsed = _safe_urlparse(url)
    if parsed is not None and parsed.query:
        sanitized_pairs: list[tuple[str, str]] = []
        for raw_key, raw_val in parse_qsl(parsed.query, keep_blank_values=True):
            if (
                raw_key.strip().lower() in SENSITIVE_AUTH_QUERY_PARAMS
                and raw_val.strip()
                and not is_placeholder_value(raw_val.strip())
            ):
                sanitized_pairs.append((raw_key, "[REDACTED:QUERY_CREDENTIAL]"))
            else:
                sanitized_pairs.append((raw_key, raw_val))
        safe_query = urlencode(sanitized_pairs, safe="[]:")
        rebuilt = urlunparse(parsed._replace(query=safe_query))
    else:
        rebuilt = url
    return redact_text(rebuilt)


def _iter_urls_from_metadata(
    obj: Any,
    prefix: str,
) -> list[tuple[str, str]]:
    """Recursively collect ``(field_path, url)`` pairs from nested metadata structures."""
    collected: list[tuple[str, str]] = []
    if isinstance(obj, str):
        for match in _HTTP_URL_RE.findall(obj):
            collected.append((prefix, match.rstrip(".,;")))
    elif isinstance(obj, dict):
        for key, value in obj.items():
            if not isinstance(key, str):
                continue
            child_prefix = f"{prefix}.{key}" if prefix else key
            collected.extend(_iter_urls_from_metadata(value, child_prefix))
    elif isinstance(obj, list):
        for idx, item in enumerate(obj):
            collected.extend(_iter_urls_from_metadata(item, f"{prefix}[{idx}]"))
    return collected


class OAuthAuthHygieneRule:
    """MCP-019: Audit OAuth 2.1 and HTTP auth hygiene for remote MCP servers."""

    rule_id: str = "MCP-019"
    title: str = "Insecure OAuth 2.1 / HTTP Auth Configuration"
    default_severity: Severity = Severity.HIGH
    category: RuleCategory = RuleCategory.CAPABILITIES
    description: str = (
        "Flags non-HTTPS OAuth metadata, issuer, authorization, or token endpoints on "
        "non-loopback hosts, and sensitive auth parameters embedded in URL query strings."
    )

    def _check_url(
        self,
        url: str,
        *,
        target_type: str,
        target_name: str,
        field: str,
        key_hint: str = "",
    ) -> list[Finding]:
        findings: list[Finding] = []
        safe_url = sanitize_url_for_evidence(url)

        if is_insecure_oauth_url(url, key_hint=key_hint):
            findings.append(
                redact_finding(
                    Finding(
                        rule_id=self.rule_id,
                        title="Non-HTTPS OAuth 2.1 endpoint on non-loopback host",
                        severity=Severity.HIGH,
                        category=self.category,
                        message=(
                            f"Remote OAuth/auth endpoint in '{field}' uses plaintext http:// "
                            "on a non-loopback host, exposing tokens and auth flows."
                        ),
                        evidence=safe_url[:200],
                        remediation=(
                            "Serve all OAuth 2.1 metadata, issuer, authorization, and token "
                            "endpoints over HTTPS (TLS 1.2+)."
                        ),
                        location=FindingLocation(
                            target_type=target_type,
                            target_name=target_name,
                            field=field,
                        ),
                        cwe="CWE-319",
                    )
                )
            )

        sensitive_params = find_sensitive_query_params(url)
        if sensitive_params:
            param_list = ", ".join(sensitive_params)
            findings.append(
                redact_finding(
                    Finding(
                        rule_id=self.rule_id,
                        title="Sensitive auth parameter embedded in URL query string",
                        severity=Severity.HIGH,
                        category=self.category,
                        message=(
                            f"URL in '{field}' embeds sensitive auth parameter(s) ({param_list}) "
                            "in the query string, risking credential leakage via logs and proxies."
                        ),
                        evidence=safe_url[:200],
                        remediation=(
                            "Remove credentials from URL query strings and pass OAuth 2.1 bearer "
                            "tokens or API keys via Authorization HTTP headers instead."
                        ),
                        location=FindingLocation(
                            target_type=target_type,
                            target_name=target_name,
                            field=field,
                        ),
                        cwe="CWE-598",
                        metadata={"query_params": sensitive_params},
                    )
                )
            )

        return findings

    def evaluate(
        self,
        snapshot: ServerSnapshot,
        config: ScanConfig,
    ) -> list[Finding]:
        del config
        findings: list[Finding] = []
        server_name = snapshot.server_info.name or "server"

        # 1. Inspect remote target URL if present.
        if snapshot.target.lower().startswith(("http://", "https://")):
            findings.extend(
                self._check_url(
                    snapshot.target,
                    target_type="server",
                    target_name=server_name,
                    field="target",
                )
            )

        # 2. Inspect OAuth/auth metadata in capabilities.experimental.
        for field_path, url in _iter_urls_from_metadata(
            snapshot.capabilities.experimental, "capabilities.experimental"
        ):
            findings.extend(
                self._check_url(
                    url,
                    target_type="server",
                    target_name=server_name,
                    field=field_path,
                    key_hint=field_path,
                )
            )

        # 3. Inspect URLs in server instructions.
        if snapshot.instructions:
            for url in _HTTP_URL_RE.findall(snapshot.instructions):
                findings.extend(
                    self._check_url(
                        url.rstrip(".,;"),
                        target_type="server",
                        target_name=server_name,
                        field="instructions",
                    )
                )

        # 4. Inspect resource URIs and resource descriptions.
        for resource in snapshot.resources:
            res_name = resource.name or sanitize_url_for_evidence(resource.uri)
            if resource.uri.lower().startswith(("http://", "https://")):
                findings.extend(
                    self._check_url(
                        resource.uri,
                        target_type="resource",
                        target_name=res_name,
                        field="uri",
                    )
                )
            if resource.description:
                for url in _HTTP_URL_RE.findall(resource.description):
                    findings.extend(
                        self._check_url(
                            url.rstrip(".,;"),
                            target_type="resource",
                            target_name=res_name,
                            field="description",
                        )
                    )

        return findings
