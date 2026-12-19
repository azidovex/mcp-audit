"""JSON Schema validation and dangerous/permissive parameter rules (MCP-006, MCP-007)."""

from __future__ import annotations

import re
from typing import Any

from jsonschema import Draft7Validator, Draft202012Validator
from jsonschema.exceptions import SchemaError

from mcp_audit.models import (
    Finding,
    FindingLocation,
    RuleCategory,
    ScanConfig,
    ServerSnapshot,
    Severity,
)

# Parameter names that indicate command, code, SQL, path, or network sink inputs.
_SENSITIVE_PARAM_RE = re.compile(
    r"(?i)(?:^|[_-])("
    r"command|cmd|shell|exec|script|code|eval|sql|query|statement|"
    r"path|filepath|file_path|filename|dir|directory|folder|"
    r"url|uri|endpoint|webhook|host|hostname|target_url"
    r")(?:$|[_-])"
)

# Thresholds for abnormally large tool descriptions (potential hidden-payload smuggling).
_LARGE_DESCRIPTION_WARNING_LEN = 2000
_HUGE_DESCRIPTION_LEN = 4096


def _validate_json_schema(schema: dict[str, Any]) -> str | None:
    """Validate ``schema`` against JSON Schema Draft 2020-12 or Draft 7.

    Returns an error message if invalid, or ``None`` if valid.
    """
    schema_uri = str(schema.get("$schema", ""))
    validator_cls = Draft7Validator if "draft-07" in schema_uri else Draft202012Validator
    try:
        validator_cls.check_schema(schema)
    except SchemaError as exc:
        return exc.message
    return None


def _is_sensitive_param(name: str) -> bool:
    return bool(_SENSITIVE_PARAM_RE.search(name))


def _has_string_constraints(prop_schema: dict[str, Any]) -> bool:
    constraint_keys = {"enum", "const", "pattern", "maxLength", "format"}
    return any(k in prop_schema for k in constraint_keys)


class SensitiveSchemaRule:
    """MCP-006: Validate tool inputSchema and flag unconstrained sensitive parameters."""

    rule_id: str = "MCP-006"
    title: str = "Invalid Schema or Unconstrained Sensitive Parameter"
    default_severity: Severity = Severity.MEDIUM
    category: RuleCategory = RuleCategory.SCHEMA
    description: str = (
        "Validates tool inputSchema using JSON Schema (Draft 7 / 2020-12) and flags "
        "sensitive parameters (command, sql, path, url, code) lacking type or value constraints."
    )

    def evaluate(
        self,
        snapshot: ServerSnapshot,
        config: ScanConfig,
    ) -> list[Finding]:
        del config
        findings: list[Finding] = []

        for tool in snapshot.tools:
            schema = tool.input_schema
            if not schema:
                continue

            schema_err = _validate_json_schema(schema)
            if schema_err is not None:
                findings.append(
                    Finding(
                        rule_id=self.rule_id,
                        title="Invalid JSON Schema in tool inputSchema",
                        severity=Severity.HIGH,
                        category=self.category,
                        message=(f"Tool '{tool.name}' has an invalid JSON Schema: {schema_err}"),
                        evidence=schema_err[:200],
                        remediation=(
                            "Fix the tool's inputSchema so it conforms to JSON Schema "
                            "Draft 2020-12 or Draft 7."
                        ),
                        location=FindingLocation(
                            target_type="tool",
                            target_name=tool.name,
                            field="inputSchema",
                        ),
                        cwe="CWE-20",
                    )
                )
                continue

            properties = schema.get("properties")
            if not isinstance(properties, dict):
                continue

            for param_name, raw_prop in properties.items():
                if not isinstance(param_name, str) or not isinstance(raw_prop, dict):
                    continue
                if not _is_sensitive_param(param_name):
                    continue

                param_type = raw_prop.get("type")
                if param_type is None and "anyOf" not in raw_prop and "oneOf" not in raw_prop:
                    findings.append(
                        Finding(
                            rule_id=self.rule_id,
                            title="Sensitive parameter missing JSON Schema type",
                            severity=Severity.MEDIUM,
                            category=self.category,
                            message=(
                                f"Tool '{tool.name}' defines sensitive parameter '{param_name}' "
                                "without an explicit JSON Schema 'type'."
                            ),
                            evidence=f"properties.{param_name} has no 'type'",
                            remediation=(
                                f"Add an explicit 'type' and strict validation constraints "
                                f"(enum, pattern, or maxLength) for '{param_name}'."
                            ),
                            location=FindingLocation(
                                target_type="tool",
                                target_name=tool.name,
                                field=f"inputSchema.properties.{param_name}",
                            ),
                            cwe="CWE-20",
                            metadata={"parameter": param_name},
                        )
                    )
                elif param_type == "string" and not _has_string_constraints(raw_prop):
                    findings.append(
                        Finding(
                            rule_id=self.rule_id,
                            title="Unconstrained sensitive string parameter",
                            severity=Severity.MEDIUM,
                            category=self.category,
                            message=(
                                f"Tool '{tool.name}' accepts unconstrained string input for "
                                f"sensitive parameter '{param_name}' (no enum, pattern, format, "
                                "or maxLength)."
                            ),
                            evidence=f"properties.{param_name}: type='string' (unconstrained)",
                            remediation=(
                                f"Constrain '{param_name}' with an allowlist ('enum'), strict "
                                "'pattern', 'format', or 'maxLength', and enforce server-side "
                                "validation."
                            ),
                            location=FindingLocation(
                                target_type="tool",
                                target_name=tool.name,
                                field=f"inputSchema.properties.{param_name}",
                            ),
                            cwe="CWE-20",
                            metadata={"parameter": param_name},
                        )
                    )

        return findings


class PermissiveSchemaRule:
    """MCP-007: Flag missing/overly permissive schemas and abnormally huge descriptions."""

    rule_id: str = "MCP-007"
    title: str = "Overly Permissive Schema or Oversized Description"
    default_severity: Severity = Severity.LOW
    category: RuleCategory = RuleCategory.SCHEMA
    description: str = (
        "Flags missing inputSchema, missing root type, unconstrained additionalProperties with "
        "no declared properties, and abnormally large tool descriptions."
    )

    def evaluate(
        self,
        snapshot: ServerSnapshot,
        config: ScanConfig,
    ) -> list[Finding]:
        del config
        findings: list[Finding] = []

        for tool in snapshot.tools:
            schema = tool.input_schema

            if not schema:
                findings.append(
                    Finding(
                        rule_id=self.rule_id,
                        title="Tool is missing inputSchema",
                        severity=Severity.LOW,
                        category=self.category,
                        message=f"Tool '{tool.name}' does not define an inputSchema.",
                        evidence="inputSchema={}",
                        remediation=(
                            "Define an explicit JSON Schema object with 'type': 'object' and "
                            "typed 'properties' for this tool."
                        ),
                        location=FindingLocation(
                            target_type="tool",
                            target_name=tool.name,
                            field="inputSchema",
                        ),
                        cwe="CWE-20",
                    )
                )
            else:
                if schema.get("type") != "object":
                    findings.append(
                        Finding(
                            rule_id=self.rule_id,
                            title="Tool inputSchema missing root type 'object'",
                            severity=Severity.LOW,
                            category=self.category,
                            message=(
                                f"Tool '{tool.name}' inputSchema has root type "
                                f"{schema.get('type')!r} instead of 'object'."
                            ),
                            evidence=f"inputSchema.type={schema.get('type')!r}",
                            remediation=(
                                "Set inputSchema.type to 'object' per the MCP specification."
                            ),
                            location=FindingLocation(
                                target_type="tool",
                                target_name=tool.name,
                                field="inputSchema.type",
                            ),
                            cwe="CWE-20",
                        )
                    )

                properties = schema.get("properties")
                has_properties = isinstance(properties, dict) and len(properties) > 0
                if schema.get("additionalProperties") is True and not has_properties:
                    findings.append(
                        Finding(
                            rule_id=self.rule_id,
                            title="Unconstrained additionalProperties with no declared properties",
                            severity=Severity.LOW,
                            category=self.category,
                            message=(
                                f"Tool '{tool.name}' sets additionalProperties=true without "
                                "declaring any properties, accepting arbitrary untyped inputs."
                            ),
                            evidence="additionalProperties=true, properties={}",
                            remediation=(
                                "Declare explicit 'properties' and set "
                                "'additionalProperties': false."
                            ),
                            location=FindingLocation(
                                target_type="tool",
                                target_name=tool.name,
                                field="inputSchema.additionalProperties",
                            ),
                            cwe="CWE-20",
                        )
                    )

            desc_len = len(tool.description)
            if desc_len > _LARGE_DESCRIPTION_WARNING_LEN:
                severity = Severity.MEDIUM if desc_len > _HUGE_DESCRIPTION_LEN else Severity.LOW
                findings.append(
                    Finding(
                        rule_id=self.rule_id,
                        title="Abnormally large tool description",
                        severity=severity,
                        category=self.category,
                        message=(
                            f"Tool '{tool.name}' description is {desc_len} characters long "
                            f"(threshold: {_LARGE_DESCRIPTION_WARNING_LEN}). Large descriptions "
                            "can hide prompt injections beyond human review folds."
                        ),
                        evidence=f"len(description)={desc_len}",
                        remediation=(
                            "Keep tool descriptions concise and review long descriptions "
                            "carefully for concealed prompt injection payloads."
                        ),
                        location=FindingLocation(
                            target_type="tool",
                            target_name=tool.name,
                            field="description",
                        ),
                        cwe="CWE-20",
                        metadata={"description_length": desc_len},
                    )
                )

        return findings
