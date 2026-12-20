"""User-defined YAML static rules (``--rules-file``) for mcp-audit."""

from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Literal

import yaml
from pydantic import BaseModel, ConfigDict, Field, ValidationError, field_validator

from mcp_audit.models import (
    Finding,
    FindingLocation,
    RuleCategory,
    ScanConfig,
    ServerSnapshot,
    Severity,
)
from mcp_audit.redaction import redact_finding, redact_text
from mcp_audit.rules.base import snippet_around

MAX_CUSTOM_PATTERN_LENGTH = 512
MAX_CUSTOM_PATTERN_GROUPS = 20
MAX_CUSTOM_PATTERN_QUANTIFIERS = 25

_RULE_ID_RE = re.compile(r"^CUSTOM-[A-Za-z0-9][A-Za-z0-9_-]{0,56}$", re.IGNORECASE)
_NESTED_QUANTIFIER_RE = re.compile(r"\([^()]*?(?:[+*]|\{\d+,\d*\})[^()]*?\)\s*(?:[+*]|\{\d+,\d*\})")
_BACKREFERENCE_RE = re.compile(r"(?<!\\)\\[1-9]")
_QUANTIFIER_TOKEN_RE = re.compile(r"(?<!\\)(?:[+*]|\{\d+,\d*\})")

CustomRuleTarget = Literal[
    "all",
    "tool_name",
    "tool_description",
    "tool_schema",
    "instructions",
    "resource",
    "prompt",
]


def validate_and_compile_pattern(
    pattern: str,
    *,
    case_insensitive: bool = True,
) -> re.Pattern[str]:
    """Validate regex safety limits and compile ``pattern``.

    Rejects empty patterns, patterns exceeding ``MAX_CUSTOM_PATTERN_LENGTH``,
    nested quantifiers (catastrophic backtracking / ReDoS risk), backreferences,
    excessive groups/quantifiers, and invalid regex syntax.
    """
    if not pattern:
        raise ValueError("Custom rule pattern must not be empty.")
    if len(pattern) > MAX_CUSTOM_PATTERN_LENGTH:
        raise ValueError(
            f"Custom rule pattern exceeds maximum length of {MAX_CUSTOM_PATTERN_LENGTH} characters."
        )
    if _NESTED_QUANTIFIER_RE.search(pattern):
        raise ValueError(
            "Custom rule pattern contains nested quantifiers (catastrophic backtracking risk)."
        )
    if _BACKREFERENCE_RE.search(pattern):
        raise ValueError("Custom rule pattern must not contain regex backreferences.")
    if pattern.count("(") > MAX_CUSTOM_PATTERN_GROUPS:
        raise ValueError(
            f"Custom rule pattern exceeds maximum of {MAX_CUSTOM_PATTERN_GROUPS} groups."
        )
    if len(_QUANTIFIER_TOKEN_RE.findall(pattern)) > MAX_CUSTOM_PATTERN_QUANTIFIERS:
        raise ValueError(
            f"Custom rule pattern exceeds maximum of {MAX_CUSTOM_PATTERN_QUANTIFIERS} quantifiers."
        )

    flags = re.IGNORECASE if case_insensitive else 0
    try:
        return re.compile(pattern, flags)
    except re.error as exc:
        raise ValueError(f"Invalid regular expression in custom rule: {exc}") from exc


class CustomRuleDefinition(BaseModel):
    """Strict Pydantic v2 schema for a single user-defined YAML static rule."""

    model_config = ConfigDict(extra="forbid")

    id: str = Field(min_length=2, max_length=64)
    title: str = Field(min_length=1, max_length=200)
    severity: Severity
    pattern: str = Field(min_length=1, max_length=MAX_CUSTOM_PATTERN_LENGTH)
    target: CustomRuleTarget = "all"
    remediation: str = Field(min_length=1, max_length=1000)
    cwe: str | None = Field(default=None, max_length=32)
    category: RuleCategory = RuleCategory.POISONING
    case_insensitive: bool = True

    @field_validator("id")
    @classmethod
    def _validate_id(cls, value: str) -> str:
        stripped = value.strip()
        if not _RULE_ID_RE.match(stripped):
            raise ValueError(f"Invalid custom rule id {value!r}: must start with CUSTOM-.")
        return stripped.upper()

    @field_validator("severity", mode="before")
    @classmethod
    def _normalize_severity(cls, value: object) -> object:
        if isinstance(value, str):
            return value.strip().upper()
        return value

    @field_validator("pattern")
    @classmethod
    def _validate_pattern(cls, value: str) -> str:
        validate_and_compile_pattern(value)
        return value


class CustomRulesFile(BaseModel):
    """Top-level schema for a custom YAML rules file."""

    model_config = ConfigDict(extra="forbid")

    rules: list[CustomRuleDefinition] = Field(default_factory=list)

    @field_validator("rules")
    @classmethod
    def _check_unique_ids(
        cls,
        rules: list[CustomRuleDefinition],
    ) -> list[CustomRuleDefinition]:
        seen: set[str] = set()
        for rule in rules:
            if rule.id in seen:
                raise ValueError(f"Duplicate custom rule id: '{rule.id}'.")
            seen.add(rule.id)
        return rules


class CustomRegexRule:
    """Static ``Rule`` implementation backed by a validated ``CustomRuleDefinition``."""

    def __init__(self, definition: CustomRuleDefinition) -> None:
        self._definition = definition
        self.rule_id: str = definition.id
        self.title: str = definition.title
        self.default_severity: Severity = definition.severity
        self.category: RuleCategory = definition.category
        self.description: str = f"Custom rule '{definition.id}': {definition.title}"
        self._compiled: re.Pattern[str] = validate_and_compile_pattern(
            definition.pattern,
            case_insensitive=definition.case_insensitive,
        )

    def _collect_targets(self, snapshot: ServerSnapshot) -> list[tuple[str, str, str, str]]:
        """Collect snapshot fields matching ``self._definition.target``."""
        target = self._definition.target
        items: list[tuple[str, str, str, str]] = []
        server_name = snapshot.server_info.name or "server"

        if target in {"all", "instructions"} and snapshot.instructions:
            items.append(("server", server_name, "instructions", snapshot.instructions))

        for tool in snapshot.tools:
            if target in {"all", "tool_name"} and tool.name:
                items.append(("tool", tool.name, "name", tool.name))
            if target in {"all", "tool_description"} and tool.description:
                items.append(("tool", tool.name, "description", tool.description))
            if target in {"all", "tool_schema"} and tool.input_schema:
                schema_text = json.dumps(tool.input_schema, sort_keys=True)
                items.append(("tool", tool.name, "inputSchema", schema_text))

        if target in {"all", "resource"}:
            for resource in snapshot.resources:
                res_name = resource.name or resource.uri
                if resource.uri:
                    items.append(("resource", res_name, "uri", resource.uri))
                if resource.description:
                    items.append(("resource", res_name, "description", resource.description))

        if target in {"all", "prompt"}:
            for prompt in snapshot.prompts:
                if prompt.name:
                    items.append(("prompt", prompt.name, "name", prompt.name))
                if prompt.description:
                    items.append(("prompt", prompt.name, "description", prompt.description))

        return items

    def evaluate(
        self,
        snapshot: ServerSnapshot,
        config: ScanConfig,
    ) -> list[Finding]:
        del config
        findings: list[Finding] = []
        for target_type, target_name, field, text in self._collect_targets(snapshot):
            match = self._compiled.search(text)
            if match is None:
                continue
            evidence = redact_text(snippet_around(text, match.start(), match.end()))
            findings.append(
                redact_finding(
                    Finding(
                        rule_id=self.rule_id,
                        title=self.title,
                        severity=self.default_severity,
                        category=self.category,
                        message=(
                            f"Custom rule '{self.rule_id}' ({self.title}) matched "
                            f"{target_type} '{target_name}' field '{field}'."
                        ),
                        evidence=evidence,
                        remediation=self._definition.remediation,
                        location=FindingLocation(
                            target_type=target_type,
                            target_name=target_name,
                            field=field,
                        ),
                        cwe=self._definition.cwe,
                    )
                )
            )
        return findings


def load_custom_rules_file(path: str | Path) -> list[CustomRegexRule]:
    """Load, validate, and compile custom YAML rules from ``path``.

    Raises ``FileNotFoundError`` if ``path`` does not exist, or ``ValueError``
    if the YAML syntax, schema, or regex patterns are invalid.
    """
    rules_path = Path(path)
    if not rules_path.is_file():
        raise FileNotFoundError(f"Custom rules file not found: '{rules_path}'")

    raw_text = rules_path.read_text(encoding="utf-8")
    try:
        parsed = yaml.safe_load(raw_text)
    except yaml.YAMLError as exc:
        raise ValueError(f"Invalid YAML in custom rules file '{rules_path}': {exc}") from exc

    if parsed is None:
        return []
    if isinstance(parsed, list):
        payload: object = {"rules": parsed}
    elif isinstance(parsed, dict):
        payload = parsed
    else:
        raise ValueError(
            f"Expected a YAML mapping with a 'rules' list or a top-level list in '{rules_path}'."
        )

    try:
        validated = CustomRulesFile.model_validate(payload)
    except ValidationError as exc:
        raise ValueError(f"Invalid custom rules schema in '{rules_path}': {exc}") from exc

    return [CustomRegexRule(defn) for defn in validated.rules]
