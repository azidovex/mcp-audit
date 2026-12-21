"""Static security rule engine and IDE config auditor for mcp-audit."""

from __future__ import annotations

from mcp_audit.rules.base import (
    BUILTIN_RULE_CATALOG,
    CATALOG_BY_ID,
    Rule,
    RuleMetadata,
    RuleRegistry,
)
from mcp_audit.rules.config_rules import (
    audit_config_data,
    audit_config_file,
    discover_ide_config_paths,
    extract_server_entries,
)
from mcp_audit.rules.custom_rules import (
    CustomRegexRule,
    CustomRuleDefinition,
    CustomRulesFile,
    load_custom_rules_file,
    validate_and_compile_pattern,
)
from mcp_audit.rules.poisoning import (
    CrossToolShadowingRule,
    DataExfiltrationRule,
    ServerDirectiveOverrideRule,
    ToolPoisoningRule,
)
from mcp_audit.rules.protocol_rules import (
    CapabilityAnnotationRule,
    OAuthAuthHygieneRule,
    UnsafeResourceRule,
)
from mcp_audit.rules.schema_rules import PermissiveSchemaRule, SensitiveSchemaRule
from mcp_audit.rules.secrets import MetadataSecretRule, scan_text_for_secret_findings
from mcp_audit.rules.unicode_rules import HiddenUnicodeRule


def build_default_registry() -> RuleRegistry:
    """Create a ``RuleRegistry`` pre-populated with all built-in static rules (MCP-001..010)."""
    return RuleRegistry(
        rules=[
            ToolPoisoningRule(),
            DataExfiltrationRule(),
            ServerDirectiveOverrideRule(),
            HiddenUnicodeRule(),
            CrossToolShadowingRule(),
            SensitiveSchemaRule(),
            PermissiveSchemaRule(),
            MetadataSecretRule(),
            CapabilityAnnotationRule(),
            UnsafeResourceRule(),
            OAuthAuthHygieneRule(),
        ]
    )


__all__ = [
    "BUILTIN_RULE_CATALOG",
    "CATALOG_BY_ID",
    "CapabilityAnnotationRule",
    "CrossToolShadowingRule",
    "CustomRegexRule",
    "CustomRuleDefinition",
    "CustomRulesFile",
    "DataExfiltrationRule",
    "HiddenUnicodeRule",
    "MetadataSecretRule",
    "OAuthAuthHygieneRule",
    "PermissiveSchemaRule",
    "Rule",
    "RuleMetadata",
    "RuleRegistry",
    "SensitiveSchemaRule",
    "ServerDirectiveOverrideRule",
    "ToolPoisoningRule",
    "UnsafeResourceRule",
    "audit_config_data",
    "audit_config_file",
    "build_default_registry",
    "discover_ide_config_paths",
    "extract_server_entries",
    "load_custom_rules_file",
    "scan_text_for_secret_findings",
    "validate_and_compile_pattern",
]
