# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [0.2.1] - 2026-12-21

### Changed

- Changed GitHub Action Marketplace display name in `action.yml` to `MCP Server Security Scanner & Fuzzer` for uniqueness.

## [0.2.0] - 2026-12-21

### Added

- **Zed & Continue IDE config auto-discovery and parsing** (#16, thanks @brevitywithorion): `mcp-audit scan-config` now auto-discovers and audits Zed (`context_servers`) and Continue (`mcpServers` / `experimental.modelContextProtocolServers`) MCP configurations alongside Claude Desktop, Cursor, VS Code, Windsurf, and Gemini CLI.
- **First-party `pre-commit` hooks** (#17, thanks @brevitywithorion): Added root `.pre-commit-hooks.yaml` exposing `mcp-audit-scan-config` and `mcp-audit-diff` hooks with documentation in `docs/ci-and-github-action.md`.
- **OAuth 2.1 / HTTP auth hygiene rule (`MCP-019`)** (#18, thanks @brevitywithorion): Detects non-HTTPS OAuth metadata/issuer/token endpoints on remote hosts and sensitive auth parameters embedded in URL query strings, with mandatory secret redaction (`[REDACTED:QUERY_CREDENTIAL]`).
- **Custom user-defined YAML rules (`--rules-file`)** (#19, thanks @brevitywithorion): Load organization-specific static regex rules (`CUSTOM-*`) via `--rules-file` or `.mcp-audit.toml` with strict Pydantic v2 validation, safe `yaml.safe_load()` parsing, and ReDoS complexity guards.
- **Multi-server batch scanning (`scan-batch`)** (#20, thanks @brevitywithorion): Scan all `stdio` and `http`/`sse` MCP servers declared in an IDE/workspace config file in isolation with partial-failure resilience and per-server attribution across `table`, `json`, `sarif`, and `markdown` outputs.

### Fixed

- Updated `mcp-audit scan-config` to accept multiple JSON config paths in a single invocation so `.pre-commit-hooks.yaml` works seamlessly when multiple config files are staged together.
- Enforced unconditional secret redaction on `scan_batch` and `scan_snapshot` results, matching `scan_server`.

## [0.1.0] - 2026-12-19

### Added

- Initial release of `mcp-audit` (PyPI distribution: `mcp-server-scanner`, providing both `mcp-audit` and `mcp-server-scanner` CLI commands): security scanner, fuzzer, and CI test runner for Model Context Protocol (MCP) servers.
- Static configuration auditing for IDE MCP client configurations (hardcoded secrets, unpinned packages, insecure HTTP endpoints, dangerous CLI flags).
- Live MCP server inspection, tool-poisoning / prompt-injection detection, and schema fuzzing.
- Rich terminal, JSON, and SARIF output formats with configurable exit codes for CI pipelines.
- Sample vulnerable MCP client configuration (`examples/sample_config.json`) for local testing and demonstrations.

[Unreleased]: https://github.com/azidovex/mcp-audit/compare/v0.2.1...HEAD
[0.2.1]: https://github.com/azidovex/mcp-audit/compare/v0.2.0...v0.2.1
[0.2.0]: https://github.com/azidovex/mcp-audit/compare/v0.1.0...v0.2.0
[0.1.0]: https://github.com/azidovex/mcp-audit/releases/tag/v0.1.0
