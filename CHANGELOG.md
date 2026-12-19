# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [0.1.0] - 2026-12-19

### Added

- Initial release of `mcp-audit` (PyPI distribution: `mcp-server-scanner`, providing both `mcp-audit` and `mcp-server-scanner` CLI commands): security scanner, fuzzer, and CI test runner for Model Context Protocol (MCP) servers.
- Static configuration auditing for IDE MCP client configurations (hardcoded secrets, unpinned packages, insecure HTTP endpoints, dangerous CLI flags).
- Live MCP server inspection, tool-poisoning / prompt-injection detection, and schema fuzzing.
- Rich terminal, JSON, and SARIF output formats with configurable exit codes for CI pipelines.
- Sample vulnerable MCP client configuration (`examples/sample_config.json`) for local testing and demonstrations.

[Unreleased]: https://github.com/azidovex/mcp-audit/compare/v0.1.0...HEAD
[0.1.0]: https://github.com/azidovex/mcp-audit/releases/tag/v0.1.0
