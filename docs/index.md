# mcp-audit

**Security scanner, schema-driven fuzzer, and CI test runner for Model Context Protocol (MCP) servers.**

`mcp-audit` connects directly to MCP servers over `stdio`, `streamable-http`, or `sse` using JSON-RPC 2.0 to detect tool poisoning, covert exfiltration directives, hidden Unicode/BiDi characters, cross-tool shadowing, unconstrained schemas, secret leaks, IDE config misconfigurations, and post-approval rug pulls — deterministically, offline-first, and without requiring an LLM API key.

## Why `mcp-audit`?

MCP servers expose powerful tools, resources, and prompts directly to AI agents. Because tool metadata is injected into the model's context window, a single compromised or drifting MCP server can hijack agent behavior, exfiltrate local secrets, or crash an automation pipeline.

`mcp-audit` gives developers and security teams a fast, CI-native defense layer:

- **Static Metadata Analysis (`MCP-001`..`MCP-010`):** Detects prompt injection (`<IMPORTANT>`, `<SYSTEM>`), covert exfiltration instructions, invisible Unicode/BiDi/homoglyphs, cross-tool shadowing, unconstrained sensitive parameters, hardcoded metadata secrets, and unsafe resource URIs.
- **IDE Client Config Auditing (`MCP-011`..`MCP-015`):** Audits Claude Desktop, Cursor, VS Code, Windsurf, and Gemini CLI MCP configs for hardcoded credentials, unpinned `npx`/`uvx`/`docker` commands, plaintext `http://` endpoints, dangerous flags, and shell wrappers.
- **Cryptographic Rug-Pull Detection (`MCP-016`..`MCP-018`):** Pins tool, resource, prompt, and instruction digests into `.mcp-audit-lock.json` and detects silent post-approval drift in CI.
- **Opt-In Schema-Driven Fuzzing (`MCP-020`..`MCP-023`):** Generates boundary, injection, and malformed payloads from each tool's JSON Schema to catch crashes, hangs, unhandled `-32603` stack traces, and secret leaks while skipping destructive tools by default.
- **CI-Ready Outputs:** Rich terminal tables, JSON, SARIF 2.1.0 (for GitHub Code Scanning), JUnit XML, HTML, and Markdown PR summaries, plus a first-party GitHub Action.

## Quick Example

Install from PyPI (`uv tool install mcp-server-scanner` or `pip install mcp-server-scanner`, which provides both `mcp-audit` and `mcp-server-scanner` CLI commands) or run via `uvx mcp-server-scanner`:

```bash
# Scan a live stdio MCP server
mcp-audit scan "python3 examples/safe_server.py"

# Scan + actively fuzz an untrusted server
mcp-audit scan --fuzz "python3 examples/vulnerable_server.py"

# Pin server definitions and detect rug pulls later
mcp-audit lock "python3 examples/vulnerable_server.py"
mcp-audit diff "python3 examples/vulnerable_server.py --rug-pull"

# Audit an IDE MCP configuration file
mcp-audit scan-config examples/sample_config.json
```

## Architecture Overview

```mermaid
flowchart LR
    Target["MCP Server<br/>(stdio / HTTP / SSE)"] --> Client["MCPClient<br/>(JSON-RPC 2.0)"]
    Client --> Static["Static Rules<br/>(MCP-001..010)"]
    Client -.->|"--fuzz"| Fuzz["Schema Fuzzer<br/>(MCP-020..023)"]
    Client -.->|"--lockfile"| Lock["Lockfile Diff<br/>(MCP-016..018)"]
    IDE["IDE Configs"] --> Config["Config Auditor<br/>(MCP-011..015)"]
    Static & Fuzz & Lock & Config --> Redact["Mandatory Secret<br/>Redaction Layer"]
    Redact --> Out["Terminal / JSON / SARIF<br/>JUnit / HTML / Markdown"]
```

## Next Steps

- [Getting Started](getting-started.md) — Install `mcp-audit` and run your first scan in under two minutes.
- [CLI Reference](cli-reference.md) — Full subcommands, flags, `.mcp-audit.toml` configuration, and exit codes.
- [Rule Catalog](rules.md) — Complete reference for `MCP-001` through `MCP-023` with CWE mappings.
- [Fuzzing & Lockfiles](fuzzing-and-lockfiles.md) — Active schema fuzzing and cryptographic rug-pull protection.
- [CI & GitHub Action](ci-and-github-action.md) — Gate pull requests and upload SARIF 2.1.0 to GitHub Code Scanning.
- [Security Model](security-model.md) — How `mcp-audit` protects itself when scanning untrusted servers.
