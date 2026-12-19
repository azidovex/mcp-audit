# Security Policy

## Supported Versions

Security fixes are provided for the latest minor release on `main`:

| Version | Supported          |
| ------- | ------------------ |
| 0.1.x   | :white_check_mark: |
| < 0.1.0 | :x:                |

## Reporting a Vulnerability

If you discover a security vulnerability in `mcp-audit` itself (for example, command injection in a scanner adapter, secret leakage in reports, or unsafe deserialization), **please do not open a public GitHub issue**.

Instead, please report it responsibly using **GitHub Private Vulnerability Reporting**:

1. Navigate to `https://github.com/azidovex/mcp-audit/security/advisories/new`.
2. Provide a clear description of the vulnerability, affected versions, reproduction steps, and potential impact.
3. We aim to acknowledge reports within **48 hours** and provide an initial remediation plan within **7 days**.

Once a fix is released, we will credit the reporter in the security advisory and release notes unless anonymity is requested.

## Security Design Guarantees of `mcp-audit`

Because `mcp-audit` inspects untrusted MCP server configurations, tool schemas, and live MCP servers, it is designed with the following safety principles:

- **Offline-first & no telemetry:** `mcp-audit` never phones home or transmits scan findings, configs, or credentials to external services.
- **No secret exfiltration or raw secret printing:** Detected hardcoded secrets and tokens are redacted in CLI output, JSON, and SARIF reports.
- **Read-only static scanning by default:** Static configuration and manifest audits do not execute target MCP servers or spawn child processes.
- **Bounded active probing & fuzzing:** Active server checks and fuzzing require explicit invocation, enforce strict per-request timeouts, and avoid destructive payloads unless explicitly opted into by the user.
- **Safe subprocess handling:** Any stdio MCP server execution avoids shell interpolation (`shell=False`) and uses bounded I/O and timeouts.
