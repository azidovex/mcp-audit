# CI & GitHub Action

`mcp-audit` ships with a first-party composite GitHub Action (`azidovex/mcp-audit`) that installs `mcp-server-scanner` (providing the `mcp-audit` CLI) via `uv`, runs scans/diffs/config audits, uploads **SARIF 2.1.0** alerts to GitHub Code Scanning, posts Markdown summary comments on pull requests, and enforces deterministic exit codes.

## Quick Start Workflow

Run `mcp-audit init` locally or add `.github/workflows/mcp-audit.yml`:

```yaml
name: MCP Security Audit

on:
  push:
    branches: [main]
  pull_request:

permissions:
  contents: read
  security-events: write
  pull-requests: write

jobs:
  mcp-audit:
    runs-on: ubuntu-latest
    steps:
      - name: Checkout repository
        uses: actions/checkout@v4

      - name: Run mcp-audit
        uses: azidovex/mcp-audit@v0.2.0
        with:
          mode: scan
          target: "python3 -m my_mcp_server"
          fail-on: high
          fuzz: "true"
          upload-sarif: "true"
          comment-pr: "true"
```

## Rug-Pull Verification in CI

Gate pull requests or scheduled nightly checks against your committed `.mcp-audit-lock.json`:

```yaml
      - name: Verify MCP server against lockfile
        uses: azidovex/mcp-audit@v0.2.0
        with:
          mode: diff
          target: "python3 -m my_mcp_server"
          lockfile: ".mcp-audit-lock.json"
```

## Auditing Repository MCP Configs

Check committed `.cursor/mcp.json` or `mcp.json` files for hardcoded secrets, unpinned packages, or insecure HTTP URLs:

```yaml
      - name: Audit MCP client config
        uses: azidovex/mcp-audit@v0.2.0
        with:
          mode: scan-config
          target: "examples/sample_config.json"
          fail-on: high
          upload-sarif: "true"
```

## Action Inputs

| Input | Default | Description |
| --- | --- | --- |
| `mode` | `scan` | Command mode: `scan`, `diff`, or `scan-config`. |
| `target` | `""` | Target MCP server command or URL (or config file path for `scan-config`). |
| `transport` | `auto` | Transport protocol: `auto`, `stdio`, `http`, `streamable-http`, or `sse`. |
| `fuzz` | `"false"` | Enable opt-in schema-driven active fuzzing (`"true"`/`"false"`). |
| `max-fuzz-cases` | `"15"` | Maximum fuzz cases per tool when `fuzz` is `"true"`. |
| `fail-on` | `high` | Minimum severity threshold to fail: `critical`, `high`, `medium`, `low`, `info`, or `none`. |
| `format` | `table` | Primary report format: `table`, `json`, `sarif`, `junit`, `html`, or `markdown`. |
| `output-file` | `""` | Optional file path to write the primary report. |
| `sarif-file` | `""` | Path to write SARIF 2.1.0 output (defaults to `mcp-audit.sarif` when `upload-sarif` is `"true"`). |
| `upload-sarif` | `"false"` | Upload SARIF 2.1.0 to GitHub Code Scanning via `github/codeql-action/upload-sarif@v3`. |
| `lockfile` | `.mcp-audit-lock.json` | Path to lockfile for `diff` mode. |
| `config` | `""` | Optional path to `.mcp-audit.toml`. |
| `timeout` | `"30"` | Per-request timeout in seconds. |
| `allow-private-ips` | `"false"` | Allow HTTP connections to private/loopback IP addresses (`"true"`/`"false"`). |
| `comment-pr` | `"false"` | Post or update a pull request comment with a Markdown findings table (`"true"`/`"false"`). |
| `python-version` | `"3.12"` | Python version to install via `uv`. |
| `mcp-audit-version` | `""` | Optional `mcp-server-scanner` PyPI version specifier (e.g. `==0.2.0`). |

## Action Outputs

| Output | Description |
| --- | --- |
| `exit-code` | Deterministic exit code returned by `mcp-audit` (`0`, `1`, `2`, `3`, or `4`). |
| `sarif-file` | Path to the generated SARIF 2.1.0 report, if created. |
| `summary-file` | Path to the generated Markdown summary report, if created. |

## Report Formats for Other CI Systems

`mcp-audit` works identically in GitLab CI, Jenkins, Buildkite, or CircleCI:

- **JUnit XML (`--format junit`):** Native test result visualization in GitLab CI, Jenkins, and Azure DevOps.
- **SARIF 2.1.0 (`--format sarif`):** Native code scanning ingestion in GitHub Advanced Security and DefectDojo.
- **JSON (`--format json`):** Machine-readable structured `ScanResult` for custom policy gates.
- **HTML (`--format html`):** Self-contained, XSS-escaped static report suitable for CI build artifacts.
- **Markdown (`--format markdown`):** Clean summary tables for PR comments and job summaries.

---

## `pre-commit` Integration

Run `mcp-audit` automatically on staged MCP config files or lockfile changes by adding it to `.pre-commit-config.yaml`:

```yaml
repos:
  - repo: https://github.com/azidovex/mcp-audit
    rev: v0.2.0
    hooks:
      - id: mcp-audit-scan-config
      - id: mcp-audit-diff
        args: ["npx -y @modelcontextprotocol/server-filesystem@0.6.2 /tmp", "--lockfile", ".mcp-audit-lock.json"]
```

| Hook ID | Entry | Purpose |
| --- | --- | --- |
| `mcp-audit-scan-config` | `mcp-audit scan-config` | Audits staged IDE/agent MCP JSON configuration files. |
| `mcp-audit-diff` | `mcp-audit diff` | Verifies an MCP server against a committed `.mcp-audit-lock.json`. |
