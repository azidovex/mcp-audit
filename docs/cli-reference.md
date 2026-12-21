# CLI Reference

Run `mcp-audit --help` or `mcp-audit <command> --help` for built-in usage documentation. Installing the `mcp-server-scanner` PyPI package provides both the `mcp-audit` and `mcp-server-scanner` CLI entry points identically (so `uvx mcp-server-scanner ...` works out of the box).

## Global Options

| Option | Description |
| --- | --- |
| `-V`, `--version` | Show `mcp-audit` version and exit (`0`). |
| `--help` | Show help message and exit. |

## Exit Codes

`mcp-audit` uses deterministic exit codes designed for CI pipelines:

| Code | Name | Meaning |
| --- | --- | --- |
| `0` | `OK` | Scan completed cleanly with no findings at or above `--fail-on` (and no lockfile drift). |
| `1` | `FINDINGS` | One or more findings met or exceeded the `--fail-on` severity threshold. |
| `2` | `USAGE_ERROR` | Invalid CLI arguments, malformed `.mcp-audit.toml`, or missing/invalid input file. |
| `3` | `CONNECTION_ERROR` | Failed to spawn/connect to the target MCP server, handshake failed, or transport timed out. |
| `4` | `LOCKFILE_DRIFT` | `mcp-audit diff` detected unauthorized modifications, additions, or removals against `.mcp-audit-lock.json`. |

---

## `mcp-audit scan`

Scan a live MCP server over `stdio`, `streamable-http`, or `sse`.

```bash
mcp-audit scan TARGET [OPTIONS]
```

### Arguments

- `TARGET` *(required)*: Target MCP server command (e.g. `"python3 server.py"`) or remote URL (e.g. `"https://mcp.example.com/mcp"`).

### Options

| Option | Default | Description |
| --- | --- | --- |
| `-t`, `--transport` | `auto` | Transport protocol: `auto`, `stdio`, `http`, `streamable-http`, or `sse`. |
| `--fuzz` / `--no-fuzz` | `--no-fuzz` | Enable opt-in schema-driven active fuzzing. |
| `--max-fuzz-cases` | `15` | Maximum fuzz cases per tool (`1..500`). |
| `--allow-destructive` | `false` | Allow fuzzing tools annotated with `destructiveHint=true`. |
| `--fail-on` | config (`high`) | Minimum severity to fail: `critical`, `high`, `medium`, `low`, `info`, or `none`. |
| `-f`, `--format` | `table` | Output format: `table`, `json`, `sarif`, `junit`, `html`, or `markdown`. |
| `-o`, `--output` | stdout | Write report to a file instead of stdout. |
| `--timeout` | `30.0` | Per-request timeout in seconds (`0.1..600.0`). |
| `--allow-private-ips` / `--no-allow-private-ips` | config (`true` on `scan`; `false` in `.mcp-audit.toml` template, `lock`, `diff`, and `action.yml`) | Allow HTTP connections to private/loopback IP addresses. |
| `-c`, `--config` | `.mcp-audit.toml` | Path to `.mcp-audit.toml` configuration file. |
| `--lockfile` | none | Optional `.mcp-audit-lock.json` to diff during the scan. |
| `--ignore-rule` | none | Rule ID to suppress (repeatable, e.g. `--ignore-rule MCP-007`). |
| `--env` | none | Explicit `KEY=VALUE` environment variable passed to a `stdio` server (repeatable). |

### Examples

```bash
# Static scan with SARIF output for GitHub Code Scanning
mcp-audit scan "python3 -m my_server" --format sarif --output mcp-audit.sarif

# Scan a remote Streamable HTTP server with strict SSRF protection
mcp-audit scan "https://mcp.example.com/mcp" --transport streamable-http --no-allow-private-ips

# Scan + fuzz + lockfile verification in one pass
mcp-audit scan "python3 server.py" --fuzz --lockfile .mcp-audit-lock.json --fail-on medium
```

---

## `mcp-audit lock`

Connect to a live MCP server and pin its tools, resources, prompts, and instructions into a canonical SHA-256 lockfile.

```bash
mcp-audit lock TARGET [OPTIONS]
```

| Option | Default | Description |
| --- | --- | --- |
| `-t`, `--transport` | `auto` | Transport protocol: `auto`, `stdio`, `http`, `streamable-http`, or `sse`. |
| `-o`, `--output` | `.mcp-audit-lock.json` | Path to write the lockfile. |
| `--timeout` | `30.0` | Per-request timeout in seconds. |
| `--allow-private-ips` / `--no-allow-private-ips` | `false` | Allow HTTP connections to private/loopback IP addresses. |
| `--env` | none | Explicit `KEY=VALUE` environment variable for `stdio` servers (repeatable). |

---

## `mcp-audit diff`

Compare a live MCP server against a pinned `.mcp-audit-lock.json` to detect rug pulls and silent drift.

```bash
mcp-audit diff TARGET [OPTIONS]
```

| Option | Default | Description |
| --- | --- | --- |
| `-l`, `--lockfile` | `.mcp-audit-lock.json` | Path to pinned lockfile. |
| `-t`, `--transport` | `auto` | Transport protocol: `auto`, `stdio`, `http`, `streamable-http`, or `sse`. |
| `-f`, `--format` | `table` | Output format: `table` or `json`. |
| `--fail-on-drift` / `--no-fail-on-drift` | `--fail-on-drift` | Exit with code `4` when drift is detected. |
| `--timeout` | `30.0` | Per-request timeout in seconds. |
| `--allow-private-ips` / `--no-allow-private-ips` | `false` | Allow HTTP connections to private/loopback IP addresses. |
| `--env` | none | Explicit `KEY=VALUE` environment variable for `stdio` servers (repeatable). |

---

## `mcp-audit scan-config`

Audit local IDE or AI agent MCP client configuration files (Claude Desktop, Cursor, VS Code, Windsurf, Gemini CLI, Zed, Continue).

```bash
mcp-audit scan-config [PATH] [OPTIONS]
```

- If `PATH` is provided, audits that specific JSON configuration file.
- If `PATH` is omitted, auto-discovers standard IDE MCP config locations on the host, including:
  - Claude Desktop, Cursor, VS Code, Windsurf, and Gemini CLI
  - Zed (`~/.config/zed/settings.json`, `~/Library/Application Support/Zed/settings.json`, `%APPDATA%\Zed\settings.json`)
  - Continue (`~/.continue/config.json`)

| Option | Default | Description |
| --- | --- | --- |
| `-f`, `--format` | `table` | Output format: `table`, `json`, `sarif`, `junit`, `html`, or `markdown`. |
| `-o`, `--output` | stdout | Write report to a file instead of stdout. |
| `--fail-on` | `high` | Minimum severity to fail: `critical`, `high`, `medium`, `low`, `info`, or `none`. |
| `-c`, `--config` | `.mcp-audit.toml` | Path to `.mcp-audit.toml` configuration file. |

---

## `mcp-audit init`

Scaffold `.mcp-audit.toml` and `.github/workflows/mcp-audit.yml` in a project directory.

```bash
mcp-audit init [OPTIONS]
```

| Option | Default | Description |
| --- | --- | --- |
| `-d`, `--directory` | `.` | Target directory for scaffolded files. |
| `--force` | `false` | Overwrite existing files if they already exist. |

---

## `mcp-audit rules`

Print the full built-in security rule catalog (`MCP-001`..`MCP-023`) with default severity and category.

```bash
mcp-audit rules
```
