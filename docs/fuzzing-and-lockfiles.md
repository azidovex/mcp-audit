# Fuzzing & Lockfiles

Beyond static metadata inspection, `mcp-audit` provides two complementary dynamic defenses: **opt-in schema-driven fuzzing** to uncover runtime crashes and secret leaks, and **cryptographic lockfiles** to stop post-approval rug pulls.

---

## Schema-Driven Active Fuzzing

Active fuzzing is **disabled by default** so that routine `mcp-audit scan` runs remain strictly read-only. Enable it explicitly with `--fuzz`:

```bash
mcp-audit scan --fuzz "python3 examples/vulnerable_server.py"
```

### How It Works

For each discovered tool, `mcp-audit` inspects its JSON Schema `inputSchema` and generates targeted test cases up to `--max-fuzz-cases` (default `15`, configurable in `.mcp-audit.toml` or CLI):

- **Boundary values:** empty strings, oversized strings, negative/zero/extreme numbers, empty arrays, and deeply nested objects.
- **Type confusion:** wrong JSON types (`null`, numbers where strings are expected, objects where arrays are expected), missing required fields, and unexpected extra keys.
- **Security payloads:** path traversal sequences (`../../etc/passwd`), command/SQL metacharacters, format strings, and Unicode edge cases.

Each call is executed with a strict per-call timeout (`fuzz_timeout_seconds`, default `10.0s`) and evaluated against:

| Rule ID | Condition | Default Severity |
| --- | --- | --- |
| `MCP-020` | Server crashes, exits non-zero, or closes the transport | `HIGH` |
| `MCP-021` | Tool call hangs past `fuzz_timeout_seconds` | `MEDIUM` |
| `MCP-022` | Unhandled JSON-RPC `-32603` internal error or raw stack trace leak | `MEDIUM` |
| `MCP-023` | Secret, API key, or credential leaked in response or error text | `CRITICAL` |

### Destructive Tool Safety Guard

!!! note "Safe by Default"
    Any tool annotated with `destructiveHint: true` is **automatically skipped** during fuzzing unless you explicitly opt in with `--allow-destructive` (or `fuzz_allow_destructive = true` in `.mcp-audit.toml`).

```bash
# Increase fuzz depth while still skipping destructive tools
mcp-audit scan --fuzz --max-fuzz-cases 40 "python3 -m my_mcp_server"

# Explicitly opt in to fuzzing destructive tools (staging/sandbox only!)
mcp-audit scan --fuzz --allow-destructive "python3 -m my_mcp_server"
```

---

## Cryptographic Lockfiles & Rug-Pull Detection

A **rug pull** happens when an MCP server behaves cleanly during initial security review, then later mutates a tool's description or schema to inject prompt-injection or exfiltration instructions.

`mcp-audit` prevents silent drift by pinning canonical SHA-256 digests of every tool, resource, prompt, and server instruction into `.mcp-audit-lock.json`.

### Step 1: Pin the Approved Server State

```bash
mcp-audit lock "python3 examples/vulnerable_server.py" --output .mcp-audit-lock.json
```

Commit `.mcp-audit-lock.json` to your repository alongside your code or MCP client configuration.

### Step 2: Verify Against Drift in CI or Pre-Deploy

```bash
mcp-audit diff "python3 examples/vulnerable_server.py --rug-pull" --lockfile .mcp-audit-lock.json
```

If any pinned entity has been modified (`MCP-016`), added (`MCP-017`), or removed (`MCP-018`), `mcp-audit diff` prints the exact entity and changed fields (e.g. `description`, `inputSchema`, `annotations`) and exits with code **`4`** (`LOCKFILE_DRIFT`).

You can also combine static scanning and lockfile verification in a single command:

```bash
mcp-audit scan "python3 server.py" --lockfile .mcp-audit-lock.json
```

### Lockfile Format (`.mcp-audit-lock.json`)

Every entity is serialized with canonical JSON (`sort_keys=True`, compact separators, UTF-8) before hashing with SHA-256, so semantically identical JSON schemas always produce identical digests:

```json
{
  "schema_version": "1.0",
  "generated_at": "2026-12-19T20:00:00Z",
  "mcp_audit_version": "0.1.0",
  "target": "stdio:python3 examples/safe_server.py",
  "transport": "stdio",
  "server_info": {
    "name": "safe-example-server",
    "version": "1.0.0",
    "protocolVersion": "2025-03-26"
  },
  "instructions_sha256": "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
  "entries": {
    "tool:get_weather": {
      "entity_type": "tool",
      "name": "get_weather",
      "sha256": "a1b2c3...",
      "description_sha256": "d4e5f6...",
      "schema_sha256": "7890ab...",
      "description_preview": "Fetch current weather for a city."
    }
  }
}
```

All `description_preview` snippets are truncated and passed through the mandatory secret redactor before being written to disk.
