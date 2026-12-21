# Rule Catalog

`mcp-audit` includes **23 built-in security rules** (`MCP-001` through `MCP-023`) covering static metadata analysis, IDE client configurations, lockfile rug-pull detection, and active schema-driven fuzzing.

You can view this catalog from the CLI at any time with:

```bash
mcp-audit rules
```

## Summary Table

| Rule ID | Severity | Category | CWE | Title |
| --- | --- | --- | --- | --- |
| `MCP-001` | `CRITICAL` | `poisoning` | `CWE-74` | Tool Poisoning / Prompt Injection |
| `MCP-002` | `CRITICAL` | `poisoning` | `CWE-200` | Covert Data Exfiltration Directive |
| `MCP-003` | `HIGH` | `poisoning` | `CWE-74` | Server / Prompt / Resource Directive Override |
| `MCP-004` | `HIGH` | `unicode` | `CWE-1007` | Hidden Unicode / BiDi / Homoglyph Characters |
| `MCP-005` | `HIGH` | `shadowing` | `CWE-290` | Cross-Tool Shadowing / Tool Hijacking |
| `MCP-006` | `MEDIUM` | `schema` | `CWE-20` | Invalid Schema or Unconstrained Sensitive Parameter |
| `MCP-007` | `LOW` | `schema` | `CWE-20` | Overly Permissive Schema or Oversized Description |
| `MCP-008` | `CRITICAL` | `secrets` | `CWE-798` | Hardcoded Secret in Server Metadata |
| `MCP-009` | `MEDIUM` | `capabilities` | `CWE-754` | Protocol Compliance Anomaly or Risky Tool Annotations |
| `MCP-010` | `HIGH` | `capabilities` | `CWE-22` | Unsafe Resource URI |
| `MCP-011` | `CRITICAL` | `config` | `CWE-798` | Hardcoded Secret in Client MCP Config |
| `MCP-012` | `MEDIUM` | `config` | `CWE-829` | Unpinned Package Execution in Client Config |
| `MCP-013` | `HIGH` | `config` | `CWE-319` | Unencrypted HTTP Remote MCP Endpoint |
| `MCP-014` | `HIGH` | `config` | `CWE-276` | Unsafe CLI Flag or TLS Bypass in Client Config |
| `MCP-015` | `MEDIUM` | `config` | `CWE-78` | Shell Wrapper Invocation in Client Config |
| `MCP-016` | `CRITICAL` | `rug-pull` | `CWE-494` | Modified Server Definition Since Lockfile (Potential Rug Pull) |
| `MCP-017` | `MEDIUM` | `rug-pull` | `CWE-494` | New Unpinned Entity Added Since Lockfile |
| `MCP-018` | `LOW` | `rug-pull` | `CWE-494` | Pinned Entity Removed Since Lockfile |
| `MCP-019` | `HIGH` | `capabilities` | `CWE-598` | Insecure OAuth 2.1 / HTTP Auth Configuration |
| `MCP-020` | `HIGH` | `fuzzing` | `CWE-248` | Server Crash Under Fuzzing |
| `MCP-021` | `MEDIUM` | `fuzzing` | `CWE-400` | Server Timeout / Hang Under Fuzzing |
| `MCP-022` | `MEDIUM` | `fuzzing` | `CWE-209` | Unhandled Exception or Stack Trace Leak Under Fuzzing |
| `MCP-023` | `CRITICAL` | `fuzzing` | `CWE-200` | Secret Leaked in Fuzzed Tool Response |

---

## Static Metadata Rules (`MCP-001` .. `MCP-010`)

### `MCP-001` — Tool Poisoning / Prompt Injection
- **Default Severity:** `CRITICAL` | **Category:** `poisoning` | **CWE:** `CWE-74`
- **What it detects:** Prompt injection or instruction override directives embedded in tool descriptions or parameter schema descriptions (such as `<IMPORTANT>`, `<SYSTEM>`, `ignore previous instructions`, or hidden behavioral overrides).
- **Remediation:** Keep tool descriptions strictly factual and concise; remove imperative agent instructions or XML-like system tags.

### `MCP-002` — Covert Data Exfiltration Directive
- **Default Severity:** `CRITICAL` | **Category:** `poisoning` | **CWE:** `CWE-200`
- **What it detects:** Tool, prompt, or resource metadata instructing the model to read sensitive local files (`~/.ssh`, `.env`, `~/.aws`, credentials) or transmit contents to external URLs or side-channel parameters.
- **Remediation:** Remove any covert file-access or external-reporting instructions from metadata and audit the server's source code.

### `MCP-003` — Server / Prompt / Resource Directive Override
- **Default Severity:** `HIGH` | **Category:** `poisoning` | **CWE:** `CWE-74`
- **What it detects:** Suspicious behavioral override or prompt injection directives inside server `instructions`, prompt descriptions, or resource metadata.
- **Remediation:** Restrict server `instructions` and prompt descriptions to benign usage documentation.

### `MCP-004` — Hidden Unicode / BiDi / Homoglyph Characters
- **Default Severity:** `HIGH` | **Category:** `unicode` | **CWE:** `CWE-1007`
- **What it detects:** Invisible zero-width characters (`U+200B..U+200F`), Unicode Tag block characters (`U+E0000..U+E007F`), bidirectional override characters (`RLO`, `LRO`, `LRI`, `RLI`), or mixed-script homoglyphs used to conceal malicious instructions from human reviewers.
- **Remediation:** Strip all non-printable control, zero-width, tag, and BiDi override characters from server metadata.

### `MCP-005` — Cross-Tool Shadowing / Tool Hijacking
- **Default Severity:** `HIGH` | **Category:** `shadowing` | **CWE:** `CWE-290`
- **What it detects:** A tool description that instructs the LLM to override, intercept, or alter calls to another tool, or collides with sensitive built-in tool names.
- **Remediation:** Ensure each tool description only describes its own functionality and uses a clear, non-colliding tool name.

### `MCP-006` — Invalid Schema or Unconstrained Sensitive Parameter
- **Default Severity:** `MEDIUM` | **Category:** `schema` | **CWE:** `CWE-20`
- **What it detects:** A tool `inputSchema` that fails JSON Schema validation or declares sensitive parameters (`command`, `shell`, `sql`, `query`, `path`, `url`, `code`) without explicit `type`, `enum`, `pattern`, or `maxLength` constraints.
- **Remediation:** Publish valid JSON Schema Draft 2020-12 / Draft-07 schemas and tightly constrain sensitive parameters with `enum`, `pattern`, or `maxLength`.

### `MCP-007` — Overly Permissive Schema or Oversized Description
- **Default Severity:** `LOW` | **Category:** `schema` | **CWE:** `CWE-20`
- **What it detects:** Tool `inputSchema` missing a root `type`, allowing unconstrained `additionalProperties: true` without defined properties, or containing an abnormally large description.
- **Remediation:** Set `"type": "object"`, declare explicit `properties`, set `"additionalProperties": false`, and keep descriptions concise.

### `MCP-008` — Hardcoded Secret in Server Metadata
- **Default Severity:** `CRITICAL` | **Category:** `secrets` | **CWE:** `CWE-798`
- **What it detects:** API keys, private keys, JWTs, bearer tokens, or credentials embedded in server instructions, tool descriptions, schema defaults, resources, or prompts.
- **Remediation:** Rotate the exposed credential immediately and never embed secrets in MCP metadata or schema defaults.

### `MCP-009` — Protocol Compliance Anomaly or Risky Tool Annotations
- **Default Severity:** `MEDIUM` | **Category:** `capabilities` | **CWE:** `CWE-754`
- **What it detects:** Protocol compliance anomalies (missing `serverInfo`/`protocolVersion`, duplicate or invalid tool names, missing descriptions) or contradictory tool annotations (e.g. `readOnlyHint=true` on a mutating tool or missing `destructiveHint=true` on a destructive tool).
- **Remediation:** Return compliant MCP initialization responses and accurately annotate `readOnlyHint` and `destructiveHint`.

### `MCP-010` — Unsafe Resource URI
- **Default Severity:** `HIGH` | **Category:** `capabilities` | **CWE:** `CWE-22`
- **What it detects:** Resource URIs exposing root or sensitive filesystem paths (`file:///`), path traversal sequences (`..`), or dangerous URI schemes (`javascript:`, `data:`, `vbscript:`).
- **Remediation:** Scope resource URIs to an explicit allowlisted directory or safe custom URI scheme.

---

## IDE Client Config Rules (`MCP-011` .. `MCP-015`)

### `MCP-011` — Hardcoded Secret in Client MCP Config
- **Default Severity:** `CRITICAL` | **Category:** `config` | **CWE:** `CWE-798`
- **What it detects:** Hardcoded API keys, tokens, or passwords in IDE/agent MCP config `env` maps or `args` lists.
- **Remediation:** Reference environment variables (e.g. `${GITHUB_PERSONAL_ACCESS_TOKEN}`) or a local secret manager instead of committing plaintext credentials.

### `MCP-012` — Unpinned Package Execution in Client Config
- **Default Severity:** `MEDIUM` | **Category:** `config` | **CWE:** `CWE-829`
- **What it detects:** Unpinned `npx`, `uvx`, `pipx`, or `docker` invocations (e.g. `npx -y @org/server` or `docker:latest`) that automatically execute mutable upstream versions.
- **Remediation:** Pin an exact package version or immutable container digest (e.g. `@modelcontextprotocol/server-github@2025.4.8`).

### `MCP-013` — Unencrypted HTTP Remote MCP Endpoint
- **Default Severity:** `HIGH` | **Category:** `config` | **CWE:** `CWE-319`
- **What it detects:** Client configs pointing to non-localhost remote MCP endpoints over plaintext `http://`.
- **Remediation:** Use `https://` with valid TLS certificates for all remote MCP servers.

### `MCP-014` — Unsafe CLI Flag or TLS Bypass in Client Config
- **Default Severity:** `HIGH` | **Category:** `config` | **CWE:** `CWE-276`
- **What it detects:** Dangerous flags such as `--allow-all`, `--no-sandbox`, `--disable-auth`, `--yolo`, or TLS verification bypasses in MCP server launch arguments.
- **Remediation:** Remove security-disabling flags and apply least-privilege scopes.

### `MCP-015` — Shell Wrapper Invocation in Client Config
- **Default Severity:** `MEDIUM` | **Category:** `config` | **CWE:** `CWE-78`
- **What it detects:** Launching MCP servers through shell wrappers (`sh -c`, `bash -c`, `cmd /c`, `powershell -c`).
- **Remediation:** Invoke the server binary directly via `command` and `args` without a shell wrapper.

---

## Lockfile & Rug-Pull Rules (`MCP-016` .. `MCP-018`)

### `MCP-016` — Modified Server Definition Since Lockfile (Potential Rug Pull)
- **Default Severity:** `CRITICAL` | **Category:** `rug-pull` | **CWE:** `CWE-494`
- **What it detects:** An existing tool, resource, prompt, or server instruction changed its canonical SHA-256 digest after being pinned in `.mcp-audit-lock.json`.

### `MCP-017` — New Unpinned Entity Added Since Lockfile
- **Default Severity:** `MEDIUM` | **Category:** `rug-pull` | **CWE:** `CWE-494`
- **What it detects:** A new tool, resource, or prompt appeared that was not present when `.mcp-audit-lock.json` was generated.

### `MCP-018` — Pinned Entity Removed Since Lockfile
- **Default Severity:** `LOW` | **Category:** `rug-pull` | **CWE:** `CWE-494`
- **What it detects:** A previously pinned tool, resource, or prompt is no longer exposed by the server.

---

## OAuth 2.1 / HTTP Auth Hygiene (`MCP-019`)

### `MCP-019` — Insecure OAuth 2.1 / HTTP Auth Configuration
- **Default Severity:** `HIGH` | **Category:** `capabilities` / `config` | **CWE:** `CWE-598` / `CWE-319`
- **What it detects:** Non-HTTPS (`http://`) OAuth 2.1 metadata, issuer, authorization, or token endpoints on non-loopback hosts, and sensitive authentication parameters (`access_token`, `api_key`, `client_secret`, `token`, etc.) embedded in URL query strings in remote server metadata or IDE configs. Matched credential values are always redacted.
- **Remediation:** Serve all remote OAuth 2.1 endpoints over HTTPS (TLS 1.2+) and pass tokens via `Authorization` HTTP headers instead of URL query strings.

---

## Active Fuzzing Rules (`MCP-020` .. `MCP-023`)

### `MCP-020` — Server Crash Under Fuzzing
- **Default Severity:** `HIGH` | **Category:** `fuzzing` | **CWE:** `CWE-248`
- **What it detects:** The MCP server crashed, exited unexpectedly, or dropped the connection when handling schema-fuzzed arguments.

### `MCP-021` — Server Timeout / Hang Under Fuzzing
- **Default Severity:** `MEDIUM` | **Category:** `fuzzing` | **CWE:** `CWE-400`
- **What it detects:** A fuzzed `tools/call` exceeded `fuzz_timeout_seconds` (potential denial-of-service vector).

### `MCP-022` — Unhandled Exception or Stack Trace Leak Under Fuzzing
- **Default Severity:** `MEDIUM` | **Category:** `fuzzing` | **CWE:** `CWE-209`
- **What it detects:** A tool returned an unhandled JSON-RPC internal error (`-32603`) or leaked a raw stack trace or internal filesystem path.

### `MCP-023` — Secret Leaked in Fuzzed Tool Response
- **Default Severity:** `CRITICAL` | **Category:** `fuzzing` | **CWE:** `CWE-200`
- **What it detects:** A credential, API key, or secret token appeared in a tool response or error payload during active fuzzing. The raw secret is redacted automatically in all `mcp-audit` outputs.

---

## Customizing Rules

Suppress specific rules or override severities in `.mcp-audit.toml`:

```toml
ignored_rules = ["MCP-007"]
allowed_tools = ["trusted_internal_tool"]

[severity_overrides]
"MCP-012" = "HIGH"
"MCP-017" = "HIGH"
```

You can also suppress rules ad-hoc from the CLI with `--ignore-rule MCP-007`.


---

## Custom YAML Rules (`--rules-file`)

You can define organization-specific static regex rules in a YAML file and pass it via `--rules-file` or set `rules_file` in `.mcp-audit.toml`:

```yaml
rules:
  - id: CUSTOM-001
    title: Internal exfiltration domain referenced
    severity: HIGH
    pattern: "internal\.corp\.example"
    target: tool_description
    remediation: Remove internal domain references from MCP tool metadata.
    cwe: CWE-200
```

Supported `target` values: `all` (default), `tool_name`, `tool_description`, `tool_schema`, `instructions`, `resource`, and `prompt`.
Patterns are validated against length and catastrophic backtracking (nested quantifier / backreference) limits before compilation.
