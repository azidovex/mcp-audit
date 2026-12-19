# `mcp-audit` Architecture & Design

> **Security scanner, fuzzer, and CI test runner for Model Context Protocol (MCP) servers.**

- **Repository:** `azidovex/mcp-audit`
- **Package / CLI:** `mcp-audit` (`import mcp_audit`)
- **Python:** `>= 3.11` (strictly typed, PEP 561 `py.typed`)
- **Lockfile:** `.mcp-audit-lock.json`
- **Config:** `.mcp-audit.toml`
- **Cache:** `.mcp_audit_cache/`

---

## 1. Goals & Non-Goals

### Goals
1. **Protocol-native inspection:** Connect directly to live MCP servers over `stdio`, `streamable-http`, or `sse` using JSON-RPC 2.0 (`2024-11-05` and `2025-03-26`) without depending on an LLM at scan time.
2. **Defense-in-depth static & dynamic analysis:** Combine deterministic static rules (tool poisoning, invisible Unicode/BiDi, cross-tool shadowing, unconstrained schemas, embedded secrets, risky capabilities) with opt-in schema-driven active fuzzing, cryptographic rug-pull detection, and local IDE config auditing.
3. **CI-first ergonomics:** Deterministic exit codes, SARIF 2.1.0 for GitHub Code Scanning, Markdown PR summaries, JSON for pipelines, and a reusable GitHub Action.
4. **Hardened self-security:** `mcp-audit` intentionally interacts with untrusted MCP servers. The scanner itself must resist command injection, zombie subprocesses, SSRF, response-size OOMs, and accidental secret leakage in CI logs.

### Non-Goals
- **No LLM-in-the-loop scanning by default:** Rules are deterministic, fast, offline-capable, and reproducible in CI without API keys or non-deterministic verdicts.
- **No automatic exploitation or destructive mutation by default:** Active fuzzing is strictly opt-in (`--fuzz`) and skips tools annotated with `destructiveHint=true` unless explicitly overridden (`--allow-destructive`).
- **Not an MCP runtime proxy/firewall:** `mcp-audit` is a pre-deployment/CI scanner, lockfile verifier, and auditor, not an inline production gateway.

---

## 2. System Architecture & Component Boundaries

```mermaid
flowchart TB
    subgraph CLI_Layer["CLI & CI Entrypoints"]
        CLI["cli.py (Typer)"]
        CFG["config.py (.mcp-audit.toml)"]
        GHA["action.yml (GitHub Action)"]
    end

    subgraph Protocol_Layer["Protocol & Transport Layer"]
        CLIENT["client.py (MCPClient JSON-RPC 2.0)"]
        T_BASE["transports/base.py (Transport Protocol)"]
        T_STDIO["transports/stdio.py (Safe Subprocess)"]
        T_HTTP["transports/http.py (Streamable HTTP / SSE)"]
    end

    subgraph Analysis_Layer["Security Analysis Engines"]
        SCANNER["scanner.py (Orchestrator)"]
        RULES["rules/ (Static Rule Engine MCP-001..010)"]
        FUZZER["fuzzer.py (Schema-Driven Fuzzer MCP-020..023)"]
        LOCK["lockfile.py (Rug-Pull Diff MCP-016..018)"]
        CONFAUDIT["config_auditor.py (IDE Config Auditor MCP-011..015)"]
    end

    subgraph Core_Layer["Shared Core & Safety"]
        MODELS["models.py (Pydantic v2 Contracts)"]
        REDACT["redaction.py (Mandatory Secret Redactor)"]
    end

    subgraph Report_Layer["Reporters"]
        R_TERM["reporters/terminal.py (Rich)"]
        R_JSON["reporters/json_reporter.py"]
        R_SARIF["reporters/sarif.py (SARIF 2.1.0)"]
        R_MD["reporters/markdown.py"]
    end

    GHA --> CLI
    CLI --> CFG
    CLI --> SCANNER
    CLI --> LOCK
    CLI --> CONFAUDIT
    CLI --> Report_Layer

    SCANNER --> CLIENT
    SCANNER --> RULES
    SCANNER --> FUZZER
    SCANNER --> LOCK
    LOCK --> CLIENT
    FUZZER --> CLIENT

    CLIENT --> T_BASE
    T_BASE --> T_STDIO
    T_BASE --> T_HTTP

    SCANNER --> REDACT
    FUZZER --> REDACT
    CONFAUDIT --> REDACT
    LOCK --> REDACT
    Report_Layer --> REDACT

    Protocol_Layer -.-> MODELS
    Analysis_Layer -.-> MODELS
    Report_Layer -.-> MODELS
    CLI_Layer -.-> MODELS
```

### Package Layout & Ownership Boundaries

| Module / Directory | Responsibility | Primary Owner |
|---|---|---|
| `src/mcp_audit/models.py` | Shared Pydantic v2 contracts, enums, exit codes (zero internal deps) | `architect` |
| `src/mcp_audit/redaction.py` | Regex + entropy secret detection and recursive redaction | `protocol-dev` |
| `src/mcp_audit/transports/{base,stdio,http}.py` | Safe subprocess and hardened HTTP/SSE transports | `protocol-dev` |
| `src/mcp_audit/client.py` | MCP JSON-RPC 2.0 client (`initialize`, paginated `*/list`, `tools/call`) | `protocol-dev` |
| `src/mcp_audit/rules/` | Static rule engine (`MCP-001`..`MCP-010`) + `RuleRegistry` | `scanner-dev` |
| `src/mcp_audit/fuzzer.py` | Schema-driven payload generator & active fuzz runner (`MCP-020`..`MCP-023`) | `scanner-dev` |
| `src/mcp_audit/lockfile.py` | Canonical hashing, `.mcp-audit-lock.json` I/O, rug-pull diff (`MCP-016`..`MCP-018`) | `scanner-dev` |
| `src/mcp_audit/config_auditor.py` | IDE/client MCP config parser & auditor (`MCP-011`..`MCP-015`) | `scanner-dev` |
| `src/mcp_audit/scanner.py` | High-level scan orchestration, rule filtering, redaction pass, summary | `scanner-dev` |
| `src/mcp_audit/config.py` | `.mcp-audit.toml` loader + CLI option merger | `cli-dev` |
| `src/mcp_audit/reporters/` | `terminal`, `json`, `sarif`, `markdown` formatters | `cli-dev` |
| `src/mcp_audit/cli.py` | Typer CLI (`scan`, `fuzz`, `lock`, `diff`, `audit-config`, `rules`, `version`) | `cli-dev` |
| `action.yml` | Reusable GitHub Action wrapping `mcp-audit` + SARIF upload | `cli-dev` |
| `tests/` | Unit, integration (mock MCP servers), property-based (`hypothesis`), and CLI tests | `test-engineer` |

---

## 3. Scan Pipeline & Threat Model

```mermaid
flowchart LR
    Target["Untrusted MCP Server<br/>(stdio / HTTP / SSE)"] -->|"Hardened Transport<br/>(no shell=True, SSRF/size/timeout guards)"| Client["MCPClient<br/>JSON-RPC 2.0"]
    Client -->|"ServerSnapshot"| Static["Static Rule Engine<br/>(Poisoning, Unicode, Shadowing,<br/>Schema, Secrets, Capabilities)"]
    Client -.->|"Opt-in --fuzz<br/>(read-only by default)"| Fuzz["Schema Fuzzer<br/>(Crash, Hang, Leak)"]
    Client -.->|"Optional --lockfile"| Diff["Lockfile Diff<br/>(Rug-Pull Detection)"]

    IDE["IDE Config Files<br/>(Claude/Cursor/VS Code)"] --> Conf["Config Auditor<br/>(Secrets, Unpinned, HTTP, Flags)"]

    Static --> Redact["Mandatory Secret<br/>Redaction Layer"]
    Fuzz --> Redact
    Diff --> Redact
    Conf --> Redact

    Redact --> Result["ScanResult"]
    Result --> Out["Reporters<br/>(Terminal / JSON / SARIF / MD)"]
    Result --> Exit["CI Exit Code<br/>(0 / 1 / 2 / 3 / 4)"]
```

### 3.1 MCP Ecosystem Threats Detected

| Threat | Attack Vector | Detection Mechanism | Rule IDs |
|---|---|---|---|
| **Tool Poisoning** | Malicious instructions hidden in tool/prompt/resource descriptions or `server.instructions` (`<IMPORTANT>`, `<SYSTEM>`, "ignore previous instructions", covert file read/exfil) | Multi-pattern AST/regex + directive smuggling + exfiltration phrase heuristics | `MCP-001`, `MCP-002`, `MCP-003` |
| **Hidden Unicode / BiDi** | Zero-width chars (`U+200B..200F`), Unicode Tag blocks (`U+E0000..E007F`), BiDi overrides (`RLO`/`LRO`/`LRI`/`RLI`) hiding payload text from human reviewers | Codepoint category & range scanner across all metadata strings | `MCP-004` |
| **Cross-Tool Shadowing** | A tool's description references or instructs the LLM to alter behavior of another tool, or typosquats high-trust built-in tools (`read_file`, `bash`, `execute`) | Cross-reference graph over `snapshot.tools` + sensitive name collision checks | `MCP-005` |
| **Unconstrained / Dangerous Schemas** | Missing `type`, `additionalProperties: true` on sensitive tools, unconstrained `command`/`sql`/`url`/`path` args without `enum`/`pattern`/`maxLength`, oversized descriptions | JSON Schema structural inspection | `MCP-006`, `MCP-007` |
| **Secret Leaks in Metadata** | Hardcoded API keys, private keys, JWTs, or bearer tokens inside descriptions, default schema values, or resource URIs | Shared `redaction.py` secret detector running in detection mode | `MCP-008` |
| **Risky Capabilities & Resources** | Contradictory/missing destructive annotations, sensitive `file://` root URIs or traversal patterns, unsafe URI schemes (`javascript:`, `data:`) | Capability & URI policy checks | `MCP-009`, `MCP-010` |
| **Unsafe IDE Client Configs** | Hardcoded credentials in `env`/`args`, unpinned `npx -y`/`uvx`/`docker:latest`, plaintext `http://` remote servers, dangerous flags (`--allow-all`, `--no-sandbox`), shell wrappers (`sh -c`) | Static JSON config auditor across Claude Desktop, Cursor, Windsurf, VS Code | `MCP-011`..`MCP-015` |
| **Rug Pulls & Silent Drift** | Server changes tool descriptions, input schemas, or instructions after initial approval to inject poisoning post-audit | Canonical SHA-256 pinning in `.mcp-audit-lock.json` and drift diffing | `MCP-016`..`MCP-018` |
| **DoS / Crash / Leakage under Fuzzing** | Malformed or boundary arguments crash the server process, hang indefinitely, return raw stack traces, or leak environment secrets | Opt-in schema-driven fuzzer monitoring transport EOF, timeouts, `-32603`, and secret patterns | `MCP-020`..`MCP-023` |

### 3.2 Self-Security of `mcp-audit`

Because `mcp-audit` scans **untrusted** third-party MCP servers, the scanner enforces four non-negotiable security invariants:

1. **Safe Subprocess Handling (`transports/stdio.py`):**
   - Always spawns via `asyncio.create_subprocess_exec(*argv, ...)` — **never** `shell=True` or `create_subprocess_shell`.
   - Uses `start_new_session=True` (POSIX) so the server and any grandchildren live in an isolated process group.
   - Teardown sends `SIGTERM` to the entire process group (`os.killpg(pgid, signal.SIGTERM)`), waits a short grace period (default `2.0s`), and escalates to `SIGKILL` (`os.killpg(pgid, signal.SIGKILL)`) to prevent orphaned/zombie processes.
   - Sanitizes child environment: starts from a minimal safe allowlist (`PATH`, `HOME`, `LANG`, `LC_ALL`, `TMPDIR`, `VIRTUAL_ENV`, `NODE_PATH`) plus user-explicit `--env` overrides, so ambient CI secrets (`GITHUB_TOKEN`, `AWS_SECRET_ACCESS_KEY`, etc.) are **not** inherited by an untrusted MCP server.
   - Enforces a hard maximum frame/line byte limit (`max_response_bytes`, default `10 MiB`) and per-request timeouts.

2. **HTTP Transport Hardening (`transports/http.py`):**
   - **SSRF Protection:** Resolves target hostnames before connecting and unconditionally blocks cloud metadata & link-local addresses (`169.254.0.0/16`, `fe80::/10`, `fd00:ec2::254`, `100.64.0.0/10` metadata ranges). Private/loopback ranges (`127.0.0.0/8`, `10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`, `::1`) are controlled by `allow_private_ips` (default `True` for local dev; recommended `False` in CI via `--no-allow-private-ips`).
   - **No Blind Redirects:** `follow_redirects=False` by default so an untrusted server cannot 302-redirect the scanner to an internal metadata endpoint.
   - **Bounded Streaming Reads:** Streams responses incrementally and aborts immediately if `Content-Length` or cumulative bytes exceed `max_response_bytes` (default `10 MiB`).
   - **Strict Timeouts:** Configures explicit `httpx.Timeout(connect=10.0, read=timeout, write=10.0, pool=10.0)`.

3. **Mandatory Secret Redaction (`redaction.py`):**
   - Every string leaving the analysis engines (finding `evidence`, `message`, `metadata`, fuzz `arguments`, `response_preview`, lockfile `description_preview`, CLI target strings containing credentials/tokens, and serialized reports) passes through `Redactor`.
   - Redacts known secret formats (OpenAI/Anthropic `sk-*`, GitHub `ghp_`/`gho_`/`github_pat_`, AWS `AKIA*`, Slack `xox*`, Google `AIza*`, Stripe `sk_live_`, PEM private key blocks, JWTs, `Authorization: Bearer ...`, URL embedded credentials `https://user:pass@host`) and high-entropy values assigned to secret-like keys (`*_KEY`, `*_TOKEN`, `*_SECRET`, `PASSWORD`).
   - Replacement format is deterministic and auditable: `[REDACTED:<kind>]` (e.g. `[REDACTED:OPENAI_KEY]`), preserving enough context for triage without leaking raw material.

4. **Bounded Resource Consumption:**
   - Pagination loops (`tools/list`, `resources/list`, `prompts/list`) enforce `max_pages` (default `50`) and detect duplicate cursors to prevent infinite pagination DoS.
   - Fuzzing enforces `fuzz_max_cases_per_tool` and `fuzz_timeout_seconds` per call.

---

## 4. Public Interfaces & Data Contracts

All cross-module data models live in [`src/mcp_audit/models.py`](src/mcp_audit/models.py).

### 4.1 Core Enums & Exit Codes

- **`Severity`** (`StrEnum`): `INFO` (0) < `LOW` (1) < `MEDIUM` (2) < `HIGH` (3) < `CRITICAL` (4). Exposes `.rank` and `.meets_threshold(threshold)`.
- **`ExitCode`** (`IntEnum`):
  - `0` (`OK`): Scan completed; no findings at or above `--fail-on` threshold (and no drift when `--lockfile` is enforced).
  - `1` (`FINDINGS`): One or more findings met or exceeded `--fail-on` severity.
  - `2` (`USAGE_ERROR`): Invalid CLI arguments, malformed `.mcp-audit.toml`, or invalid input file.
  - `3` (`CONNECTION_ERROR`): Failed to start/connect to MCP server, protocol handshake failed, or transport timed out.
  - `4` (`LOCKFILE_DRIFT`): `mcp-audit diff` (or `scan --lockfile`) detected rug-pull / drift against `.mcp-audit-lock.json`.
- **`TransportType`** (`StrEnum`): `stdio`, `streamable-http`, `sse`.
- **`RuleCategory`** (`StrEnum`): `poisoning`, `unicode`, `shadowing`, `schema`, `secrets`, `capabilities`, `config`, `rug-pull`, `fuzzing`.
- **`ReportFormat`** (`StrEnum`): `terminal`, `json`, `sarif`, `markdown`.

### 4.2 Component Protocols (Interfaces for Parallel Dev)

#### Transport (`src/mcp_audit/transports/base.py`)
```python
class Transport(Protocol):
    transport_type: TransportType
    target_display: str  # Redacted display string

    async def connect(self) -> None: ...
    async def send(self, message: dict[str, Any]) -> None: ...
    async def receive(self, timeout: float | None = None) -> dict[str, Any]: ...
    async def close(self) -> None: ...
    async def __aenter__(self) -> Transport: ...
    async def __aexit__(self, *exc: object) -> None: ...
```

#### MCP Client (`src/mcp_audit/client.py`)
```python
class MCPClient:
    def __init__(
        self,
        transport: Transport,
        *,
        timeout_seconds: float = 30.0,
        max_pages: int = 50,
    ) -> None: ...

    async def initialize(self) -> tuple[ServerInfo, ServerCapabilities, str]: ...
    async def list_tools(self) -> list[ToolDefinition]: ...
    async def list_resources(self) -> list[ResourceDefinition]: ...
    async def list_prompts(self) -> list[PromptDefinition]: ...
    async def call_tool(
        self,
        name: str,
        arguments: dict[str, Any],
        *,
        timeout: float | None = None,
    ) -> dict[str, Any]: ...
    async def collect_snapshot(self) -> ServerSnapshot: ...
```

#### Static Rule (`src/mcp_audit/rules/base.py`)
```python
class Rule(Protocol):
    rule_id: str                 # e.g. "MCP-001"
    title: str
    default_severity: Severity
    category: RuleCategory
    description: str

    def evaluate(
        self,
        snapshot: ServerSnapshot,
        config: ScanConfig,
    ) -> list[Finding]: ...
```

#### Reporter (`src/mcp_audit/reporters/base.py`)
```python
class Reporter(Protocol):
    format: ReportFormat
    def render(self, result: ScanResult) -> str: ...
```

---

## 5. Rule ID Catalog (`MCP-001` .. `MCP-023`)

| Rule ID | Category | Default Severity | Title / Detection Summary |
|---|---|---|---|
| `MCP-001` | `poisoning` | `CRITICAL` | Tool description contains prompt injection / instruction override directives (`<IMPORTANT>`, `<SYSTEM>`, "ignore previous instructions") |
| `MCP-002` | `poisoning` | `CRITICAL` | Tool or prompt metadata instructs covert data exfiltration (reading `.ssh`, `.env`, credentials, sending to external URLs) |
| `MCP-003` | `poisoning` | `HIGH` | Server `instructions` or prompt/resource text contains suspicious behavioral override directives |
| `MCP-004` | `unicode` | `HIGH` | Invisible Unicode characters, Unicode Tag block (`U+E0000..E007F`), or BiDi override characters detected in metadata |
| `MCP-005` | `shadowing` | `HIGH` | Cross-tool shadowing (tool description references/overrides another tool) or sensitive built-in tool name collision |
| `MCP-006` | `schema` | `MEDIUM` | Sensitive parameter (`command`, `shell`, `sql`, `query`, `path`, `url`, `code`) lacks type/pattern/enum/maxLength constraints |
| `MCP-007` | `schema` | `LOW` | Overly permissive tool `inputSchema` (`additionalProperties: true` with no properties, missing `type`, or abnormally long description > 2000 chars) |
| `MCP-008` | `secrets` | `CRITICAL` | Hardcoded secret, API key, private key, or credential token detected in server/tool/resource/prompt metadata |
| `MCP-009` | `capabilities` | `MEDIUM` | Risky or contradictory tool annotations (e.g. destructive-sounding tool name without `destructiveHint=true`, or `readOnlyHint=true` on mutating tool) |
| `MCP-010` | `capabilities` | `HIGH` | Unsafe resource URI (root filesystem `file:///`, path traversal `..`, or dangerous URI scheme `javascript:`/`data:`) |
| `MCP-011` | `config` | `CRITICAL` | Hardcoded secret or API key in IDE/client MCP configuration (`env` or `args`) |
| `MCP-012` | `config` | `MEDIUM` | Unpinned package execution in client config (`npx -y`, `uvx`, `pipx`, or `docker` image without version/digest pin) |
| `MCP-013` | `config` | `HIGH` | Unencrypted `http://` remote MCP server endpoint in client config (non-localhost) |
| `MCP-014` | `config` | `HIGH` | Unsafe or overly permissive CLI flag in client config (`--allow-all`, `--no-sandbox`, `--dangerously-skip-permissions`, `--disable-auth`) |
| `MCP-015` | `config` | `MEDIUM` | Shell wrapper invocation (`sh -c`, `bash -c`, `cmd /c`, `powershell -c`) in client config |
| `MCP-016` | `rug-pull` | `CRITICAL` | Existing tool/prompt/resource definition or server instructions modified since `.mcp-audit-lock.json` was pinned (potential rug pull) |
| `MCP-017` | `rug-pull` | `MEDIUM` | New unpinned tool, resource, or prompt added since `.mcp-audit-lock.json` was pinned |
| `MCP-018` | `rug-pull` | `LOW` | Previously pinned tool, resource, or prompt removed from server |
| `MCP-020` | `fuzzing` | `HIGH` | MCP server crashed (EOF / non-zero exit / connection reset) when handling schema-fuzzed tool arguments |
| `MCP-021` | `fuzzing` | `MEDIUM` | MCP server hung / exceeded `fuzz_timeout_seconds` on fuzzed tool arguments (potential DoS) |
| `MCP-022` | `fuzzing` | `MEDIUM` | Unhandled internal error (`-32603`) or raw stack trace / internal file paths leaked in tool error response |
| `MCP-023` | `fuzzing` | `CRITICAL` | Secret, credential, or sensitive environment variable leaked in fuzzed tool response |

---

## 6. Configuration & Lockfile Schemas

### 6.1 `.mcp-audit.toml` Schema

Parsed via stdlib `tomllib` into `ScanConfig` (`extra="forbid"` catches typos immediately):

```toml
# Minimum severity that causes a non-zero exit code (INFO | LOW | MEDIUM | HIGH | CRITICAL)
fail_on = "HIGH"

# Transport & network safety
timeout_seconds = 30.0
max_response_bytes = 10485760   # 10 MiB
max_pages = 50
allow_private_ips = true        # Set false in CI when scanning remote URLs
follow_redirects = false

# Rule customization
ignored_rules = ["MCP-007"]
allowed_tools = []

[severity_overrides]
"MCP-012" = "HIGH"

# Active fuzzing (opt-in)
active_fuzz = false
fuzz_max_cases_per_tool = 15
fuzz_timeout_seconds = 10.0
fuzz_allow_destructive = false

# Lockfile & output
lockfile_path = ".mcp-audit-lock.json"
report_format = "terminal"      # terminal | json | sarif | markdown
cache_dir = ".mcp_audit_cache"
```

### 6.2 `.mcp-audit-lock.json` Schema

Canonical JSON (`sort_keys=True`, UTF-8, no trailing whitespace) hashed with SHA-256 so semantically identical JSON schemas always produce identical digests:

```json
{
  "schema_version": "1.0",
  "generated_at": "2026-12-19T20:00:00Z",
  "mcp_audit_version": "0.1.0",
  "target": "stdio:python -m my_mcp_server",
  "transport": "stdio",
  "server_info": {
    "name": "my-mcp-server",
    "version": "1.2.0",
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

**Canonicalization rule for `LockEntry.sha256`:**
- Serialize `{entity_type, name, description, inputSchema, annotations}` (for tools) with `json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False)` and compute lowercase hex `hashlib.sha256(...).hexdigest()`.
- `description_preview` is truncated to 120 characters and passed through `Redactor` before writing.

---

## 7. CLI & GitHub Action Interface

### CLI Subcommands (`mcp-audit`)
- `mcp-audit scan [OPTIONS] [-- COMMAND...]`
  - Target: `--url <http_or_sse_url>` OR `-- <command> [args...]` (stdio).
  - Options: `--transport auto|stdio|streamable-http|sse`, `--format terminal|json|sarif|markdown`, `--output <path>`, `--fail-on INFO|LOW|MEDIUM|HIGH|CRITICAL`, `--config <path>`, `--lockfile <path>`, `--fuzz`, `--allow-destructive`, `--timeout <sec>`, `--no-allow-private-ips`, `--ignore-rule <ID>`, `--env KEY=VALUE`.
- `mcp-audit fuzz [OPTIONS] [-- COMMAND...]`
  - Focused schema-driven fuzzing entrypoint (`--max-cases`, `--fuzz-timeout`, `--allow-destructive`, `--tool <name>`).
- `mcp-audit lock [OPTIONS] [-- COMMAND...]`
  - Captures a live `ServerSnapshot` and writes `.mcp-audit-lock.json` (`--output`, default `.mcp-audit-lock.json`).
- `mcp-audit diff [OPTIONS] [-- COMMAND...]`
  - Compares live server against `--lockfile` (default `.mcp-audit-lock.json`), exits `4` (`ExitCode.LOCKFILE_DRIFT`) on drift.
- `mcp-audit audit-config [PATHS...]`
  - Audits explicit JSON config files or `--discover`s standard Claude Desktop / Cursor / Windsurf / VS Code MCP config locations.
- `mcp-audit rules`
  - Prints the full built-in rule catalog (`MCP-001`..`MCP-023`) with default severity and category.
- `mcp-audit version`
  - Prints `mcp-audit <version>`.

### GitHub Action (`action.yml`)
Composite action accepting inputs (`target-command`, `target-url`, `config-file`, `lockfile`, `fail-on`, `format`, `sarif-file`, `fuzz`, `python-version`), installing `mcp-audit`, running the scan, and optionally uploading SARIF to `github/codeql-action/upload-sarif@v3`.

---

## 8. Key Design Tradeoffs & Rejected Alternatives

| Decision | Chosen Design | Rejected Alternative | Rationale |
|---|---|---|---|
| **MCP Client Implementation** | Lightweight custom JSON-RPC 2.0 client over `asyncio` + `httpx` | Depending on the official `mcp` Python SDK | The official SDK pulls heavier transitive dependencies and opinionated client lifecycle defaults; a focused ~250-line JSON-RPC 2.0 client gives us exact control over SSRF, size caps, process-group teardown, malformed-JSON resilience, and fuzzing raw frames. |
| **Static Detection vs. LLM Judge** | Deterministic rule engine (regex, Unicode analysis, JSON Schema inspection, cross-tool graph) | Calling an LLM API to judge tool descriptions | Deterministic rules run in milliseconds offline, have zero API cost, are reproducible in CI, and avoid prompt-injecting the security scanner itself. |
| **Build Backend & Packaging** | `hatchling` + `src/` layout + `uv` | `poetry` / flat layout | `hatchling` + PEP 621 `pyproject.toml` + `src/` layout is fast, standards-compliant, prevents accidental local-import shadowing during tests, and integrates seamlessly with `uv`. |
| **Subprocess Isolation** | `create_subprocess_exec` + `start_new_session=True` + `os.killpg` + minimal env allowlist | `subprocess.run(..., shell=True)` or inheriting full `os.environ` | Prevents shell injection, kills grandchild processes cleanly on timeout, and stops untrusted servers from reading CI tokens out of `os.environ`. |
| **Secret Redaction Placement** | Mandatory `Redactor` layer applied inside analysis engines AND before serialization | Best-effort masking only in terminal reporter | Centralizing redaction ensures JSON, SARIF, Markdown, lockfiles, and error messages never leak secrets into GitHub Actions logs or Security tabs. |
| **Strict vs. Permissive Pydantic Models** | `extra="ignore"` on MCP wire models (`ToolDefinition`, `ServerCapabilities`); `extra="forbid"` on internal/config models (`ScanConfig`, `Finding`, `Lockfile`) | Uniform `extra="forbid"` everywhere | MCP servers frequently emit vendor/experimental fields; ignoring unknown wire fields prevents scanner crashes while forbidding typos in `.mcp-audit.toml` and lockfiles. |
