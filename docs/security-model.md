# Security Model

Because `mcp-audit` connects to and inspects **untrusted third-party MCP servers**, the scanner itself is built as a hardened security boundary.

## Core Design Principles

- **Offline-first & zero telemetry:** `mcp-audit` never phones home or transmits scan targets, findings, configs, or credentials to any external service.
- **No LLM-in-the-loop by default:** Static analysis is 100% deterministic, avoiding API keys, non-deterministic verdicts, and second-order prompt injection against the scanner itself.
- **Read-only by default:** Static scans and config audits do not invoke tools or mutate server state. Active fuzzing is strictly opt-in (`--fuzz`) and skips tools marked `destructiveHint=true` unless `--allow-destructive` is explicitly passed.

---

## Self-Security Guarantees

### 1. Hardened `stdio` Subprocess Execution

When scanning local `stdio` MCP servers (`src/mcp_audit/transports/stdio.py`):

- **No shell execution:** Commands are parsed with `shlex.split` and launched via `asyncio.create_subprocess_exec(*argv)` — **`shell=True` is never used**.
- **Isolated process groups & clean teardown:** Child processes are started in a new POSIX session (`start_new_session=True`). On completion, error, or timeout, `mcp-audit` terminates the entire process group (`os.killpg` with `SIGTERM`, brief grace window, then `SIGKILL`) so malicious or hanging servers cannot leak orphan grandchildren or zombie processes.
- **Sanitized child environment:** Untrusted MCP servers do **not** inherit the full host/CI environment. Only a minimal safe allowlist (`PATH`, `HOME`, `LANG`, `LC_ALL`, `TMPDIR`, `VIRTUAL_ENV`, `NODE_PATH`) plus explicit `--env KEY=VALUE` flags are passed, preventing untrusted servers from harvesting `GITHUB_TOKEN`, `AWS_SECRET_ACCESS_KEY`, or other CI secrets.
- **Bounded response buffers:** Every JSON-RPC frame is capped at `max_response_bytes` (default `10 MiB`) so a malicious server cannot exhaust scanner memory with an unbounded stdout stream.

### 2. Hardened HTTP / SSE Transport

When scanning remote `streamable-http` or `sse` MCP servers (`src/mcp_audit/transports/http.py`):

- **SSRF protection:** Hostnames are resolved prior to connecting and resolved IPs are pinned. Cloud metadata and link-local ranges (`169.254.0.0/16`, `fe80::/10`, `fd00:ec2::254`, etc., including IPv4-mapped IPv6, NAT64, and 6to4 encapsulations) are unconditionally blocked. Private/loopback IP ranges (`127.0.0.0/8`, `10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`, `::1`) are allowed by default on `scan` for local development (`ScanConfig.allow_private_ips = True`) and blocked whenever `--no-allow-private-ips` or `.mcp-audit.toml` (`allow_private_ips = false`, the default for `lock`, `diff`, `init`, and `action.yml`) is enabled.
- **No blind redirects:** `follow_redirects=False` prevents a remote server from using HTTP `302` redirects to pivot the scanner toward internal metadata services.
- **Streaming size caps & strict timeouts:** Responses are streamed incrementally and aborted immediately if `Content-Length` or cumulative bytes exceed `max_response_bytes` (default `10 MiB`). Explicit connect, read, write, and pool timeouts are enforced on every request.

### 3. Mandatory Secret Redaction

Every string leaving the analysis engines and entering any reporter (`table`, `json`, `sarif`, `junit`, `html`, `markdown`), lockfile preview, or CLI error message passes through the centralized `Redactor` (`src/mcp_audit/redaction.py`):

- Detects and replaces OpenAI/Anthropic keys (`sk-*`), GitHub tokens (`ghp_`, `gho_`, `github_pat_`), AWS access keys (`AKIA*`), Slack tokens (`xox*`), Google API keys (`AIza*`), Stripe keys (`sk_live_`), PEM private key blocks, JWTs, `Authorization: Bearer ...` headers, URL-embedded credentials (`https://user:pass@host`), and high-entropy values assigned to secret-like keys.
- Replaces raw secret material with deterministic placeholders (`[REDACTED:<kind>]`), ensuring zero raw secrets leak into CI logs, PR comments, or SARIF uploads.

### 4. Output & Workflow Hardening

- **HTML XSS prevention:** All untrusted server strings (tool names, descriptions, evidence snippets) are strictly HTML-escaped in `--format html` output.
- **Bounded pagination:** `tools/list`, `resources/list`, and `prompts/list` enforce `max_pages` (default `50`) and detect duplicate cursors to prevent infinite pagination loops.
- **Safe GitHub Action scripting:** `action.yml` passes all user inputs through environment variables rather than interpolating `${{ inputs.* }}` directly inside shell `run:` blocks, eliminating GitHub Actions expression-injection risks.

## Responsible Disclosure

If you discover a security vulnerability in `mcp-audit` itself, please report it via [GitHub Private Vulnerability Reporting](https://github.com/azidovex/mcp-audit/security/advisories/new). See [SECURITY.md](https://github.com/azidovex/mcp-audit/blob/main/SECURITY.md) for full details.
