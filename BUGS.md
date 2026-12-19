# Reproducible Bugs & Edge-Case Checklist (`mcp-audit`)

Generated during M6 adversarial stress testing and security audit of `/home/aurasqlm/projects/mcp-audit`.  
**Pass 2 Status:** **14 / 14 bugs resolved & verified** (0 open).

## Resolved Bugs (Verified Fixed in Pass 2)

- [x] **[CRITICAL] `BUG-001` (L-001): Raw secrets leaked in `--format json` output via `ScanResult.snapshot`**
  - Verified fixed: `redact_snapshot()` redacts all snapshot fields; 0/14 secrets leaked in JSON or any other format.

- [x] **[HIGH] `BUG-002` (L-002): `reporting/_sanitize.py` failed to redact `hf_*`, `npm_*`, `pypi-*`, `SG.*`, `sk_test_*`, `password=...`, and standalone `Bearer ...` when reporters were called directly**
  - Verified fixed: `reporting/_sanitize.py` now delegates directly to `mcp_audit.redaction`.

- [x] **[HIGH] `BUG-003` (L-003): `HttpTransport` leaked `Authorization`/`Mcp-Session-Id` headers across cross-origin redirects, allowed IPv6 NAT64 (`64:ff9b::169.254.169.254`) SSRF, left `trust_env=True`, and had a DNS rebinding TOCTOU window**
  - Verified fixed: NAT64/6to4/Teredo unwrapped & blocked, cross-origin sensitive headers stripped, `trust_env=False`, and validated IP pinning enforced.

- [x] **[HIGH] `BUG-004` (L-004): Orphaned grandchild process survived `StdioTransport.close()` when parent exited before `close()`**
  - Verified fixed: `self._pgid` captured in `connect()` and torn down unconditionally in `close()` (`alive=False`).

- [x] **[HIGH] `BUG-005` (L-005): SARIF 2.1.0 emitted absolute paths in `artifactLocation.uri` and leaked instance-specific tool names into `driver.rules[].fullDescription`**
  - Verified fixed: relative POSIX URIs (`examples/sample_config.json`) and canonical `CATALOG_BY_ID` descriptions.

- [x] **[HIGH] `BUG-006` (L-006): `MCP-002` fired `CRITICAL` false positives on benign tools mentioning `curl` or `.env.example`**
  - Verified fixed: 0 findings on benign `docs_helper` (`curl`) and `config_docs` (`.env.example`).

- [x] **[MEDIUM] `BUG-007` (L-007): Double/triple redaction corrupted `KEY=[REDACTED:...]` into `OPENAI_API_KEY=[REDACTED:SECRET_ASSIGNMENT]]]`**
  - Verified fixed: strictly idempotent (`OPENAI_API_KEY=[REDACTED:OPENAI_KEY]`).

- [x] **[MEDIUM] `BUG-008` (L-008): Unhandled `PermissionError` traceback on read-only output directory (`scan -o`, `scan-config -o`, `init -d`)**
  - Verified fixed: clean error message and exit code `2` (`ExitCode.USAGE_ERROR`), zero traceback.

- [x] **[MEDIUM] `BUG-009` (L-009): Legacy SSE `HttpTransport` hung until full timeout on HTTP 3xx redirects**
  - Verified fixed: fails fast in `0.002s` with `TransportSSRFError`.

- [x] **[MEDIUM] `BUG-010` (L-010): `--timeout` CLI flag did not bound `fuzz_timeout_seconds`**
  - Verified fixed: `--timeout 1.0` completes hanging fuzz case in `2.61s`.

- [x] **[MEDIUM] `BUG-011` (L-011): Schema `examples`/`enum` prompt injection and Variation Selectors Supplement (`U+E0100..U+E01EF`) bypassed detection**
  - Verified fixed: caught by `MCP-001` and `MCP-004`.

- [x] **[MEDIUM] `BUG-012` (L-012): Database connection string credentials (`postgres://`, `mysql://`, `mongodb://`, `redis://`) bypassed `MCP-008` and redaction**
  - Verified fixed: caught by `MCP-008` and redacted across all formats.

- [x] **[MEDIUM] `BUG-013` (L-013): `action.yml` wrote `sarif-file` output even when SARIF generation failed**
  - Verified fixed: guarded by `if [ -f "${SARIF_OUT}" ]`.

- [x] **[LOW] `BUG-014` (L-014): `write_report()` used non-atomic `write_text()` despite atomic docstring claim**
  - Verified fixed: atomic temp-file + `os.fsync()` + `os.replace()`.

---

## Verified Passing Stress Tests

- [x] Server crashes immediately on startup (exit 1, stderr garbage) -> clean error message, exit code `3`.
- [x] Server hangs forever on `initialize` -> triggers timeout promptly (`2.36s` with `--timeout 1.0`), exit code `3`.
- [x] Server hangs forever on `tools/call` under `--fuzz --timeout 1.0` -> triggers timeout promptly (`2.61s`), cleans up cleanly.
- [x] Non-UTF-8 binary garbage on stdout -> clean `TransportProtocolError`, exit code `3`.
- [x] Truncated JSON on stdout -> clean `TransportProtocolError`, exit code `3`.
- [x] Nonexistent config path (`scan-config`) -> clean error, exit code `2`.
- [x] Invalid JSON config file (`scan-config`) -> clean error, exit code `2`.
- [x] Read-only output directory (`-o`) -> clean error, exit code `2`, no traceback.
- [x] Huge 1 MB tool description & worst-case regex inputs -> linear O(n), no ReDoS/hang/OOM.
- [x] HTML XSS (`<script>`, `onerror`, `</style>`) -> strictly escaped across all fields.
- [x] Shell metacharacter injection in `StdioTransport` -> not executed by shell.
- [x] `examples/safe_server.py` (static + `--fuzz`) -> 0 findings, exit code `0`.
- [x] `examples/vulnerable_server.py` (`--fuzz`, `lock`, `diff --rug-pull`) -> all planted vulnerabilities & rug-pull drift (exit code `4`) detected.
- [x] `action.yml` expression injection check -> zero raw `${{ ... }}` in `run:` blocks.
- [x] Full CI quality gate: `ruff check` (0), `ruff format --check` (0), `mypy --strict` (0), `pytest --cov=mcp_audit --cov-fail-under=90` (144 passed, 90.07% coverage).
