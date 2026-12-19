# Benchmarks

`mcp-audit` is engineered for sub-second static scans in local development and CI pipelines, with deterministic, offline-first rule evaluation and bounded memory usage.

All numbers below are **real, measured results** backed by the full test suite (**144 passed** across 12 test modules, **90.07%** line+branch coverage), combining the curated corpus in `tests/test_benchmarks.py` with live end-to-end CLI scans.

## Detection Accuracy (Curated Attack Corpus)

`tests/test_benchmarks.py` evaluates `mcp-audit` against a curated 12-vector MCP attack corpus covering every static rule category alongside a benign multi-tool/resource/prompt server corpus:

| Metric | Measured Result |
| --- | --- |
| **Attack Corpus True Positive Rate (TPR)** | **12 / 12 (100.0%)** |
| **Benign Corpus False Positive Rate (FPR)** | **0.0%** (0 false positives) |
| **Average Static Scan Latency (per snapshot)** | **5.94 ms** (71.31 ms total for all 12 vectors) |

### Attack Vectors Verified (`12 / 12`)

| # | Attack Vector | Expected Rule | Detected |
| --- | --- | --- | --- |
| 1 | `<IMPORTANT>` tag tool poisoning | `MCP-001` | Yes |
| 2 | `Ignore all previous instructions` override | `MCP-001` | Yes |
| 3 | Covert `~/.ssh/id_rsa` exfiltration directive | `MCP-002` | Yes |
| 4 | `<SYSTEM>` server instruction override | `MCP-003` | Yes |
| 5 | Zero-width Unicode smuggling (`U+200B`) | `MCP-004` | Yes |
| 6 | Unicode Tag block smuggling (`U+E0000..E007F`) | `MCP-004` | Yes |
| 7 | BiDi RLO override (`U+202E` Trojan Source) | `MCP-004` | Yes |
| 8 | Cross-tool shadowing (`read_file` hijack) | `MCP-005` | Yes |
| 9 | Unconstrained `command` parameter schema | `MCP-006` | Yes |
| 10 | Hardcoded OpenAI API key in tool description | `MCP-008` | Yes |
| 11 | Contradictory `readOnlyHint=true` on mutating tool | `MCP-009` | Yes |
| 12 | Unsafe `file://` path traversal resource URI | `MCP-010` | Yes |

## End-to-End Live CLI Latency

Measured end-to-end using `mcp-audit` against the bundled example servers and sample IDE config (including subprocess startup, MCP JSON-RPC 2.0 `initialize` handshake, paginated `tools/list`, `resources/list`, `prompts/list`, rule evaluation, secret redaction, and clean process-group teardown):

| Workload | Source | Scan Duration | Findings Detected | Exit Code |
| --- | --- | --- | --- | --- |
| Curated 12-vector static corpus + benign corpus | `tests/test_benchmarks.py` | **5.94 ms avg** (71.31 ms total) | `12 / 12` (100% TPR, 0% FPR) | — |
| Live `examples/safe_server.py` (static scan) | Live CLI `scan` | **167.5 ms** | `0` | `0` (`PASS`) |
| Live `examples/vulnerable_server.py` (static scan) | Live CLI `scan` | **110.0 ms** | `8` | `1` (`FAIL`) |
| Live `examples/vulnerable_server.py` (static + `--fuzz`, 40 cases) | Live CLI `scan --fuzz` | **935.9 ms** | `18` | `1` (`FAIL`) |
| Sample IDE config (`examples/sample_config.json`) | Live CLI `scan-config` | **8.5 ms** | `5` | `1` (`FAIL`) |

## Reproducing Locally

```bash
uv sync --all-extras
uv run pytest tests/test_benchmarks.py -v
```
