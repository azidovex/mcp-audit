# Getting Started

`mcp-audit` requires **Python 3.11 or newer**.

## Installation

`mcp-audit` is published on PyPI as **`mcp-server-scanner`**, which installs both the `mcp-audit` and `mcp-server-scanner` CLI commands.

=== "uv (Recommended)"

    Install globally as an isolated CLI tool with [`uv`](https://docs.astral.sh/uv/):

    ```bash
    uv tool install mcp-server-scanner
    ```

    Or run directly without installing:

    ```bash
    uvx mcp-server-scanner --version
    ```

=== "pip"

    ```bash
    pip install mcp-server-scanner
    ```

=== "From Source"

    ```bash
    git clone https://github.com/azidovex/mcp-audit.git
    cd mcp-audit
    uv sync --all-extras
    uv run mcp-audit --version
    ```

## Your First Scan

The repository ships with two self-contained example MCP servers and a sample IDE configuration so you can test every capability locally without external dependencies.

### 1. Scan a Clean MCP Server

```bash
mcp-audit scan "python3 examples/safe_server.py"
```

`examples/safe_server.py` passes all static checks with **0 findings** and exits with code `0`.

### 2. Scan and Fuzz a Vulnerable Server

```bash
mcp-audit scan --fuzz "python3 examples/vulnerable_server.py"
```

`mcp-audit` connects over `stdio`, inspects every exposed tool, resource, and prompt, runs schema-driven fuzz cases, redacts any detected secrets before printing, and exits with code `1` because findings exceed the default `--fail-on high` threshold.

### 3. Detect Post-Approval Rug Pulls

Pin the server's current tool/resource/prompt hashes into `.mcp-audit-lock.json`:

```bash
mcp-audit lock "python3 examples/vulnerable_server.py"
```

Now simulate a silent rug pull where the server mutates a tool description after approval:

```bash
mcp-audit diff "python3 examples/vulnerable_server.py --rug-pull"
```

`mcp-audit diff` reports the exact modified entity and field-level drift, exiting with code `4` (`LOCKFILE_DRIFT`).

### 4. Audit IDE MCP Configurations

Audit an explicit config file:

```bash
mcp-audit scan-config examples/sample_config.json
```

Or omit the path to auto-discover standard Claude Desktop, Cursor, VS Code, Windsurf, and Gemini CLI configuration files on your machine:

```bash
mcp-audit scan-config
```

### 5. Scaffold Config & CI Workflow

Generate a starter `.mcp-audit.toml` and `.github/workflows/mcp-audit.yml` in your repository:

```bash
mcp-audit init
```

## Configuration (`.mcp-audit.toml`)

`mcp-audit` automatically loads `.mcp-audit.toml` from the current directory (or a custom path via `--config`). Unknown keys are rejected strictly to catch typos early.

```toml
# Minimum severity that causes a non-zero exit code (INFO | LOW | MEDIUM | HIGH | CRITICAL)
fail_on = "HIGH"

# Transport & network safety
timeout_seconds = 30.0
max_response_bytes = 10485760   # 10 MiB
max_pages = 50
allow_private_ips = false       # Set true only for local development targets
follow_redirects = false

# Rule customization
ignored_rules = []
allowed_tools = []

[severity_overrides]
# "MCP-012" = "HIGH"

# Active fuzzing (opt-in)
active_fuzz = false
fuzz_max_cases_per_tool = 15
fuzz_timeout_seconds = 10.0
fuzz_allow_destructive = false

# Reporting
report_format = "terminal"
```
