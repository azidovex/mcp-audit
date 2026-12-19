# Contributing to `mcp-audit`

Thank you for your interest in contributing to **mcp-audit**! Whether you are reporting a bug, adding a new security rule, improving documentation, or refining the fuzzer, your help is welcome.

## Development Setup

`mcp-audit` uses [`uv`](https://docs.astral.sh/uv/) for dependency management and Python packaging.

1. **Fork and clone the repository:**

   ```bash
   git clone https://github.com/azidovex/mcp-audit.git
   cd mcp-audit
   ```

2. **Create the virtual environment and install all development dependencies:**

   ```bash
   uv sync --all-extras --dev
   ```

3. **Verify your local installation:**

   ```bash
   uv run mcp-audit --help
   ```

## Code Quality & Testing

Before opening a pull request, please ensure all linters, type checks, and tests pass locally:

```bash
# Lint with Ruff
uv run ruff check src tests

# Format check with Ruff
uv run ruff format --check src tests

# Static type checking with mypy
uv run mypy src

# Run the test suite with pytest
uv run pytest
```

To auto-format your code:

```bash
uv run ruff format src tests
uv run ruff check --fix src tests
```

## Commit Messages

We follow [Conventional Commits](https://www.conventionalcommits.org/en/v1.0.0/) to keep history clean and changelog generation straightforward:

- `feat:` — a new feature, rule, or CLI subcommand
- `fix:` — a bug fix
- `docs:` — documentation-only changes
- `test:` — adding or updating tests
- `refactor:` — code restructuring without behavior change
- `chore:` — maintenance, CI, or dependency updates

Example:

```text
feat(rules): detect unpinned npx invocations in MCP configs
```

## Pull Request Process

1. Create a feature branch from `main` (e.g., `git checkout -b feat/my-rule`).
2. Write clear, well-typed code with unit tests covering both positive (vulnerable) and negative (safe) cases.
3. Update relevant documentation under `docs/` and add an entry to `CHANGELOG.md` under `[Unreleased]` if applicable.
4. Run `ruff`, `mypy`, and `pytest` to confirm everything passes cleanly.
5. Open a Pull Request against `main` using the PR template and link any related issues.

## Code of Conduct

All contributors and maintainers are expected to follow our [Code of Conduct](CODE_OF_CONDUCT.md).
