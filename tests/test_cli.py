"""Typer CLI integration tests for scan, lock, diff, scan-config, init, and rules."""

from __future__ import annotations

import json
import re
import sys
import tomllib
from pathlib import Path

import pytest
from typer.testing import CliRunner

from mcp_audit.cli import app
from mcp_audit.models import ExitCode

runner = CliRunner()


@pytest.mark.unit
class TestCLIBasicAndInit:
    """Tests for --version, rules, init, and argument validation."""

    def test_version_and_rules_commands(self) -> None:
        res_ver = runner.invoke(app, ["--version"])
        assert res_ver.exit_code == int(ExitCode.OK)
        assert "mcp-audit 0.1.0" in res_ver.stdout

        res_rules = runner.invoke(app, ["rules"])
        assert res_rules.exit_code == int(ExitCode.OK)
        assert "MCP-001" in res_rules.stdout
        assert "MCP-023" in res_rules.stdout

    def test_init_scaffolds_and_respects_force(self, tmp_path: Path) -> None:
        res1 = runner.invoke(app, ["init", "--directory", str(tmp_path)])
        assert res1.exit_code == int(ExitCode.OK)
        toml_path = tmp_path / ".mcp-audit.toml"
        wf_path = tmp_path / ".github" / "workflows" / "mcp-audit.yml"
        assert toml_path.is_file()
        assert wf_path.is_file()

        toml_path.write_text("# custom\n", encoding="utf-8")
        res2 = runner.invoke(app, ["init", "--directory", str(tmp_path)])
        assert res2.exit_code == int(ExitCode.OK)
        assert toml_path.read_text(encoding="utf-8") == "# custom\n"

        res3 = runner.invoke(app, ["init", "--directory", str(tmp_path), "--force"])
        assert res3.exit_code == int(ExitCode.OK)
        assert "fail_on" in toml_path.read_text(encoding="utf-8")

    def test_invalid_cli_options_exit_usage_error(self, tmp_path: Path) -> None:
        assert runner.invoke(app, ["scan", "echo hi", "--transport", "bogus"]).exit_code == int(
            ExitCode.USAGE_ERROR
        )
        assert runner.invoke(app, ["scan", "echo hi", "--format", "xml"]).exit_code == int(
            ExitCode.USAGE_ERROR
        )
        assert runner.invoke(app, ["scan", "echo hi", "--fail-on", "extreme"]).exit_code == int(
            ExitCode.USAGE_ERROR
        )
        assert runner.invoke(app, ["scan", "echo hi", "--env", "NO_EQUALS"]).exit_code == int(
            ExitCode.USAGE_ERROR
        )
        assert runner.invoke(app, ["scan", "echo hi", "--env", "=empty"]).exit_code == int(
            ExitCode.USAGE_ERROR
        )
        assert runner.invoke(
            app,
            ["scan", "echo hi", "--config", str(tmp_path / "missing.toml")],
        ).exit_code == int(ExitCode.USAGE_ERROR)

    def test_unreachable_server_exits_connection_error(self) -> None:
        res = runner.invoke(app, ["scan", "/nonexistent/mcp-server-bin", "--transport", "stdio"])
        assert res.exit_code == int(ExitCode.CONNECTION_ERROR)


@pytest.mark.integration
class TestCLIScanLockDiffAndConfig:
    """End-to-end CLI tests for scan, lock, diff, and scan-config."""

    def test_scan_safe_and_vulnerable_servers(
        self,
        safe_server_path: Path,
        vulnerable_server_path: Path,
        tmp_path: Path,
    ) -> None:
        safe_cmd = f"{sys.executable} {safe_server_path}"
        res_safe = runner.invoke(app, ["scan", safe_cmd, "--format", "json"])
        assert res_safe.exit_code == int(ExitCode.OK)
        parsed = json.loads(res_safe.stdout)
        assert parsed["summary"]["total_findings"] == 0

        # Vulnerable server fails on HIGH, passes with --fail-on none, and writes SARIF
        vuln_cmd = f"{sys.executable} {vulnerable_server_path}"
        sarif_out = tmp_path / "report.sarif"
        res_vuln = runner.invoke(
            app,
            [
                "scan",
                vuln_cmd,
                "--format",
                "sarif",
                "--output",
                str(sarif_out),
                "--fail-on",
                "high",
                "--fuzz",
                "--max-fuzz-cases",
                "3",
                "--ignore-rule",
                "MCP-007",
                "--env",
                "DEMO_MODE=1",
                "--timeout",
                "10",
            ],
        )
        assert res_vuln.exit_code == int(ExitCode.FINDINGS)
        sarif_doc = json.loads(sarif_out.read_text(encoding="utf-8"))
        assert sarif_doc["version"] == "2.1.0"
        assert len(sarif_doc["runs"][0]["results"]) > 0

        res_no_fail = runner.invoke(
            app,
            ["scan", vuln_cmd, "--format", "table", "--fail-on", "none"],
        )
        assert res_no_fail.exit_code == int(ExitCode.OK)

    def test_lock_and_diff_rug_pull_workflow(
        self,
        vulnerable_server_path: Path,
        tmp_path: Path,
    ) -> None:
        base_cmd = f"{sys.executable} {vulnerable_server_path}"
        rug_cmd = f"{sys.executable} {vulnerable_server_path} --rug-pull"
        lock_path = tmp_path / ".mcp-audit-lock.json"

        res_lock = runner.invoke(app, ["lock", base_cmd, "--output", str(lock_path)])
        assert res_lock.exit_code == int(ExitCode.OK)
        assert lock_path.is_file()

        # Clean diff -> exit 0
        res_clean = runner.invoke(app, ["diff", base_cmd, "--lockfile", str(lock_path)])
        assert res_clean.exit_code == int(ExitCode.OK)

        # Rug-pull diff -> exit 4 (LOCKFILE_DRIFT)
        res_drift = runner.invoke(
            app,
            ["diff", rug_cmd, "--lockfile", str(lock_path), "--format", "json"],
        )
        assert res_drift.exit_code == int(ExitCode.LOCKFILE_DRIFT)
        diff_doc = json.loads(res_drift.stdout)
        assert diff_doc["has_drift"] is True

        # --no-fail-on-drift -> exit 0
        res_no_fail = runner.invoke(
            app,
            ["diff", rug_cmd, "--lockfile", str(lock_path), "--no-fail-on-drift"],
        )
        assert res_no_fail.exit_code == int(ExitCode.OK)

        # Missing lockfile -> exit 2
        res_missing = runner.invoke(
            app,
            ["diff", base_cmd, "--lockfile", str(tmp_path / "missing.json")],
        )
        assert res_missing.exit_code == int(ExitCode.USAGE_ERROR)

    def test_scan_config_file_and_autodiscover(
        self,
        sample_config_path: Path,
        tmp_path: Path,
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        res_fail = runner.invoke(
            app,
            ["scan-config", str(sample_config_path), "--format", "json", "--fail-on", "high"],
        )
        assert res_fail.exit_code == int(ExitCode.FINDINGS)
        doc = json.loads(res_fail.stdout)
        assert doc["summary"]["total_findings"] >= 4

        res_pass = runner.invoke(
            app,
            ["scan-config", str(sample_config_path), "--fail-on", "none"],
        )
        assert res_pass.exit_code == int(ExitCode.OK)

        res_missing = runner.invoke(app, ["scan-config", str(tmp_path / "nope.json")])
        assert res_missing.exit_code == int(ExitCode.USAGE_ERROR)

        # Auto-discover when no IDE configs exist
        monkeypatch.setattr("mcp_audit.cli.discover_ide_config_paths", list)
        res_empty = runner.invoke(app, ["scan-config", "--format", "json"])
        assert res_empty.exit_code == int(ExitCode.OK)
        assert json.loads(res_empty.stdout)["summary"]["total_findings"] == 0

    def test_pre_commit_hooks_yaml_schema(self) -> None:
        repo_root = Path(__file__).resolve().parents[1]
        hooks_path = repo_root / ".pre-commit-hooks.yaml"
        assert hooks_path.is_file(), ".pre-commit-hooks.yaml must exist at repository root"

        pyproject = tomllib.loads((repo_root / "pyproject.toml").read_text(encoding="utf-8"))
        cli_scripts = set(pyproject["project"]["scripts"].keys())

        # Parse simple top-level YAML list of hook mappings without requiring optional PyYAML
        hooks: list[dict[str, str]] = []
        current: dict[str, str] | None = None
        for raw_line in hooks_path.read_text(encoding="utf-8").splitlines():
            line = raw_line.strip()
            if not line or line.startswith("#"):
                continue
            if line.startswith("- "):
                if current is not None:
                    hooks.append(current)
                current = {}
                line = line[2:].strip()
            assert current is not None
            key, sep, val = line.partition(":")
            assert sep == ":", f"Expected key: value line, got: {raw_line!r}"
            current[key.strip()] = val.strip().strip("'\"")
        if current is not None:
            hooks.append(current)

        hooks_by_id = {h["id"]: h for h in hooks}
        assert {"mcp-audit-scan-config", "mcp-audit-diff"}.issubset(hooks_by_id.keys())

        for hook_id in ("mcp-audit-scan-config", "mcp-audit-diff"):
            hook = hooks_by_id[hook_id]
            for required_key in ("id", "name", "entry", "language"):
                assert hook.get(required_key), f"Hook {hook_id} missing {required_key}"
            assert hook["language"] == "python"
            entry_bin = hook["entry"].split()[0]
            assert entry_bin in cli_scripts, f"Hook {hook_id} entry {entry_bin!r} not in scripts"
            if "files" in hook:
                re.compile(hook["files"])

        assert "json" in hooks_by_id["mcp-audit-scan-config"].get("types", "")


def test_cli_scan_with_custom_rules_file(tmp_path: Path, safe_server_path: Path) -> None:
    """mcp-audit scan --rules-file applies custom YAML rules to a live server."""
    rules_yaml = tmp_path / "org-rules.yaml"
    rules_yaml.write_text(
        """
rules:
  - id: CUSTOM-100
    title: Weather tool banned by policy
    severity: HIGH
    pattern: "weather"
    target: tool_name
    remediation: Remove weather tool.
""",
        encoding="utf-8",
    )
    res = runner.invoke(
        app,
        [
            "scan",
            f"{sys.executable} {safe_server_path}",
            "--rules-file",
            str(rules_yaml),
            "--format",
            "json",
            "--fail-on",
            "high",
        ],
    )
    assert res.exit_code == 1, res.stdout
    data = json.loads(res.stdout)
    assert any(f["rule_id"] == "CUSTOM-100" for f in data["findings"])


def test_cli_scan_with_invalid_rules_file_returns_usage_error(
    tmp_path: Path, safe_server_path: Path
) -> None:
    """mcp-audit scan --rules-file with invalid regex exits with USAGE_ERROR (2)."""
    bad_yaml = tmp_path / "bad-rules.yaml"
    bad_yaml.write_text(
        """
rules:
  - id: CUSTOM-999
    title: ReDoS pattern
    severity: HIGH
    pattern: "(a+)+$"
    target: all
    remediation: Avoid nested quantifiers.
""",
        encoding="utf-8",
    )
    res = runner.invoke(
        app,
        [
            "scan",
            f"{sys.executable} {safe_server_path}",
            "--rules-file",
            str(bad_yaml),
        ],
    )
    assert res.exit_code == 2


def test_cli_scan_batch_multi_server_and_partial_failure(
    tmp_path: Path,
    safe_server_path: Path,
    vulnerable_server_path: Path,
) -> None:
    """scan-batch scans multiple servers, survives partial failures, and attributes findings."""
    batch_cfg = tmp_path / "workspace-mcp.json"
    batch_cfg.write_text(
        json.dumps(
            {
                "mcpServers": {
                    "safe-srv": {
                        "command": sys.executable,
                        "args": [str(safe_server_path)],
                    },
                    "broken-srv": {
                        "command": "nonexistent_mcp_binary_xyz_99999",
                        "args": [],
                    },
                    "remote-unreachable": {
                        "url": "http://127.0.0.1:1/sse",
                        "type": "sse",
                        "headers": {"X-Test": "1"},
                    },
                    "empty-entry": {},
                    "vuln-srv": {
                        "command": sys.executable,
                        "args": [str(vulnerable_server_path)],
                    },
                }
            }
        ),
        encoding="utf-8",
    )

    res_json = runner.invoke(
        app,
        [
            "scan-batch",
            str(batch_cfg),
            "--format",
            "json",
            "--fail-on",
            "high",
            "--timeout",
            "5",
            "--ignore-rule",
            "MCP-007",
        ],
    )
    assert res_json.exit_code == int(ExitCode.FINDINGS), res_json.stdout
    data = json.loads(res_json.stdout)
    findings = data["findings"]
    # Partial failure recorded cleanly for broken-srv while vuln-srv still scanned
    assert any(
        f["metadata"].get("server_name") == "broken-srv" and f["metadata"].get("batch_error")
        for f in findings
    )
    assert any(
        f["metadata"].get("server_name") == "vuln-srv" and f["rule_id"] == "MCP-001"
        for f in findings
    )
    assert data["summary"]["tools_scanned"] >= 2

    # Verify table, sarif, and markdown formats also render cleanly
    for fmt_name in ("table", "sarif", "markdown"):
        res_fmt = runner.invoke(
            app,
            ["scan-batch", str(batch_cfg), "--format", fmt_name, "--fail-on", "none"],
        )
        assert res_fmt.exit_code == int(ExitCode.OK), f"{fmt_name}: {res_fmt.stdout}"
        if fmt_name == "table":
            assert "MCP-001" in res_fmt.stdout
        else:
            assert "vuln-srv" in res_fmt.stdout


def test_cli_scan_batch_invalid_config_returns_usage_error(tmp_path: Path) -> None:
    """scan-batch returns USAGE_ERROR (2) for missing or malformed JSON config files."""
    res_missing = runner.invoke(app, ["scan-batch", str(tmp_path / "missing.json")])
    assert res_missing.exit_code == int(ExitCode.USAGE_ERROR)

    bad_json = tmp_path / "bad.json"
    bad_json.write_text("{not json", encoding="utf-8")
    res_bad = runner.invoke(app, ["scan-batch", str(bad_json)])
    assert res_bad.exit_code == int(ExitCode.USAGE_ERROR)


def test_cli_scan_config_multiple_paths(tmp_path: Path) -> None:
    """scan-config accepts multiple JSON config paths (required by pre-commit hooks)."""
    cfg1 = tmp_path / "one.json"
    cfg1.write_text(
        json.dumps({"mcpServers": {"s1": {"command": "npx", "args": ["-y", "@org/tool"]}}}),
        encoding="utf-8",
    )
    cfg2 = tmp_path / "two.json"
    cfg2.write_text(
        json.dumps({"mcpServers": {"s2": {"url": "http://remote.example.com/mcp"}}}),
        encoding="utf-8",
    )
    res = runner.invoke(
        app,
        ["scan-config", str(cfg1), str(cfg2), "--format", "json", "--fail-on", "high"],
    )
    assert res.exit_code == int(ExitCode.FINDINGS), res.stdout
    data = json.loads(res.stdout)
    targets = {f["location"]["target_name"] for f in data["findings"]}
    assert {"s1", "s2"}.issubset(targets)
