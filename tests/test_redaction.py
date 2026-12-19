"""Unit tests for secret detection and mandatory redaction."""

from __future__ import annotations

import pytest

from mcp_audit.models import (
    DiffChange,
    DiffChangeType,
    DiffResult,
    Finding,
    FindingLocation,
    FuzzCaseResult,
    FuzzStatus,
    RuleCategory,
    ScanResult,
    Severity,
    TransportType,
)
from mcp_audit.redaction import (
    Redactor,
    contains_secret,
    detect_secrets,
    is_placeholder_value,
    is_secret_key_name,
    redact_diff_result,
    redact_finding,
    redact_fuzz_result,
    redact_scan_result,
    redact_text,
    redact_value,
)


@pytest.mark.unit
class TestSecretPatterns:
    """Test detection and redaction for all supported secret kinds."""

    @pytest.mark.parametrize(
        ("secret", "expected_kind"),
        [
            (
                "-----BEGIN RSA PRIVATE KEY-----\n"
                "MIIEpAIBAAKCAQEA1234567890\n"
                "-----END RSA PRIVATE KEY-----",
                "PEM_PRIVATE_KEY",
            ),
            (
                "-----BEGIN PRIVATE KEY-----\nMIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcw",
                "PEM_PRIVATE_KEY",
            ),
            ("sk-ant-api03-abcdef1234567890XYZ", "ANTHROPIC_KEY"),
            ("sk-proj-EXAMPLE_FAKE_KEY_1234567890", "OPENAI_KEY"),
            ("sk_" + "live_" + "51AbCdEfGhIjKlMnOpQrStUv", "STRIPE_KEY"),
            ("sk-1234567890abcdefghijklmno", "OPENAI_KEY"),
            ("github_pat_11ABCDEFG012345678901234567890", "GITHUB_TOKEN"),
            ("ghp_1234567890abcdef1234567890abcdef", "GITHUB_TOKEN"),
            ("AKIAIOSFODNN7EXAMPLE", "AWS_ACCESS_KEY"),
            ("AIzaSyD-1234567890abcdefghijklmnopqrs", "GOOGLE_API_KEY"),
            ("xoxb-1234567890-abcdef123456", "SLACK_TOKEN"),
            ("xapp-1-A0123456789-abcdef123456", "SLACK_TOKEN"),
            ("hf_1234567890abcdefghijklmno", "HUGGINGFACE_TOKEN"),
            ("npm_1234567890abcdefghijklmno", "NPM_TOKEN"),
            ("pypi-AgEIcHlwaS5vcmc1234567890abcdef", "PYPI_TOKEN"),
            ("SG.abcdefghijklmnop1234.qrstuvwxyz1234567890", "SENDGRID_KEY"),
            (
                "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.SflKxwRJSMeKKF2QT4fwpMeJf36POk6y",
                "JWT",
            ),
        ],
    )
    def test_known_secret_formats_detected_and_redacted(
        self,
        secret: str,
        expected_kind: str,
    ) -> None:
        text = f"prefix {secret}! suffix"
        matches = detect_secrets(text)
        assert len(matches) == 1
        assert matches[0].kind == expected_kind
        assert contains_secret(text) is True

        redacted = redact_text(text)
        assert secret not in redacted
        assert redacted == f"prefix [REDACTED:{expected_kind}]! suffix"
        # Strictly idempotent
        assert redact_text(redacted) == redacted

    def test_bearer_basic_url_and_assignment_secrets(self) -> None:
        bearer = redact_text("Authorization: Bearer super_secret_token_987654321")
        assert "super_secret_token_987654321" not in bearer
        assert "[REDACTED:BEARER_TOKEN]" in bearer

        basic = redact_text("Authorization: Basic dXNlcjpzZWNyZXRwYXNzd29yZA==")
        assert "dXNlcjpzZWNyZXRwYXNzd29yZA==" not in basic
        assert "[REDACTED:BASIC_AUTH]" in basic

        url = redact_text("https://admin:MySuperSecret99@api.example.com/mcp")
        assert "MySuperSecret99" not in url
        assert url == "https://admin:[REDACTED:URL_CREDENTIAL]@api.example.com/mcp"

        assign = redact_text('api_key = "not_a_placeholder_value_123"')
        assert "not_a_placeholder_value_123" not in assign
        assert "[REDACTED:SECRET_ASSIGNMENT]" in assign

    def test_placeholders_and_benign_text_not_flagged(self) -> None:
        assert is_placeholder_value("") is True
        assert is_placeholder_value("   ") is True
        assert is_placeholder_value("${OPENAI_API_KEY}") is True
        assert is_placeholder_value("$GITHUB_TOKEN") is True
        assert is_placeholder_value("<your-api-key>") is True
        assert is_placeholder_value("{{SECRET_TOKEN}}") is True
        assert is_placeholder_value("[REDACTED:OPENAI_KEY]") is True
        assert is_placeholder_value("your_api_key") is True
        assert is_placeholder_value("change-me") is True
        assert is_placeholder_value("actualSecretValue123") is False

        assert detect_secrets("") == []
        assert redact_text("") == ""
        assert contains_secret("Hello, world! No secrets here.") is False
        assert redact_text("Bearer ${API_TOKEN}") == "Bearer ${API_TOKEN}"
        assert redact_text("password=placeholder") == "password=placeholder"

    def test_secret_key_names(self) -> None:
        assert is_secret_key_name("OPENAI_API_KEY") is True
        assert is_secret_key_name("client_secret") is True
        assert is_secret_key_name("db.password") is True
        assert is_secret_key_name("username") is False
        assert is_secret_key_name("timeout_seconds") is False


@pytest.mark.unit
class TestRecursiveAndModelRedaction:
    """Test recursive dict/list/tuple and Pydantic model redaction helpers."""

    def test_redact_value_nested_structures(self) -> None:
        raw = {
            "API_KEY": "custom_opaque_secret_val",
            "SAFE_PLACEHOLDER": "${MY_API_KEY}",
            "SHORT_TOKEN": "abc",
            "nested": [
                {"Bearer": "Bearer my_long_bearer_token_123456"},
                ("AKIAIOSFODNN7EXAMPLE", 42, None),
            ],
            "sk-1234567890abcdefghijklmno": "value",
        }
        redacted = redact_value(raw)
        assert redacted["API_KEY"] == "[REDACTED:SECRET]"
        assert redacted["SAFE_PLACEHOLDER"] == "${MY_API_KEY}"
        assert redacted["SHORT_TOKEN"] == "abc"
        assert "[REDACTED:BEARER_TOKEN]" in redacted["nested"][0]["Bearer"]
        assert redacted["nested"][1] == ("[REDACTED:AWS_ACCESS_KEY]", 42, None)
        assert "[REDACTED:OPENAI_KEY]" in redacted
        assert "sk-1234567890abcdefghijklmno" not in redacted

    def test_redact_finding_fuzz_diff_and_scan_result(self) -> None:
        secret = "ghp_1234567890abcdef1234567890abcdef"
        finding = Finding(
            rule_id="MCP-008",
            title=f"Leak {secret}",
            severity=Severity.CRITICAL,
            category=RuleCategory.SECRETS,
            message=f"Found {secret}",
            evidence=f"token={secret}",
            remediation=f"Rotate {secret}",
            location=FindingLocation(
                target_type="config",
                target_name=f"srv-{secret}",
                field=f"env.{secret}",
                file_path=f"/tmp/{secret}.json",
            ),
            metadata={"api_token": "opaque_secret_value_999"},
        )
        fuzz = FuzzCaseResult(
            tool_name="echo",
            case_id="c1",
            strategy="leak",
            arguments={"api_key": "opaque_secret_value_999"},
            status=FuzzStatus.SECRET_LEAK,
            duration_ms=5.0,
            error_message=f"err {secret}",
            response_preview=f"resp {secret}",
            findings=[finding],
        )
        diff = DiffResult(
            target=f"https://user:{secret}@example.com",
            has_drift=True,
            changes=[
                DiffChange(
                    change_type=DiffChangeType.MODIFIED,
                    entity_type="tool",
                    name="t",
                    severity=Severity.CRITICAL,
                    details=f"changed to {secret}",
                )
            ],
            findings=[finding],
        )
        scan = ScanResult(
            target=f"https://user:{secret}@example.com",
            transport=TransportType.STREAMABLE_HTTP,
            findings=[finding],
            fuzz_results=[fuzz],
            diff_result=diff,
        )

        # Test individual functions and Redactor facade
        redactor = Redactor()
        assert redactor.contains_secret(secret) is True
        assert len(redactor.detect(secret)) == 1
        assert redactor.redact_text(secret) == "[REDACTED:GITHUB_TOKEN]"
        assert redactor.redact_value({"token": "opaque_secret_value_999"}) == {
            "token": "[REDACTED:SECRET]"
        }

        rf = redactor.redact_finding(finding)
        assert secret not in rf.model_dump_json()
        assert rf.metadata["api_token"] == "[REDACTED:SECRET]"

        rfuzz = redactor.redact_fuzz_result(fuzz)
        assert secret not in rfuzz.model_dump_json()
        assert rfuzz.arguments["api_key"] == "[REDACTED:SECRET]"

        rdiff = redact_diff_result(diff)
        assert secret not in rdiff.model_dump_json()

        rscan = redactor.redact_scan_result(scan)
        dumped = rscan.model_dump_json()
        assert secret not in dumped
        assert "opaque_secret_value_999" not in dumped

        # Also test scan result without diff_result
        rscan_no_diff = redact_scan_result(
            ScanResult(target=f"stdio:run {secret}", findings=[redact_finding(finding)])
        )
        assert secret not in rscan_no_diff.model_dump_json()
        assert rscan_no_diff.diff_result is None
        assert redact_fuzz_result(fuzz).error_message == "err [REDACTED:GITHUB_TOKEN]"
