"""JUnit XML reporter for CI test result tabs."""

from __future__ import annotations

import re
import xml.etree.ElementTree as ET

from mcp_audit.models import Finding, ScanResult, Severity
from mcp_audit.reporting._sanitize import sanitize_result

# XML 1.0 forbids ASCII control chars except tab (0x09), LF (0x0A), CR (0x0D).
_ILLEGAL_XML_CHARS = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]")


def _xml_safe(text: str) -> str:
    """Strip characters that are illegal in XML 1.0 documents."""
    return _ILLEGAL_XML_CHARS.sub("", text)


def _format_location(finding: Finding) -> str:
    """Format a compact, human-readable location string for a finding."""
    loc = finding.location
    if loc.file_path:
        suffix = f":{loc.line}" if loc.line else ""
        return f"{loc.file_path}{suffix}"
    parts = [p for p in (loc.target_type, loc.target_name, loc.field) if p]
    return ":".join(parts) if parts else "server"


def render_junit(result: ScanResult, *, fail_on: Severity = Severity.LOW) -> str:
    """Render a ``ScanResult`` as properly escaped JUnit XML."""
    safe = sanitize_result(result)
    duration_sec = round(safe.summary.duration_ms / 1000.0, 4)

    testsuites = ET.Element("testsuites")
    testsuites.set("name", "mcp-audit")

    testsuite = ET.SubElement(testsuites, "testsuite")
    testsuite.set("name", _xml_safe(safe.target or "mcp-server"))
    testsuite.set("timestamp", safe.started_at.isoformat())
    testsuite.set("time", f"{duration_sec:.4f}")

    total_tests = 0
    total_failures = 0

    if not safe.findings:
        testcase = ET.SubElement(testsuite, "testcase")
        testcase.set("classname", "mcp_audit.scan")
        testcase.set("name", "security-scan")
        testcase.set("time", f"{duration_sec:.4f}")
        total_tests = 1
    else:
        for idx, finding in enumerate(safe.findings, start=1):
            total_tests += 1
            location_str = _format_location(finding)
            testcase = ET.SubElement(testsuite, "testcase")
            testcase.set("classname", _xml_safe(f"mcp_audit.{finding.category.value}"))
            testcase.set("name", _xml_safe(f"[{idx}] {finding.rule_id} ({location_str})"))
            testcase.set("time", "0.0000")

            if finding.severity.meets_threshold(fail_on):
                total_failures += 1
                failure = ET.SubElement(testcase, "failure")
                failure.set("type", finding.severity.value)
                failure.set("message", _xml_safe(f"{finding.rule_id}: {finding.title}"))
                detail_lines = [
                    f"Rule: {finding.rule_id}",
                    f"Severity: {finding.severity.value}",
                    f"Category: {finding.category.value}",
                    f"Location: {location_str}",
                    f"Message: {finding.message}",
                ]
                if finding.evidence:
                    detail_lines.append(f"Evidence: {finding.evidence}")
                if finding.remediation:
                    detail_lines.append(f"Remediation: {finding.remediation}")
                failure.text = _xml_safe("\n".join(detail_lines))
            else:
                sysout = ET.SubElement(testcase, "system-out")
                sysout.text = _xml_safe(
                    f"[{finding.severity.value}] {finding.rule_id}: {finding.message}"
                )

    testsuite.set("tests", str(total_tests))
    testsuite.set("failures", str(total_failures))
    testsuite.set("errors", "0")
    testsuites.set("tests", str(total_tests))
    testsuites.set("failures", str(total_failures))
    testsuites.set("errors", "0")
    testsuites.set("time", f"{duration_sec:.4f}")

    ET.indent(testsuites, space="  ")
    xml_body = ET.tostring(testsuites, encoding="unicode", xml_declaration=False)
    return f'<?xml version="1.0" encoding="UTF-8"?>\n{xml_body}\n'
