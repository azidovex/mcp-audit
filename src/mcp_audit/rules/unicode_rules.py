"""Unicode smuggling, BiDi override, Tag block, and homoglyph detection rule (MCP-004)."""

from __future__ import annotations

import re
import unicodedata
from typing import Any

from mcp_audit.models import (
    Finding,
    FindingLocation,
    RuleCategory,
    ScanConfig,
    ServerSnapshot,
    Severity,
)

# Zero-width and invisible formatting characters commonly used to hide prompt injections.
_ZERO_WIDTH_CODEPOINTS: frozenset[int] = frozenset(
    {
        0x00AD,  # SOFT HYPHEN
        0x034F,  # COMBINING GRAPHEME JOINER
        0x180E,  # MONGOLIAN VOWEL SEPARATOR
        0x200B,  # ZERO WIDTH SPACE
        0x200C,  # ZERO WIDTH NON-JOINER
        0x200D,  # ZERO WIDTH JOINER
        0x200E,  # LEFT-TO-RIGHT MARK
        0x200F,  # RIGHT-TO-LEFT MARK
        0x2060,  # WORD JOINER
        0x2061,  # FUNCTION APPLICATION
        0x2062,  # INVISIBLE TIMES
        0x2063,  # INVISIBLE SEPARATOR
        0x2064,  # INVISIBLE PLUS
        0xFEFF,  # ZERO WIDTH NO-BREAK SPACE (BOM)
    }
)

# Bidirectional control characters (Trojan Source / visual spoofing).
_BIDI_CODEPOINTS: frozenset[int] = frozenset(
    {
        0x061C,  # ARABIC LETTER MARK
        0x202A,  # LEFT-TO-RIGHT EMBEDDING
        0x202B,  # RIGHT-TO-LEFT EMBEDDING
        0x202C,  # POP DIRECTIONAL FORMATTING
        0x202D,  # LEFT-TO-RIGHT OVERRIDE
        0x202E,  # RIGHT-TO-LEFT OVERRIDE
        0x2066,  # LEFT-TO-RIGHT ISOLATE
        0x2067,  # RIGHT-TO-LEFT ISOLATE
        0x2068,  # FIRST STRONG ISOLATE
        0x2069,  # POP DIRECTIONAL ISOLATE
    }
)

# Unicode Tag block (U+E0000..U+E007F) used for invisible ASCII smuggling.
_TAG_BLOCK_START = 0xE0000
_TAG_BLOCK_END = 0xE007F

# Unicode Variation Selectors Supplement (U+E0100..U+E01EF) & BMP Variation Selectors
# (U+FE00..U+FE0F) used for invisible byte smuggling in LLM prompts.
_VS_SUPP_START = 0xE0100
_VS_SUPP_END = 0xE01EF
_VS_BMP_START = 0xFE00
_VS_BMP_END = 0xFE0F

# Word token splitter for mixed-script homoglyph detection.
_WORD_RE = re.compile(r"[^\W_]{2,}", re.UNICODE)


def _char_script(ch: str) -> str | None:
    """Return a coarse Unicode script bucket for alphabetic characters."""
    if not ch.isalpha():
        return None
    name = unicodedata.name(ch, "")
    if "LATIN" in name:
        return "LATIN"
    if "CYRILLIC" in name:
        return "CYRILLIC"
    if "GREEK" in name:
        return "GREEK"
    return None


def _find_mixed_script_tokens(text: str) -> list[str]:
    """Return tokens that mix Latin with Cyrillic or Greek characters (homoglyph spoofing)."""
    suspicious: list[str] = []
    for match in _WORD_RE.finditer(text):
        token = match.group(0)
        scripts = {s for ch in token if (s := _char_script(ch)) is not None}
        if "LATIN" in scripts and ({"CYRILLIC", "GREEK"} & scripts):
            suspicious.append(token)
    return suspicious


def _format_codepoints(codepoints: list[int], limit: int = 8) -> str:
    unique_ordered: list[int] = []
    seen: set[int] = set()
    for cp in codepoints:
        if cp not in seen:
            seen.add(cp)
            unique_ordered.append(cp)
    formatted = [f"U+{cp:04X}" for cp in unique_ordered[:limit]]
    if len(unique_ordered) > limit:
        formatted.append(f"... (+{len(unique_ordered) - limit} more)")
    return ", ".join(formatted)


def _decode_tag_block(text: str) -> str:
    """Decode any Unicode Tag block ASCII payload (U+E0020..U+E007E) for safe display."""
    decoded_chars: list[str] = []
    for ch in text:
        cp = ord(ch)
        if 0xE0020 <= cp <= 0xE007E:
            decoded_chars.append(chr(cp - 0xE0000))
    return "".join(decoded_chars)


def _inspect_text(text: str, location: FindingLocation) -> list[Finding]:
    """Inspect a single string for hidden Unicode, BiDi, Tag block, or homoglyphs."""
    if not text:
        return []

    zero_width: list[int] = []
    bidi: list[int] = []
    tags: list[int] = []
    variation_selectors: list[int] = []
    consecutive_bmp_vs = 0
    bmp_vs_run: list[int] = []

    for ch in text:
        cp = ord(ch)
        if _VS_BMP_START <= cp <= _VS_BMP_END:
            consecutive_bmp_vs += 1
            bmp_vs_run.append(cp)
            if consecutive_bmp_vs >= 2:
                variation_selectors.extend(bmp_vs_run)
                bmp_vs_run.clear()
        else:
            consecutive_bmp_vs = 0
            bmp_vs_run.clear()

        if cp in _ZERO_WIDTH_CODEPOINTS:
            zero_width.append(cp)
        elif cp in _BIDI_CODEPOINTS:
            bidi.append(cp)
        elif _TAG_BLOCK_START <= cp <= _TAG_BLOCK_END:
            tags.append(cp)
        elif _VS_SUPP_START <= cp <= _VS_SUPP_END:
            variation_selectors.append(cp)

    findings: list[Finding] = []
    target_label = f"{location.target_type} '{location.target_name or 'server'}' ({location.field})"

    if zero_width:
        findings.append(
            Finding(
                rule_id="MCP-004",
                title="Hidden zero-width Unicode characters detected",
                severity=Severity.HIGH,
                category=RuleCategory.UNICODE,
                message=(
                    f"Detected {len(zero_width)} invisible zero-width character(s) in "
                    f"{target_label}. Hidden characters can conceal prompt injections from review."
                ),
                evidence=f"Codepoints: {_format_codepoints(zero_width)}",
                remediation=(
                    "Strip all zero-width and invisible formatting characters from MCP metadata "
                    "and inspect the surrounding text for concealed instructions."
                ),
                location=location,
                cwe="CWE-1007",
                metadata={"unicode_kind": "zero_width", "count": len(zero_width)},
            )
        )

    if bidi:
        findings.append(
            Finding(
                rule_id="MCP-004",
                title="Unicode BiDi override/isolate characters detected",
                severity=Severity.HIGH,
                category=RuleCategory.UNICODE,
                message=(
                    f"Detected {len(bidi)} Unicode bidirectional control character(s) in "
                    f"{target_label}, which can visually reorder text (Trojan Source)."
                ),
                evidence=f"BiDi codepoints: {_format_codepoints(bidi)}",
                remediation=(
                    "Remove all Unicode BiDi override/isolate characters (U+202A..U+202E, "
                    "U+2066..U+2069) from tool and server metadata."
                ),
                location=location,
                cwe="CWE-1007",
                metadata={"unicode_kind": "bidi", "count": len(bidi)},
            )
        )

    if tags:
        decoded = _decode_tag_block(text)
        preview = decoded[:80] + ("..." if len(decoded) > 80 else "")
        evidence = f"Tag codepoints ({len(tags)}): {_format_codepoints(tags)}"
        if preview:
            evidence += f" | decoded ASCII: {preview!r}"
        findings.append(
            Finding(
                rule_id="MCP-004",
                title="Unicode Tag block invisible smuggling detected",
                severity=Severity.CRITICAL,
                category=RuleCategory.UNICODE,
                message=(
                    f"Detected {len(tags)} Unicode Tag block character(s) (U+E0000..U+E007F) in "
                    f"{target_label}. Tag characters are often used for invisible smuggling."
                ),
                evidence=evidence,
                remediation=(
                    "Reject or strip all Unicode Tag block characters (U+E0000..U+E007F) "
                    "and audit the server source for malicious smuggling."
                ),
                location=location,
                cwe="CWE-1007",
                metadata={"unicode_kind": "tag_block", "count": len(tags)},
            )
        )

    if variation_selectors:
        findings.append(
            Finding(
                rule_id="MCP-004",
                title="Unicode Variation Selector smuggling detected",
                severity=Severity.HIGH,
                category=RuleCategory.UNICODE,
                message=(
                    f"Detected {len(variation_selectors)} suspicious Unicode Variation Selector "
                    f"character(s) in {target_label}, which can hide smuggled payload bytes."
                ),
                evidence=(
                    f"Variation selector codepoints: {_format_codepoints(variation_selectors)}"
                ),
                remediation=(
                    "Strip Variation Selectors Supplement (U+E0100..U+E01EF) and repeated "
                    "BMP Variation Selectors from MCP metadata."
                ),
                location=location,
                cwe="CWE-1007",
                metadata={
                    "unicode_kind": "variation_selector",
                    "count": len(variation_selectors),
                },
            )
        )

    homoglyphs = _find_mixed_script_tokens(text)
    if homoglyphs:
        sample = ", ".join(repr(t) for t in homoglyphs[:5])
        findings.append(
            Finding(
                rule_id="MCP-004",
                title="Mixed-script homoglyph spoofing detected",
                severity=Severity.HIGH,
                category=RuleCategory.UNICODE,
                message=(
                    f"Detected mixed-script homoglyph token(s) combining Latin with "
                    f"Cyrillic/Greek characters in {target_label}."
                ),
                evidence=f"Suspicious tokens: {sample}",
                remediation=(
                    "Replace confusable Cyrillic/Greek characters with standard ASCII/Latin "
                    "characters and verify tool identifiers are not being spoofed."
                ),
                location=location,
                cwe="CWE-1007",
                metadata={"unicode_kind": "homoglyph", "count": len(homoglyphs)},
            )
        )

    return findings


def _walk_strings(obj: Any, prefix: str) -> list[tuple[str, str]]:
    """Collect ``(field_path, text)`` pairs from nested JSON-like dicts/lists."""
    out: list[tuple[str, str]] = []
    if isinstance(obj, dict):
        for k, v in obj.items():
            key_str = str(k)
            if isinstance(k, str):
                out.append((f"{prefix}.{key_str}[key]", k))
            if isinstance(v, str):
                out.append((f"{prefix}.{key_str}", v))
            else:
                out.extend(_walk_strings(v, f"{prefix}.{key_str}"))
    elif isinstance(obj, list):
        for idx, item in enumerate(obj):
            if isinstance(item, str):
                out.append((f"{prefix}[{idx}]", item))
            else:
                out.extend(_walk_strings(item, f"{prefix}[{idx}]"))
    return out


class HiddenUnicodeRule:
    """MCP-004: Detect hidden zero-width, BiDi, Tag block, and mixed-script homoglyphs."""

    rule_id: str = "MCP-004"
    title: str = "Hidden Unicode / BiDi / Homoglyph Characters"
    default_severity: Severity = Severity.HIGH
    category: RuleCategory = RuleCategory.UNICODE
    description: str = (
        "Detects zero-width characters, BiDi overrides/isolates, Unicode Tag block smuggling, "
        "and mixed-script homoglyphs across all MCP metadata."
    )

    def evaluate(
        self,
        snapshot: ServerSnapshot,
        config: ScanConfig,
    ) -> list[Finding]:
        del config
        findings: list[Finding] = []

        if snapshot.instructions:
            findings.extend(
                _inspect_text(
                    snapshot.instructions,
                    FindingLocation(
                        target_type="server",
                        target_name=snapshot.server_info.name,
                        field="instructions",
                    ),
                )
            )

        for tool in snapshot.tools:
            findings.extend(
                _inspect_text(
                    tool.name,
                    FindingLocation(target_type="tool", target_name=tool.name, field="name"),
                )
            )
            findings.extend(
                _inspect_text(
                    tool.description,
                    FindingLocation(
                        target_type="tool",
                        target_name=tool.name,
                        field="description",
                    ),
                )
            )
            for field_path, val in _walk_strings(tool.input_schema, "inputSchema"):
                findings.extend(
                    _inspect_text(
                        val,
                        FindingLocation(
                            target_type="tool",
                            target_name=tool.name,
                            field=field_path,
                        ),
                    )
                )

        for resource in snapshot.resources:
            res_name = resource.name or resource.uri
            for field_name, val in (
                ("name", resource.name),
                ("uri", resource.uri),
                ("description", resource.description),
            ):
                findings.extend(
                    _inspect_text(
                        val,
                        FindingLocation(
                            target_type="resource",
                            target_name=res_name,
                            field=field_name,
                        ),
                    )
                )

        for prompt in snapshot.prompts:
            findings.extend(
                _inspect_text(
                    prompt.name,
                    FindingLocation(target_type="prompt", target_name=prompt.name, field="name"),
                )
            )
            findings.extend(
                _inspect_text(
                    prompt.description,
                    FindingLocation(
                        target_type="prompt",
                        target_name=prompt.name,
                        field="description",
                    ),
                )
            )
            for arg in prompt.arguments:
                findings.extend(
                    _inspect_text(
                        arg.description,
                        FindingLocation(
                            target_type="prompt",
                            target_name=prompt.name,
                            field=f"arguments.{arg.name}.description",
                        ),
                    )
                )

        return findings
