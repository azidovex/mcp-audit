"""Deterministic, pretty-printed JSON reporter for ``ScanResult`` and ``DiffResult``."""

from __future__ import annotations

import json
from typing import TYPE_CHECKING

from mcp_audit.reporting._sanitize import sanitize_diff, sanitize_result

if TYPE_CHECKING:
    from mcp_audit.models import DiffResult, ScanResult


def render_json(result: ScanResult) -> str:
    """Serialize a ``ScanResult`` as deterministic, pretty-printed JSON."""
    safe = sanitize_result(result)
    payload = safe.model_dump(mode="json")
    return json.dumps(payload, indent=2, sort_keys=True, ensure_ascii=False) + "\n"


def render_diff_json(diff: DiffResult) -> str:
    """Serialize a ``DiffResult`` as deterministic, pretty-printed JSON."""
    safe = sanitize_diff(diff)
    payload = safe.model_dump(mode="json")
    return json.dumps(payload, indent=2, sort_keys=True, ensure_ascii=False) + "\n"
