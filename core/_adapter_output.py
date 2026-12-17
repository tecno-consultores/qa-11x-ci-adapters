# SPDX-License-Identifier: MIT
# Copyright (C) 2026 Jesus Palencia <sinfallas@gmail.com> (Creado en Tecno Consultores)
"""Compact ANSI-free JSON & text formatters for validate_adapters (`QA-AI-TOKEN-ECON-01`)."""

from __future__ import annotations

import json
import re
from collections.abc import Sequence
from dataclasses import asdict
from typing import Any

from core._yaml_flow import AuditFinding

_ANSI_RE = re.compile(r"\x1b\[[0-9;?]*[ -/]*[@-~]")
DEFAULT_JSON_LIMIT = 20


def _strip_ansi_obj(value: Any) -> Any:
    if isinstance(value, str):
        return _ANSI_RE.sub("", value)
    if isinstance(value, dict):
        return dict(zip(value.keys(), map(_strip_ansi_obj, value.values()), strict=True))
    if isinstance(value, (list, tuple)):
        return list(map(_strip_ansi_obj, value))
    return value


def _should_truncate(total: int, *, limit: int, full: bool) -> bool:
    return not full and limit > 0 and total > limit


def _format_json_findings(
    findings: Sequence[AuditFinding],
    *,
    limit: int = DEFAULT_JSON_LIMIT,
    full: bool = False,
) -> str:
    items = list(map(asdict, findings))
    payload: dict[str, Any] = {
        "status": "FAIL" if findings else "PASS",
        "count": len(findings),
        "findings": items,
    }
    if _should_truncate(len(items), limit=limit, full=full):
        payload["findings"] = items[:limit]
        payload["truncated"] = True
        payload["remaining"] = len(items) - limit
    cleaned = _strip_ansi_obj(payload)
    raw = json.dumps(cleaned, separators=(",", ":"), ensure_ascii=False)
    return _ANSI_RE.sub("", raw) + "\n"


def _format_findings(
    findings: Sequence[AuditFinding],
    output_format: str,
    *,
    limit: int = DEFAULT_JSON_LIMIT,
    full: bool = False,
) -> str:
    if output_format == "json":
        return _format_json_findings(findings, limit=limit, full=full)
    if not findings:
        return "✔ [validate_adapters] All CI adapters passed Verification-Only & security checks (0 findings).\n"
    rows = [f"{item.file}:{item.line} [{item.rule_id}] {item.message}" for item in findings]
    return "\n".join(rows) + "\n"
