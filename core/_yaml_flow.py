# SPDX-License-Identifier: MIT
# Copyright (C) 2026 Jesus Palencia <sinfallas@gmail.com> (Creado en Tecno Consultores)
"""Shared AuditFinding model, YAML block-scalar tracking, and flow-mapping duplicate scanner."""

from __future__ import annotations

import re
from collections.abc import Sequence
from dataclasses import dataclass, field

BLOCK_SCALAR_RE = re.compile(r"^[ \t]*[|>][+-]?[0-9]*[ \t]*(?:#.*)?$")
KEY_INDENT_RE = re.compile(r"^(?P<indent> *)(?P<dash>- )?[A-Za-z0-9_.-]+[ \t]*:(?P<rest>.*)$")
SCRIPT_KEY_RE = re.compile(r"^(?P<indent> *)(?P<dash>- )?(?:run|script|bash|pwsh)\s*:(?P<rest>.*)$")
TEMPLATE_EXPR_RE = re.compile(r"\$\{\{[^}]*\}\}|\$\[\[[^\]]*\]\]|\$\{[^}]*\}")


@dataclass(frozen=True)
class AuditFinding:
    """Single static violation detected in a CI adapter, workflow, or Compose file."""

    file: str
    line: int
    rule_id: str
    message: str


@dataclass
class _FlowScope:
    is_map: bool
    reading_key: bool
    keys: set[str] = field(default_factory=set)
    buf: list[str] = field(default_factory=list)


@dataclass
class _FlowLineState:
    file_label: str
    lineno: int
    findings: list[AuditFinding] = field(default_factory=list)
    stack: list[_FlowScope] = field(default_factory=list)
    quote: str | None = None
    escaped: bool = False


def _step_comment_quote(ch: str, quote: str | None) -> str | None:
    if quote is not None:
        return None if ch == quote else quote
    return ch if ch in ("'", '"') else None


def _strip_yaml_comment(line: str) -> str:
    quote: str | None = None
    for idx, ch in enumerate(line):
        if quote is None and ch == "#":
            return line[:idx]
        quote = _step_comment_quote(ch, quote)
    return line


def _record_flow_key(scope: _FlowScope, state: _FlowLineState) -> None:
    key = "".join(scope.buf).strip().strip("'\"")
    scope.buf.clear()
    scope.reading_key = False
    if not key:
        return
    if key in scope.keys:
        state.findings.append(
            AuditFinding(
                state.file_label,
                state.lineno,
                "ADAPTER-YAML-DUP-KEY",
                f"Duplicate flow-mapping key '{key}'.",
            )
        )
    scope.keys.add(key)


def _active_map_scope(state: _FlowLineState) -> _FlowScope | None:
    if state.stack and state.stack[-1].is_map:
        return state.stack[-1]
    return None


def _step_flow_separator(ch: str, state: _FlowLineState) -> bool:
    top = _active_map_scope(state)
    if top is None:
        return False
    if ch == ",":
        top.reading_key = True
        top.buf.clear()
        return True
    if ch == ":" and top.reading_key:
        _record_flow_key(top, state)
        return True
    return False


def _step_flow_delimiter(ch: str, state: _FlowLineState) -> bool:
    if ch == "{":
        state.stack.append(_FlowScope(is_map=True, reading_key=True))
        return True
    if ch == "[":
        state.stack.append(_FlowScope(is_map=False, reading_key=False))
        return True
    if ch in ("}", "]"):
        if state.stack:
            state.stack.pop()
        return True
    return _step_flow_separator(ch, state)


def _append_key_char(ch: str, state: _FlowLineState) -> None:
    top = _active_map_scope(state)
    if top is not None and top.reading_key:
        top.buf.append(ch)


def _step_quoted_char(ch: str, state: _FlowLineState) -> None:
    if state.escaped:
        state.escaped = False
        _append_key_char(ch, state)
        return
    if state.quote == '"' and ch == "\\":
        state.escaped = True
        return
    if ch == state.quote:
        state.quote = None
        return
    _append_key_char(ch, state)


def _step_flow_char(ch: str, state: _FlowLineState) -> None:
    if state.quote is not None:
        _step_quoted_char(ch, state)
        return
    if ch in ("'", '"'):
        state.quote = ch
        return
    if not _step_flow_delimiter(ch, state):
        _append_key_char(ch, state)


def _scan_flow_line(file_label: str, lineno: int, raw: str) -> list[AuditFinding]:
    cleaned = TEMPLATE_EXPR_RE.sub("", _strip_yaml_comment(raw))
    if "{" not in cleaned:
        return []
    state = _FlowLineState(file_label=file_label, lineno=lineno)
    for ch in cleaned:
        _step_flow_char(ch, state)
    return state.findings


def _detect_block_start(raw: str) -> int | None:
    match = KEY_INDENT_RE.match(raw)
    if not match or not BLOCK_SCALAR_RE.match(match.group("rest")):
        return None
    base = len(match.group("indent"))
    return base + 2 if match.group("dash") else base


def update_block_scalar(raw: str, block_indent: int | None) -> tuple[bool, int | None]:
    """Track YAML block scalars so embedded shell/text is skipped by YAML scanners."""
    stripped = raw.strip()
    if not stripped or stripped.startswith("#"):
        return True, block_indent
    indent = len(raw) - len(raw.lstrip(" "))
    if block_indent is not None and indent > block_indent:
        return True, block_indent
    return False, _detect_block_start(raw)


def check_inline_flow_duplicate_keys(file_label: str, lines: Sequence[str]) -> list[AuditFinding]:
    """Detect duplicate keys inside inline YAML flow mappings ({a: 1, a: 2})."""
    findings: list[AuditFinding] = []
    block_indent: int | None = None
    for lineno, raw in enumerate(lines, start=1):
        skip, block_indent = update_block_scalar(raw, block_indent)
        if not skip:
            findings.extend(_scan_flow_line(file_label, lineno, raw))
    return findings
