# SPDX-License-Identifier: MIT
# Copyright (C) 2026 Jesus Palencia <sinfallas@gmail.com> (Creado en Tecno Consultores)
"""zizmor-inspired static CI security rules (SEC-CI-* and QA-CI-ESCAPE-01)."""

from __future__ import annotations

import re
from collections.abc import Sequence
from dataclasses import dataclass, field

from core._yaml_flow import BLOCK_SCALAR_RE, SCRIPT_KEY_RE, AuditFinding, update_block_scalar

USES_RE = re.compile(r"""^\s*(?:-\s*)?uses\s*:\s*["']?(?P<ref>[^\s"'#]+)["']?""")
SHA40_PIN_RE = re.compile(r"@[0-9a-f]{40}$")
DOCKER_PIN_RE = re.compile(r"^docker://.+@sha256:[0-9a-f]{64}$")
PR_TARGET_KEY_RE = re.compile(r"^\s*(?:-\s*)?pull_request_target\s*(?::|$)")
PR_TARGET_ON_RE = re.compile(r"^\s*on\s*:.*\bpull_request_target\b")
CHECKOUT_USES_RE = re.compile(r"""^\s*(?:-\s*)?uses\s*:\s*["']?[^/\s"']+/checkout@""")
AZURE_CHECKOUT_RE = re.compile(r"^\s*-\s*checkout\s*:")
PERSIST_FALSE_RE = re.compile(
    r"^\s*(?:persist-credentials|persistCredentials)\s*:\s*false\b", re.IGNORECASE
)
DOUBLE_DOLLAR_RE = re.compile(r"(?<!\\)\$\$")


def _is_valid_action_ref(ref: str) -> bool:
    if ref.startswith("./"):
        return True
    if ref.startswith("docker://"):
        return bool(DOCKER_PIN_RE.match(ref))
    return bool(SHA40_PIN_RE.search(ref))


def check_action_ref_pinning(file_label: str, lines: Sequence[str]) -> list[AuditFinding]:
    """Enforce SEC-CI-ACTION-REF: pin remote uses: actions to a full 40-hex commit SHA."""
    findings: list[AuditFinding] = []
    block_indent: int | None = None
    for lineno, raw in enumerate(lines, start=1):
        skip, block_indent = update_block_scalar(raw, block_indent)
        match = None if skip else USES_RE.match(raw)
        if match and not _is_valid_action_ref(match.group("ref")):
            ref = match.group("ref")
            findings.append(
                AuditFinding(
                    file_label,
                    lineno,
                    "SEC-CI-ACTION-REF",
                    f"Action '{ref}' must be pinned to a full 40-hex commit SHA.",
                )
            )
    return findings


def check_pull_request_target(file_label: str, lines: Sequence[str]) -> list[AuditFinding]:
    """Enforce SEC-CI-PR-TARGET-01: forbid pull_request_target triggers in CI workflows."""
    findings: list[AuditFinding] = []
    block_indent: int | None = None
    for lineno, raw in enumerate(lines, start=1):
        skip, block_indent = update_block_scalar(raw, block_indent)
        if not skip and (PR_TARGET_KEY_RE.match(raw) or PR_TARGET_ON_RE.match(raw)):
            findings.append(
                AuditFinding(
                    file_label,
                    lineno,
                    "SEC-CI-PR-TARGET-01",
                    "Untrusted pull_request_target trigger forbidden in Verification-Only CI.",
                )
            )
    return findings


@dataclass
class _CheckoutTrack:
    line: int
    indent: int
    has_persist_false: bool = False


@dataclass
class _CheckoutScanState:
    file_label: str
    findings: list[AuditFinding] = field(default_factory=list)
    tracker: _CheckoutTrack | None = None


def _flush_checkout(state: _CheckoutScanState) -> None:
    if state.tracker is not None and not state.tracker.has_persist_false:
        state.findings.append(
            AuditFinding(
                state.file_label,
                state.tracker.line,
                "SEC-CI-ARTIPACKED-01",
                "Checkout step missing persist-credentials: false / persistCredentials: false.",
            )
        )
    state.tracker = None


def _checkout_step_ended(raw: str, tracker: _CheckoutTrack) -> bool:
    indent = len(raw) - len(raw.lstrip(" "))
    if indent < tracker.indent:
        return True
    return indent == tracker.indent and raw.lstrip().startswith("- ")


def _is_checkout_header(raw: str) -> bool:
    return bool(CHECKOUT_USES_RE.match(raw) or AZURE_CHECKOUT_RE.match(raw))


def _maybe_close_checkout(raw: str, state: _CheckoutScanState) -> None:
    if state.tracker is not None and _checkout_step_ended(raw, state.tracker):
        _flush_checkout(state)


def _step_checkout_line(lineno: int, raw: str, state: _CheckoutScanState) -> None:
    _maybe_close_checkout(raw, state)
    if _is_checkout_header(raw):
        _flush_checkout(state)
        state.tracker = _CheckoutTrack(line=lineno, indent=len(raw) - len(raw.lstrip(" ")))
    elif state.tracker is not None and PERSIST_FALSE_RE.match(raw):
        state.tracker.has_persist_false = True


def check_checkout_persist_credentials(file_label: str, lines: Sequence[str]) -> list[AuditFinding]:
    """Enforce SEC-CI-ARTIPACKED-01: every checkout step must disable credential persistence."""
    state = _CheckoutScanState(file_label=file_label)
    block_indent: int | None = None
    for lineno, raw in enumerate(lines, start=1):
        skip, block_indent = update_block_scalar(raw, block_indent)
        if not skip:
            _step_checkout_line(lineno, raw, state)
    _flush_checkout(state)
    return state.findings


def _in_script_scope(raw: str, script_indent: int | None) -> bool:
    if script_indent is None:
        return False
    indent = len(raw) - len(raw.lstrip(" "))
    if indent > script_indent:
        return True
    return indent == script_indent and raw.lstrip().startswith("- ")


def _check_double_dollar(file_label: str, lineno: int, text: str) -> AuditFinding | None:
    if text.lstrip().startswith("#") or not DOUBLE_DOLLAR_RE.search(text):
        return None
    return AuditFinding(
        file_label,
        lineno,
        "QA-CI-ESCAPE-01",
        "Unsafe '$$' shell expansion detected in CI script block.",
    )


def _start_escape_block(
    file_label: str, lineno: int, raw: str
) -> tuple[int | None, AuditFinding | None]:
    match = SCRIPT_KEY_RE.match(raw)
    if not match:
        return None, None
    rest = match.group("rest").strip()
    if not rest or BLOCK_SCALAR_RE.match(rest):
        key_indent = len(match.group("indent")) + (2 if match.group("dash") else 0)
        return key_indent, None
    return None, _check_double_dollar(file_label, lineno, rest)


def check_ci_shell_escape(file_label: str, lines: Sequence[str]) -> list[AuditFinding]:
    """Enforce QA-CI-ESCAPE-01: flag unintended $$ shell expansion inside CI script blocks."""
    findings: list[AuditFinding] = []
    script_indent: int | None = None
    for lineno, raw in enumerate(lines, start=1):
        if not raw.strip():
            continue
        if _in_script_scope(raw, script_indent):
            hit = _check_double_dollar(file_label, lineno, raw)
        else:
            script_indent, hit = _start_escape_block(file_label, lineno, raw)
        if hit is not None:
            findings.append(hit)
    return findings
