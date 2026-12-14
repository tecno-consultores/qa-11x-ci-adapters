# SPDX-License-Identifier: MIT
# Copyright (C) 2026 Jesus Palencia <sinfallas@gmail.com> (Creado en Tecno Consultores)
"""QA-DOCKER-LOOP-01 Compose and container hardening static auditor."""

from __future__ import annotations

import re
from collections.abc import Sequence
from dataclasses import dataclass, field

from core._yaml_flow import AuditFinding

DOCKER_SOCK_RE = re.compile(r"/var/run/docker\.sock")
IPC_HOST_RE = re.compile(r"""^\s*ipc\s*:\s*["']?host["']?\b""")
SERVICE_KEY_RE = re.compile(r"^  (?P<name>[A-Za-z0-9_.-]+)\s*:")
RESTART_NO_RE = re.compile(r"""^\s*restart\s*:\s*["']?no["']?\s*(?:#.*)?$""")
MEM_LIMIT_RE = re.compile(r"^\s*(?:mem_limit|memory)\s*:")
CPUS_LIMIT_RE = re.compile(r"^\s*cpus\s*:")
PIDS_LIMIT_RE = re.compile(r"^\s*pids_limit\s*:")


@dataclass
class _ServiceState:
    name: str
    line: int
    restart_no: bool = False
    has_mem: bool = False
    has_cpus: bool = False
    has_pids: bool = False


@dataclass
class _ComposeScanState:
    file_label: str
    findings: list[AuditFinding] = field(default_factory=list)
    in_services: bool = False
    current: _ServiceState | None = None


def _missing_service_controls(svc: _ServiceState) -> list[str]:
    missing: list[str] = []
    if not svc.restart_no:
        missing.append('restart: "no"')
    if not svc.has_mem or not svc.has_cpus or not svc.has_pids:
        missing.append("mem_limit/cpus/pids_limit")
    return missing


def _flush_service(state: _ComposeScanState) -> None:
    if state.current is None:
        return
    missing = _missing_service_controls(state.current)
    if missing:
        state.findings.append(
            AuditFinding(
                state.file_label,
                state.current.line,
                "QA-DOCKER-LOOP-01",
                f"Service '{state.current.name}' missing required hardening: {', '.join(missing)}.",
            )
        )
    state.current = None


def _update_service_flags(raw: str, svc: _ServiceState) -> None:
    if RESTART_NO_RE.match(raw):
        svc.restart_no = True
    if MEM_LIMIT_RE.match(raw):
        svc.has_mem = True
    if CPUS_LIMIT_RE.match(raw):
        svc.has_cpus = True
    if PIDS_LIMIT_RE.match(raw):
        svc.has_pids = True


def _step_compose_line(lineno: int, raw: str, state: _ComposeScanState) -> None:
    if not raw.startswith(" "):
        _flush_service(state)
        state.in_services = raw.strip() == "services:"
        return
    if not state.in_services:
        return
    svc_match = SERVICE_KEY_RE.match(raw)
    if svc_match:
        _flush_service(state)
        state.current = _ServiceState(name=svc_match.group("name"), line=lineno)
    elif state.current is not None:
        _update_service_flags(raw, state.current)


def _audit_compose_services(file_label: str, lines: Sequence[str]) -> list[AuditFinding]:
    state = _ComposeScanState(file_label=file_label)
    for lineno, raw in enumerate(lines, start=1):
        stripped = raw.strip()
        if stripped and not stripped.startswith("#"):
            _step_compose_line(lineno, raw, state)
    _flush_service(state)
    return state.findings


def _check_docker_line_hazards(file_label: str, lines: Sequence[str]) -> list[AuditFinding]:
    findings: list[AuditFinding] = []
    for lineno, raw in enumerate(lines, start=1):
        if raw.lstrip().startswith("#"):
            continue
        if DOCKER_SOCK_RE.search(raw):
            findings.append(
                AuditFinding(
                    file_label,
                    lineno,
                    "QA-DOCKER-LOOP-01",
                    "Forbidden /var/run/docker.sock mount detected.",
                )
            )
        if IPC_HOST_RE.match(raw):
            findings.append(
                AuditFinding(
                    file_label,
                    lineno,
                    "QA-DOCKER-LOOP-01",
                    "Forbidden ipc: host detected; use bounded shm_size instead.",
                )
            )
    return findings


def check_docker_hardening(file_label: str, lines: Sequence[str]) -> list[AuditFinding]:
    """Enforce QA-DOCKER-LOOP-01: restart 'no', resource limits, and zero docker.sock/ipc:host."""
    findings = _check_docker_line_hazards(file_label, lines)
    if any(raw.strip() == "services:" and not raw.startswith(" ") for raw in lines):
        findings.extend(_audit_compose_services(file_label, lines))
    return findings
