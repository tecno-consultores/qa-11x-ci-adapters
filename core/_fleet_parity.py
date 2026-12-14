# SPDX-License-Identifier: MIT
# Copyright (C) 2026 Jesus Palencia <sinfallas@gmail.com> (Creado en Tecno Consultores)
"""Offline fleet.lock.json (schema_version 1.0) digest parity auditor."""

from __future__ import annotations

import re
from collections.abc import Sequence
from pathlib import Path
from typing import Any

from core._sarif_security import SarifValidationError, load_strict_json, validate_cli_path
from core._yaml_flow import AuditFinding

FLEET_LOCK_SCHEMA_VERSION = "1.0"
DIGEST_RE = re.compile(r"^sha256:[0-9a-f]{64}$")
SINFALLAS_REF_RE = re.compile(
    r"(?P<repo>sinfallas/[a-z0-9._-]+)"
    r"(?::(?P<tag>[A-Za-z0-9_.-]+))?"
    r"@(?P<digest>sha256:[0-9a-f]{64})"
)


def _extract_entry_fields(entry: Any) -> tuple[str, str, str]:
    if not isinstance(entry, dict):
        raise SarifValidationError("Each fleet.lock.json image entry must be a JSON object.")
    repo, tag, digest = entry.get("repo"), entry.get("tag"), entry.get("digest")
    if not all(isinstance(v, str) and v for v in (repo, tag, digest)):
        raise SarifValidationError("fleet.lock.json entry missing repo, tag, or digest.")
    return str(repo), str(tag), str(digest)


def _register_lock_entry(entry: Any, digests: dict[str, str]) -> None:
    repo, tag, digest = _extract_entry_fields(entry)
    if not DIGEST_RE.match(digest):
        raise SarifValidationError(f"Invalid digest '{digest}' for '{repo}:{tag}'.")
    digests[f"{repo}:{tag}"] = digest
    if tag == "latest":
        digests[repo] = digest


def load_fleet_lock(lock_path: Path) -> dict[str, str]:
    """Load fleet.lock.json (schema_version 1.0) offline into a repo[:tag] -> digest map."""
    checked = validate_cli_path(str(lock_path), must_exist=True)
    doc = load_strict_json(checked.read_text(encoding="utf-8"))
    if doc.get("schema_version") != FLEET_LOCK_SCHEMA_VERSION:
        raise SarifValidationError(
            f"Unsupported fleet.lock.json schema_version '{doc.get('schema_version')}'."
        )
    images = doc.get("images")
    if not isinstance(images, list) or not images:
        raise SarifValidationError("fleet.lock.json must contain a non-empty 'images' list.")
    digests: dict[str, str] = {}
    for entry in images:
        _register_lock_entry(entry, digests)
    return digests


def _check_match_against_lock(
    label: str, lineno: int, match: re.Match[str], lock_digests: dict[str, str]
) -> AuditFinding | None:
    repo, tag, digest = match.group("repo"), match.group("tag"), match.group("digest")
    key = f"{repo}:{tag}" if tag else repo
    expected = lock_digests.get(key)
    if expected is None:
        return AuditFinding(
            label,
            lineno,
            "ADAPTER-FLEET-DRIFT",
            f"Image '{key}' not found in fleet.lock.json.",
        )
    if digest != expected:
        return AuditFinding(
            label,
            lineno,
            "ADAPTER-FLEET-DRIFT",
            f"Digest drift for '{key}': expected {expected}, found {digest}.",
        )
    return None


def _audit_parity_line(
    label: str, lineno: int, raw: str, lock_digests: dict[str, str]
) -> list[AuditFinding]:
    if raw.lstrip().startswith("#"):
        return []
    hits: list[AuditFinding] = []
    for match in SINFALLAS_REF_RE.finditer(raw):
        hit = _check_match_against_lock(label, lineno, match, lock_digests)
        if hit is not None:
            hits.append(hit)
    return hits


def _audit_single_file_parity(
    path: Path, root: Path, lock_digests: dict[str, str]
) -> list[AuditFinding]:
    label = str(path.relative_to(root)) if path.is_relative_to(root) else str(path)
    findings: list[AuditFinding] = []
    for lineno, raw in enumerate(path.read_text(encoding="utf-8").splitlines(), start=1):
        findings.extend(_audit_parity_line(label, lineno, raw, lock_digests))
    return findings


def check_fleet_lock_parity(
    root: Path, lock_path: Path, files: Sequence[Path]
) -> list[AuditFinding]:
    """Verify all pinned sinfallas/*@sha256: references match fleet.lock.json offline."""
    lock_digests = load_fleet_lock(lock_path)
    findings: list[AuditFinding] = []
    for path in files:
        if path.is_file() and not path.is_symlink():
            findings.extend(_audit_single_file_parity(path, root, lock_digests))
    return findings
