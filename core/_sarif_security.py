# SPDX-License-Identifier: MIT
# Copyright (C) 2026 Jesus Palencia <sinfallas@gmail.com> (Creado en Tecno Consultores)
"""Security, JSON integrity, SEC-PATH-01, SEC-06, OpenVEX, and R1 attestation helpers."""

from __future__ import annotations

import hashlib
import hmac
import json
import re
from collections.abc import Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Any
from urllib.parse import unquote

from core._sec06_redactor import redact_secrets as redact_secrets

WINDOWS_DRIVE_RE = re.compile(r"^[A-Za-z]:")
SHA256_HEX_RE = re.compile(r"^[0-9a-f]{64}$")
FORBIDDEN_SOURCE_KEYS: frozenset[str] = frozenset(
    {"snippet", "contextRegion", "contents", "rendered"}
)


class SarifValidationError(ValueError):
    """Raised when SARIF, OpenVEX, coverage, or attestation input fails validation."""


@dataclass(frozen=True)
class AttestationVerification:
    """Verified read-only result for pr_verdict_attestation.json (schema_version 1 / R1)."""

    schema_version: int
    verdict: str
    attestation_sha256: str
    short_sha: str
    manifest_sha256: str | None
    hmac_verified: bool


def _reject_duplicate_keys(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result: dict[str, Any] = {}
    for key, value in pairs:
        if key in result:
            raise SarifValidationError(f"Duplicate JSON key detected: '{key}'.")
        result[key] = value
    return result


def load_strict_json(raw_text: str) -> dict[str, Any]:
    """Parse JSON rejecting duplicate keys and non-object roots."""
    try:
        parsed: Any = json.loads(raw_text, object_pairs_hook=_reject_duplicate_keys)
    except json.JSONDecodeError as exc:
        raise SarifValidationError(f"Malformed JSON: {exc.msg} (line {exc.lineno}).") from exc
    if not isinstance(parsed, dict):
        raise SarifValidationError("SARIF root document must be a JSON object.")
    return parsed


def _assert_relative_uri_prefix(decoded: str, raw_uri: str) -> None:
    if decoded.startswith(("file://", "/", "\\")) or "\\" in decoded:
        raise SarifValidationError(f"Unsafe absolute or backslash artifact URI: '{raw_uri}'.")
    if WINDOWS_DRIVE_RE.match(decoded):
        raise SarifValidationError(f"Unsafe drive-qualified artifact URI: '{raw_uri}'.")


def _extract_safe_uri_parts(decoded: str, raw_uri: str) -> str:
    parts = [part for part in decoded.split("/") if part not in ("", ".")]
    if not parts or ".." in parts:
        raise SarifValidationError(f"Path traversal detected in artifact URI: '{raw_uri}'.")
    return "/".join(parts)


def sanitize_artifact_uri(uri: str) -> str:
    """Validate and normalize a SARIF artifact URI per SEC-PATH-01."""
    decoded = unquote(uri.strip())
    if not decoded or "\x00" in decoded:
        raise SarifValidationError("Invalid empty or NUL artifact URI.")
    _assert_relative_uri_prefix(decoded, uri)
    return _extract_safe_uri_parts(decoded, uri)


def _check_symlink_chain(candidate: Path, raw_path: str) -> None:
    for node in (candidate, *candidate.parents):
        if node.is_symlink():
            raise SarifValidationError(f"Symlink path forbidden: '{raw_path}'.")


def _assert_exists_if_needed(candidate: Path, raw_path: str, must_exist: bool) -> None:
    if must_exist and not candidate.is_file():
        raise SarifValidationError(f"Input file does not exist: '{raw_path}'.")


_SENSITIVE_SYSTEM_ROOTS = (
    Path("/etc"),
    Path("/proc"),
    Path("/sys"),
    Path("/root"),
    Path("/dev"),
    Path("/boot"),
    Path("/var/run"),
    Path("/private/etc"),
)


def _assert_not_sensitive_root(resolved: Path, raw_path: str) -> None:
    if any(resolved == root or resolved.is_relative_to(root) for root in _SENSITIVE_SYSTEM_ROOTS):
        raise SarifValidationError(f"SEC-PATH-01: Sensitive system path forbidden: '{raw_path}'.")


def _assert_contained_root(resolved: Path, root: Path, raw_path: str) -> None:
    if not resolved.is_relative_to(root.resolve(strict=False)):
        raise SarifValidationError(f"SEC-PATH-01: CLI path escapes workspace root: '{raw_path}'.")


def _assert_safe_target_location(candidate: Path, raw_path: str, base_dir: Path | None) -> None:
    resolved = candidate.resolve(strict=False)
    _assert_not_sensitive_root(resolved, raw_path)
    if base_dir is not None:
        _assert_contained_root(resolved, base_dir, raw_path)
    elif not candidate.is_absolute():
        _assert_contained_root(resolved, Path.cwd(), raw_path)


def validate_cli_path(raw_path: str, must_exist: bool, *, base_dir: Path | None = None) -> Path:
    """Validate CLI file paths against NUL bytes, traversal, symlinks, and system escapes."""
    if not raw_path or "\x00" in raw_path:
        raise SarifValidationError("Invalid empty or NUL CLI path.")
    candidate = Path(raw_path)
    if ".." in candidate.parts:
        raise SarifValidationError(f"Path traversal forbidden in CLI path: '{raw_path}'.")
    _check_symlink_chain(candidate, raw_path)
    _assert_safe_target_location(candidate, raw_path, base_dir)
    _assert_exists_if_needed(candidate, raw_path, must_exist)
    return candidate


def _assert_dict_no_source_keys(mapping: dict[str, Any]) -> None:
    for key, child in mapping.items():
        if key in FORBIDDEN_SOURCE_KEYS:
            raise SarifValidationError(
                f"SEC-06 violation: forbidden source-code field '{key}' in SARIF payload."
            )
        assert_no_forbidden_source_fields(child)


def assert_no_forbidden_source_fields(value: Any) -> None:
    """Fail closed if a SARIF payload embeds snippet/contextRegion/contents/rendered."""
    if isinstance(value, dict):
        _assert_dict_no_source_keys(value)
    elif isinstance(value, list):
        for item in value:
            assert_no_forbidden_source_fields(item)


def _extract_nonempty_str(raw: Any) -> str | None:
    if isinstance(raw, str):
        stripped = raw.strip()
        return stripped.upper() if stripped else None
    return None


def _collect_vex_aliases(vuln: dict[str, Any]) -> set[str]:
    aliases = vuln.get("aliases")
    if not isinstance(aliases, list):
        return set()
    found: set[str] = set()
    for alias in aliases:
        token = _extract_nonempty_str(alias)
        if token is not None:
            found.add(token)
    return found


def _collect_vex_ids(statement: dict[str, Any]) -> set[str]:
    vuln = statement.get("vulnerability")
    if not isinstance(vuln, dict):
        return set()
    ids = _collect_vex_aliases(vuln)
    for field in ("name", "id"):
        token = _extract_nonempty_str(vuln.get(field))
        if token is not None:
            ids.add(token)
    return ids


def load_openvex_not_affected(vex_path: Path) -> frozenset[str]:
    """Load OpenVEX .openvex.json returning upper-case IDs marked not_affected."""
    doc = load_strict_json(vex_path.read_text(encoding="utf-8"))
    statements = doc.get("statements")
    if not isinstance(statements, list):
        raise SarifValidationError("OpenVEX document must contain a 'statements' list.")
    ignored: set[str] = set()
    for stmt in statements:
        if not isinstance(stmt, dict):
            raise SarifValidationError("Each OpenVEX statement must be a JSON object.")
        if str(stmt.get("status", "")).strip().lower() == "not_affected":
            ignored.update(_collect_vex_ids(stmt))
    return frozenset(ignored)


def _is_sha256_hex(value: Any) -> bool:
    return isinstance(value, str) and bool(SHA256_HEX_RE.match(value))


def _validate_manifest_sha(raw_manifest: Any) -> str | None:
    if raw_manifest is None:
        return None
    if _is_sha256_hex(raw_manifest):
        return str(raw_manifest)
    raise SarifValidationError(
        "Invalid manifest_sha256: expected 64-hex lowercase SHA-256 or null (R1)."
    )


def _extract_valid_hmac(doc: dict[str, Any]) -> str | None:
    raw_hmac = doc.get("hmac_sha256")
    if raw_hmac is None:
        return None
    if not _is_sha256_hex(raw_hmac):
        raise SarifValidationError("Invalid hmac_sha256 format in attestation.")
    return str(raw_hmac)


def _verify_optional_hmac(doc: dict[str, Any], canonical_core: str, hmac_key: str | None) -> bool:
    raw_hmac = _extract_valid_hmac(doc)
    if not hmac_key:
        return False
    if raw_hmac is None:
        raise SarifValidationError("Missing hmac_sha256 when attestation key is configured.")
    expected = hmac.new(hmac_key.encode(), canonical_core.encode(), hashlib.sha256).hexdigest()
    if not hmac.compare_digest(raw_hmac, expected):
        raise SarifValidationError("Attestation hmac_sha256 verification failed.")
    return True


def _canonicalize_attestation_core(doc: dict[str, Any]) -> str:
    excluded = {"attestation_sha256", "hmac_sha256"}
    core_payload = {k: v for k, v in doc.items() if k not in excluded}
    return json.dumps(core_payload, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def _validate_attestation_schema(doc: dict[str, Any]) -> tuple[str | None, str]:
    version = doc.get("schema_version")
    if type(version) is not int or version != 1:
        raise SarifValidationError("Unsupported attestation schema_version; expected integer 1.")
    manifest_sha = _validate_manifest_sha(doc.get("manifest_sha256"))
    claimed = doc.get("attestation_sha256")
    if not _is_sha256_hex(claimed):
        raise SarifValidationError("Missing or invalid 64-hex attestation_sha256.")
    return manifest_sha, str(claimed)


def verify_pr_verdict_attestation(
    path: Path, hmac_key: str | None = None
) -> AttestationVerification:
    """Verify pr_verdict_attestation.json read-only (schema_version 1, R1 manifest_sha256)."""
    doc = load_strict_json(path.read_text(encoding="utf-8"))
    manifest_sha, claimed = _validate_attestation_schema(doc)
    canonical_core = _canonicalize_attestation_core(doc)
    computed = hashlib.sha256(canonical_core.encode()).hexdigest()
    if not hmac.compare_digest(claimed, computed):
        raise SarifValidationError("Attestation canonical SHA-256 mismatch.")
    hmac_ok = _verify_optional_hmac(doc, canonical_core, hmac_key)
    return AttestationVerification(
        schema_version=1,
        verdict=str(doc.get("verdict") or "UNKNOWN"),
        attestation_sha256=claimed,
        short_sha=claimed[:12],
        manifest_sha256=manifest_sha,
        hmac_verified=hmac_ok,
    )


def compute_fallback_attestation_sha(paths: Sequence[Path]) -> str:
    """Compute a read-only deterministic SHA-256 over artifact files when scripts are absent."""
    if not paths:
        raise SarifValidationError("At least one artifact path is required for fallback SHA.")
    records: list[tuple[str, str]] = []
    for raw in paths:
        checked = validate_cli_path(str(raw), must_exist=True)
        file_sha = hashlib.sha256(checked.read_bytes()).hexdigest()
        records.append((checked.name, file_sha))
    records.sort()
    payload = json.dumps(records, separators=(",", ":"), ensure_ascii=False)
    return hashlib.sha256(payload.encode()).hexdigest()
