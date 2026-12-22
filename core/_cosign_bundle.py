# SPDX-License-Identifier: MIT
# Copyright (C) 2026 Jesus Palencia <sinfallas@gmail.com> (Creado en Tecno Consultores)
"""Pure-stdlib offline detached .cosign.bundle sidecar validator & header encoder (C-02)."""

from __future__ import annotations

import base64
import binascii
import hashlib
import hmac
import json
import os
import shutil
import subprocess  # nosec B404
import tempfile
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from core._sarif_security import SarifValidationError, load_strict_json, validate_cli_path

COSIGN_BUNDLE_REL = ".agents/artifacts/pr_verdict_attestation.json.cosign.bundle"
COSIGN_HEADER_NAME = "X-QA11X-Cosign-Bundle"
MAX_COSIGN_BUNDLE_BYTES = 65_536

_HASH_SPECS: dict[str, tuple[str, Callable[[bytes], Any], int]] = {
    "SHA2_256": ("SHA2_256", hashlib.sha256, 32),
    "SHA256": ("SHA2_256", hashlib.sha256, 32),
    "SHA2_384": ("SHA2_384", hashlib.sha384, 48),
    "SHA384": ("SHA2_384", hashlib.sha384, 48),
    "SHA2_512": ("SHA2_512", hashlib.sha512, 64),
    "SHA512": ("SHA2_512", hashlib.sha512, 64),
}


@dataclass(frozen=True)
class CosignBundleVerification:
    """Verified read-only detached .cosign.bundle sidecar metadata (I1 / C-02)."""

    cosign_bundle_present: bool
    bundle_path: str
    envelope_type: str
    algorithm: str
    bundle_sha256: str
    short_sha: str
    header_b64: str

    def to_metadata_dict(self) -> dict[str, Any]:
        """Serialize compact ANSI-free deterministic sidecar metadata."""
        return {
            "algorithm": self.algorithm,
            "bundle_path": self.bundle_path,
            "bundle_sha256": self.bundle_sha256,
            "cosign_bundle_present": self.cosign_bundle_present,
            "envelope_type": self.envelope_type,
            "short_sha": self.short_sha,
        }


def _require_nonempty_str(raw: Any, label: str) -> str:
    if not isinstance(raw, str):
        raise SarifValidationError(f"Missing string field '{label}' in Cosign bundle.")
    stripped = raw.strip()
    if not stripped:
        raise SarifValidationError(f"Empty field '{label}' in Cosign bundle.")
    return stripped


def _decode_b64_nonempty(raw: Any, label: str) -> bytes:
    token = _require_nonempty_str(raw, label)
    try:
        return base64.b64decode(token, validate=True)
    except (binascii.Error, ValueError) as exc:
        raise SarifValidationError(f"Invalid base64 in Cosign field '{label}': {exc}") from exc


def _extract_hash_spec(raw_alg: Any) -> tuple[str, Callable[[bytes], Any], int]:
    alg_token = _require_nonempty_str(raw_alg, "messageDigest.algorithm").upper()
    spec = _HASH_SPECS.get(alg_token)
    if spec is None:
        raise SarifValidationError(f"Unsupported Cosign digest algorithm '{alg_token}'.")
    return spec


def _verify_artifact_digest(
    artifact_path: Path, hasher_fn: Callable[[bytes], Any], expected: bytes
) -> None:
    safe_artifact = validate_cli_path(str(artifact_path), must_exist=True)
    actual = hasher_fn(safe_artifact.read_bytes()).digest()
    if not hmac.compare_digest(actual, expected):
        raise SarifValidationError("Cosign bundle messageDigest does not match target artifact.")


def _validate_message_digest(digest_block: Any, artifact_path: Path | None) -> str:
    if not isinstance(digest_block, dict):
        raise SarifValidationError("Cosign bundle missing messageSignature.messageDigest.")
    norm_alg, hasher_fn, expected_len = _extract_hash_spec(digest_block.get("algorithm"))
    expected = _decode_b64_nonempty(digest_block.get("digest"), "messageDigest.digest")
    if len(expected) != expected_len:
        raise SarifValidationError(
            f"Cosign messageDigest length {len(expected)} != {expected_len} for {norm_alg}."
        )
    if artifact_path is not None:
        _verify_artifact_digest(artifact_path, hasher_fn, expected)
    return norm_alg


def _validate_message_signature(
    msg_sig: dict[str, Any], artifact_path: Path | None
) -> tuple[str, str]:
    _decode_b64_nonempty(msg_sig.get("signature"), "messageSignature.signature")
    norm_alg = _validate_message_digest(msg_sig.get("messageDigest"), artifact_path)
    return "messageSignature", norm_alg


def _validate_dsse_sig_entry(entry: Any) -> None:
    if not isinstance(entry, dict):
        raise SarifValidationError("Each dsseEnvelope.signatures entry must be a JSON object.")
    _decode_b64_nonempty(entry.get("sig"), "dsseEnvelope.signatures[].sig")


def _validate_dsse_signatures(signatures: Any) -> None:
    if not isinstance(signatures, list) or not signatures:
        raise SarifValidationError("Cosign dsseEnvelope must contain non-empty 'signatures'.")
    for entry in signatures:
        _validate_dsse_sig_entry(entry)


def _verify_dsse_artifact_match(payload_bytes: bytes, artifact_path: Path) -> None:
    safe_artifact = validate_cli_path(str(artifact_path), must_exist=True)
    try:
        parsed_payload = load_strict_json(payload_bytes.decode("utf-8"))
    except UnicodeDecodeError as exc:
        raise SarifValidationError(f"Invalid UTF-8 in DSSE payload: {exc}") from exc
    artifact_doc = load_strict_json(safe_artifact.read_text(encoding="utf-8"))
    if parsed_payload != artifact_doc:
        raise SarifValidationError("Cosign DSSE payload does not match target artifact JSON.")


def _validate_dsse_envelope(dsse: dict[str, Any], artifact_path: Path | None) -> tuple[str, str]:
    _require_nonempty_str(dsse.get("payloadType"), "dsseEnvelope.payloadType")
    payload_bytes = _decode_b64_nonempty(dsse.get("payload"), "dsseEnvelope.payload")
    _validate_dsse_signatures(dsse.get("signatures"))
    if artifact_path is not None:
        _verify_dsse_artifact_match(payload_bytes, artifact_path)
    return "dsseEnvelope", "DSSE"


def _validate_cosign_envelope(doc: dict[str, Any], artifact_path: Path | None) -> tuple[str, str]:
    msg_sig = doc.get("messageSignature")
    dsse = doc.get("dsseEnvelope")
    if isinstance(msg_sig, dict):
        if isinstance(dsse, dict):
            raise SarifValidationError(
                "Cosign bundle cannot contain both messageSignature and dsseEnvelope."
            )
        return _validate_message_signature(msg_sig, artifact_path)
    if isinstance(dsse, dict):
        return _validate_dsse_envelope(dsse, artifact_path)
    raise SarifValidationError("Cosign bundle must contain messageSignature or dsseEnvelope.")


def _assert_no_private_key(raw_text: str) -> None:
    if "PRIVATE KEY" in raw_text.upper():
        raise SarifValidationError(
            "SEC-06 violation: private key material forbidden in Cosign bundle."
        )


def _read_bundle_text(safe_bundle: Path) -> str:
    raw_bytes = safe_bundle.read_bytes()
    if not raw_bytes or len(raw_bytes) > MAX_COSIGN_BUNDLE_BYTES:
        raise SarifValidationError(
            f"Cosign bundle is empty or exceeds {MAX_COSIGN_BUNDLE_BYTES} bytes."
        )
    try:
        raw_text = raw_bytes.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise SarifValidationError(f"Invalid UTF-8 in Cosign bundle: {exc}") from exc
    _assert_no_private_key(raw_text)
    return raw_text


def _encode_canonical_bundle(doc: dict[str, Any]) -> tuple[str, str]:
    canonical = json.dumps(doc, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    canonical_bytes = canonical.encode("utf-8")
    header_b64 = base64.b64encode(canonical_bytes).decode("ascii")
    if len(header_b64) > MAX_COSIGN_BUNDLE_BYTES:
        raise SarifValidationError(
            f"Encoded {COSIGN_HEADER_NAME} header exceeds {MAX_COSIGN_BUNDLE_BYTES} bytes."
        )
    return hashlib.sha256(canonical_bytes).hexdigest(), header_b64


def verify_cosign_bundle_sidecar(
    bundle_path: Path, artifact_path: Path | None = None
) -> CosignBundleVerification:
    """Validate detached .cosign.bundle sidecar read-only and encode Hub header (C-02)."""
    safe_bundle = validate_cli_path(str(bundle_path), must_exist=True)
    raw_text = _read_bundle_text(safe_bundle)
    doc = load_strict_json(raw_text)
    envelope_type, algorithm = _validate_cosign_envelope(doc, artifact_path)
    bundle_sha, header_b64 = _encode_canonical_bundle(doc)
    return CosignBundleVerification(
        cosign_bundle_present=True,
        bundle_path=str(bundle_path),
        envelope_type=envelope_type,
        algorithm=algorithm,
        bundle_sha256=bundle_sha,
        short_sha=bundle_sha[:12],
        header_b64=header_b64,
    )


def build_cosign_hub_headers(
    bundle_path: Path, artifact_path: Path | None = None
) -> dict[str, str]:
    """Return validated X-QA11X-Cosign-Bundle HTTP header mapping for Hub ingestion."""
    verified = verify_cosign_bundle_sidecar(bundle_path, artifact_path=artifact_path)
    return {COSIGN_HEADER_NAME: verified.header_b64}


def format_cosign_bundle_status(verified: CosignBundleVerification | None) -> dict[str, Any]:
    """Return deterministic cosign_bundle_present metadata for present or absent sidecars."""
    if verified is not None:
        return verified.to_metadata_dict()
    return {
        "algorithm": "",
        "bundle_path": "",
        "bundle_sha256": "",
        "cosign_bundle_present": False,
        "envelope_type": "",
        "short_sha": "",
    }


def _seal_attestation_hmac(att_path: Path, hmac_key: str) -> None:
    doc = load_strict_json(att_path.read_text(encoding="utf-8"))
    excluded = {"attestation_sha256", "attestation_hmac_sha256"}
    core = {k: v for k, v in doc.items() if k not in excluded}
    canon = json.dumps(core, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode(
        "utf-8"
    )
    doc["attestation_sha256"] = hashlib.sha256(canon).hexdigest()
    doc["attestation_hmac_sha256"] = hmac.new(
        hmac_key.encode("utf-8"), canon, hashlib.sha256
    ).hexdigest()
    att_path.write_text(json.dumps(doc, indent=2) + "\n", encoding="utf-8")


def _invoke_cosign_sign(att_path: Path, bundle_out: Path, key_path: Path) -> None:
    cosign_bin = shutil.which("cosign")
    if cosign_bin is None:
        raise SarifValidationError("Cosign binary unavailable for trusted attestation signing.")
    env = {
        "PATH": os.environ.get("PATH", ""),
        "HOME": os.environ.get("HOME") or tempfile.gettempdir(),
    }
    if "COSIGN_PASSWORD" in os.environ:
        env["COSIGN_PASSWORD"] = os.environ["COSIGN_PASSWORD"]
    cmd = [
        cosign_bin,
        "sign-blob",
        "--yes",
        "--key",
        str(key_path),
        "--bundle",
        str(bundle_out),
        str(att_path),
    ]
    proc = subprocess.run(cmd, env=env, capture_output=True, text=True, check=False)  # noqa: S603  # nosec B603
    if proc.returncode != 0:
        raise SarifValidationError(f"Trusted cosign sign-blob failed (rc={proc.returncode}).")


def sign_attestation_trusted(
    att_path: Path,
    *,
    key_path: Path | None = None,
    hmac_key: str = "",
) -> Path | None:
    """Seal R1 attestation HMAC and/or sign detached .cosign.bundle from trusted adapter code."""
    safe_att = validate_cli_path(str(att_path), must_exist=True)
    if hmac_key:
        _seal_attestation_hmac(safe_att, hmac_key)
    if key_path is None:
        return None
    safe_key = validate_cli_path(str(key_path), must_exist=True)
    bundle_out = validate_cli_path(f"{safe_att}.cosign.bundle", must_exist=False)
    _invoke_cosign_sign(safe_att, bundle_out, safe_key)
    verify_cosign_bundle_sidecar(bundle_out, artifact_path=safe_att)
    return bundle_out
