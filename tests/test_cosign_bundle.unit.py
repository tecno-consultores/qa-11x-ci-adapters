# SPDX-License-Identifier: MIT
# Copyright (C) 2026 Jesus Palencia <sinfallas@gmail.com> (Creado en Tecno Consultores)
"""Unit and boundary tests for detached .cosign.bundle sidecar propagation (C-02 / REQ-002)."""

from __future__ import annotations

import base64
import hashlib
import json
from pathlib import Path
from typing import Any

import pytest

from core.sarif_to_ci import (
    COSIGN_BUNDLE_REL,
    COSIGN_HEADER_NAME,
    MAX_COSIGN_BUNDLE_BYTES,
    SarifValidationError,
    build_cosign_hub_headers,
    format_cosign_bundle_status,
    main,
    verify_cosign_bundle_sidecar,
)

_HASHERS = {
    "SHA2_256": hashlib.sha256,
    "SHA256": hashlib.sha256,
    "SHA2_384": hashlib.sha384,
    "SHA384": hashlib.sha384,
    "SHA2_512": hashlib.sha512,
    "SHA512": hashlib.sha512,
}


def _make_msg_sig_bundle(payload_bytes: bytes, algorithm: str = "SHA2_256") -> dict[str, Any]:
    digest = _HASHERS[algorithm](payload_bytes).digest()
    return {
        "mediaType": "application/vnd.dev.sigstore.bundle.v0.3+json",
        "messageSignature": {
            "messageDigest": {
                "algorithm": algorithm,
                "digest": base64.b64encode(digest).decode("ascii"),
            },
            "signature": base64.b64encode(b"FAKE_TEST_ONLY_COSIGN_SIG").decode("ascii"),
        },
    }


def _make_dsse_bundle(payload_doc: dict[str, Any]) -> dict[str, Any]:
    raw_payload = json.dumps(payload_doc, separators=(",", ":")).encode("utf-8")
    return {
        "mediaType": "application/vnd.dev.sigstore.bundle.v0.3+json",
        "dsseEnvelope": {
            "payloadType": "application/vnd.in-toto+json",
            "payload": base64.b64encode(raw_payload).decode("ascii"),
            "signatures": [{"sig": base64.b64encode(b"FAKE_TEST_ONLY_DSSE_SIG").decode("ascii")}],
        },
    }


@pytest.mark.parametrize(
    ("algorithm", "expected_norm"),
    [
        ("SHA2_256", "SHA2_256"),
        ("SHA256", "SHA2_256"),
        ("SHA2_384", "SHA2_384"),
        ("SHA384", "SHA2_384"),
        ("SHA2_512", "SHA2_512"),
        ("SHA512", "SHA2_512"),
    ],
)
def test_c02_verify_message_signature_bundles_and_hub_headers(
    tmp_path: Path, algorithm: str, expected_norm: str
) -> None:
    """REQ-002 / REQ-003 (C-02): Verifies SHA-256/384/512 messageSignature & Hub headers."""
    assert COSIGN_BUNDLE_REL == ".agents/artifacts/pr_verdict_attestation.json.cosign.bundle"
    assert COSIGN_HEADER_NAME == "X-QA11X-Cosign-Bundle"
    assert MAX_COSIGN_BUNDLE_BYTES == 65_536

    att_file = tmp_path / "pr_verdict_attestation.json"
    att_bytes = b'{"schema_version":1,"verdict":"APTO PARA MERGE"}\n'
    att_file.write_bytes(att_bytes)

    bundle_doc = _make_msg_sig_bundle(att_bytes, algorithm=algorithm)
    bundle_file = tmp_path / "pr_verdict_attestation.json.cosign.bundle"
    bundle_file.write_text(json.dumps(bundle_doc, indent=2), encoding="utf-8")

    verified = verify_cosign_bundle_sidecar(bundle_file, artifact_path=att_file)
    standalone = verify_cosign_bundle_sidecar(bundle_file)
    assert verified == standalone
    assert verified.cosign_bundle_present is True
    assert verified.envelope_type == "messageSignature"
    assert verified.algorithm == expected_norm
    assert len(verified.bundle_sha256) == 64
    assert verified.short_sha == verified.bundle_sha256[:12]

    canon = json.dumps(bundle_doc, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    canonical = canon.encode("utf-8")
    assert verified.bundle_sha256 == hashlib.sha256(canonical).hexdigest()
    assert base64.b64decode(verified.header_b64) == canonical

    headers = build_cosign_hub_headers(bundle_file, artifact_path=att_file)
    assert headers == {"X-QA11X-Cosign-Bundle": verified.header_b64}
    assert format_cosign_bundle_status(verified) == {
        "algorithm": expected_norm,
        "bundle_path": str(bundle_file),
        "bundle_sha256": verified.bundle_sha256,
        "cosign_bundle_present": True,
        "envelope_type": "messageSignature",
        "short_sha": verified.short_sha,
    }
    assert format_cosign_bundle_status(None) == {
        "algorithm": "",
        "bundle_path": "",
        "bundle_sha256": "",
        "cosign_bundle_present": False,
        "envelope_type": "",
        "short_sha": "",
    }


def test_c02_verify_dsse_envelope_standalone_and_bound(tmp_path: Path) -> None:
    """REQ-002 / REQ-003 (C-02): Verifies dsseEnvelope standalone and bound to artifact JSON."""
    att_doc: dict[str, Any] = {"schema_version": 1, "manifest_sha256": None, "verdict": "APTO"}
    att_file = tmp_path / "pr_verdict_attestation.json"
    att_file.write_text(json.dumps(att_doc, indent=2), encoding="utf-8")

    bundle_file = tmp_path / "dsse.cosign.bundle"
    bundle_file.write_text(json.dumps(_make_dsse_bundle(att_doc)), encoding="utf-8")

    standalone = verify_cosign_bundle_sidecar(bundle_file)
    bound = verify_cosign_bundle_sidecar(bundle_file, artifact_path=att_file)
    assert standalone == bound
    assert bound.cosign_bundle_present is True
    assert bound.envelope_type == "dsseEnvelope"
    assert bound.algorithm == "DSSE"


def test_c02_rejects_missing_empty_oversized_utf8_dup_and_private_key(tmp_path: Path) -> None:
    """REQ-003 (C-02 / SEC-06): Fails closed on missing, empty, oversized, UTF-8, dup, PEM key."""
    with pytest.raises(SarifValidationError, match="does not exist"):
        verify_cosign_bundle_sidecar(tmp_path / "missing.cosign.bundle")

    empty_file = tmp_path / "empty.cosign.bundle"
    empty_file.write_bytes(b"")
    with pytest.raises(SarifValidationError, match="empty or exceeds"):
        verify_cosign_bundle_sidecar(empty_file)

    huge_raw = tmp_path / "huge_raw.cosign.bundle"
    huge_raw.write_bytes(b"x" * (MAX_COSIGN_BUNDLE_BYTES + 1))
    with pytest.raises(SarifValidationError, match="empty or exceeds"):
        verify_cosign_bundle_sidecar(huge_raw)

    huge_b64_doc = _make_msg_sig_bundle(b"{}")
    huge_b64_doc["padding"] = "A" * 50_000
    huge_b64 = tmp_path / "huge_b64.cosign.bundle"
    huge_b64.write_text(json.dumps(huge_b64_doc), encoding="utf-8")
    with pytest.raises(SarifValidationError, match="header exceeds"):
        verify_cosign_bundle_sidecar(huge_b64)

    bad_utf8 = tmp_path / "bad_utf8.cosign.bundle"
    bad_utf8.write_bytes(b"\xff\xfe\xfd")
    with pytest.raises(SarifValidationError, match="Invalid UTF-8"):
        verify_cosign_bundle_sidecar(bad_utf8)

    priv_key = tmp_path / "private_key.cosign.bundle"
    priv_key.write_text("-----BEGIN PRIVATE KEY-----\nFAKE\n", encoding="utf-8")
    with pytest.raises(SarifValidationError, match="SEC-06"):
        verify_cosign_bundle_sidecar(priv_key)

    dup_file = tmp_path / "dup.cosign.bundle"
    dup_file.write_text('{"messageSignature":{},"messageSignature":{}}', encoding="utf-8")
    with pytest.raises(SarifValidationError, match="Duplicate JSON key"):
        verify_cosign_bundle_sidecar(dup_file)


@pytest.mark.parametrize(
    ("payload", "pattern"),
    [
        ({}, "messageSignature or dsseEnvelope"),
        ({"messageSignature": {}, "dsseEnvelope": {}}, "cannot contain both"),
        ({"messageSignature": {}}, "messageSignature.signature"),
        ({"messageSignature": {"signature": 42}}, "Missing string field"),
        ({"messageSignature": {"signature": "   "}}, "Empty field"),
        ({"messageSignature": {"signature": "not!b64!"}}, "Invalid base64"),
        ({"messageSignature": {"signature": "c2ln", "messageDigest": "bad"}}, "messageDigest"),
        (
            {
                "messageSignature": {
                    "signature": "c2ln",
                    "messageDigest": {"algorithm": "MD5", "digest": "c2ln"},
                }
            },
            "Unsupported Cosign digest algorithm",
        ),
        (
            {
                "messageSignature": {
                    "signature": "c2ln",
                    "messageDigest": {"algorithm": "SHA2_256", "digest": "c2ln"},
                }
            },
            "length 3 != 32",
        ),
        ({"dsseEnvelope": {}}, "dsseEnvelope.payloadType"),
        (
            {"dsseEnvelope": {"payloadType": "application/json", "payload": "e30="}},
            "non-empty 'signatures'",
        ),
        (
            {
                "dsseEnvelope": {
                    "payloadType": "application/json",
                    "payload": "e30=",
                    "signatures": [],
                }
            },
            "non-empty 'signatures'",
        ),
        (
            {
                "dsseEnvelope": {
                    "payloadType": "application/json",
                    "payload": "e30=",
                    "signatures": ["not-a-dict"],
                }
            },
            "JSON object",
        ),
        (
            {
                "dsseEnvelope": {
                    "payloadType": "application/json",
                    "payload": "e30=",
                    "signatures": [{}],
                }
            },
            r"signatures\[\]\.sig",
        ),
    ],
)
def test_c02_rejects_malformed_envelopes(
    tmp_path: Path, payload: dict[str, Any], pattern: str
) -> None:
    """REQ-003 (C-02): Fails closed on empty, dual, invalid-base64, or short-digest envelopes."""
    bad_file = tmp_path / "bad.cosign.bundle"
    bad_file.write_text(json.dumps(payload), encoding="utf-8")
    with pytest.raises(SarifValidationError, match=pattern):
        verify_cosign_bundle_sidecar(bad_file)


def test_c02_rejects_artifact_mismatches_non_utf8_dsse_and_symlinks(tmp_path: Path) -> None:
    """REQ-003 (C-02 / SEC-PATH-01): Rejects digest/payload mismatches and symlinked paths."""
    att_file = tmp_path / "att.json"
    att_file.write_text('{"schema_version":1,"verdict":"APTO"}\n', encoding="utf-8")

    wrong_msg = tmp_path / "wrong_msg.cosign.bundle"
    wrong_msg.write_text(json.dumps(_make_msg_sig_bundle(b"tampered")), encoding="utf-8")
    with pytest.raises(SarifValidationError, match="does not match target artifact"):
        verify_cosign_bundle_sidecar(wrong_msg, artifact_path=att_file)

    wrong_dsse = tmp_path / "wrong_dsse.cosign.bundle"
    wrong_dsse.write_text(
        json.dumps(_make_dsse_bundle({"schema_version": 1, "verdict": "BLOQUEADO"})),
        encoding="utf-8",
    )
    with pytest.raises(SarifValidationError, match="DSSE payload does not match"):
        verify_cosign_bundle_sidecar(wrong_dsse, artifact_path=att_file)

    bin_dsse = tmp_path / "bin_dsse.cosign.bundle"
    bin_dsse.write_text(
        json.dumps(
            {
                "dsseEnvelope": {
                    "payloadType": "application/octet-stream",
                    "payload": base64.b64encode(b"\xff\xfe").decode("ascii"),
                    "signatures": [{"sig": "c2ln"}],
                }
            }
        ),
        encoding="utf-8",
    )
    with pytest.raises(SarifValidationError, match="Invalid UTF-8 in DSSE payload"):
        verify_cosign_bundle_sidecar(bin_dsse, artifact_path=att_file)

    good_bundle = tmp_path / "good.cosign.bundle"
    good_bundle.write_text(json.dumps(_make_msg_sig_bundle(att_file.read_bytes())), "utf-8")
    sym_bundle = tmp_path / "sym.cosign.bundle"
    sym_bundle.symlink_to(good_bundle)
    with pytest.raises(SarifValidationError, match="Symlink"):
        verify_cosign_bundle_sidecar(sym_bundle)

    sym_att = tmp_path / "sym_att.json"
    sym_att.symlink_to(att_file)
    with pytest.raises(SarifValidationError, match="Symlink"):
        verify_cosign_bundle_sidecar(good_bundle, artifact_path=sym_att)


def test_c02_sarif_to_ci_cli_verify_cosign_bundle_modes(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """REQ-002 / REQ-003 (C-02): Exercises sarif_to_ci.py --verify-cosign-bundle CLI modes."""
    att_file = tmp_path / "pr_verdict_attestation.json"
    att_file.write_text('{"schema_version":1,"verdict":"APTO PARA MERGE"}\n', encoding="utf-8")
    bundle_file = tmp_path / "pr_verdict_attestation.json.cosign.bundle"
    bundle_doc = _make_msg_sig_bundle(att_file.read_bytes())
    bundle_file.write_text(json.dumps(bundle_doc), encoding="utf-8")

    assert main(["--verify-cosign-bundle", str(bundle_file)]) == 0
    short_out = capsys.readouterr().out.strip()
    assert len(short_out) == 12

    rc_json = main(
        [
            "--verify-cosign-bundle",
            str(bundle_file),
            "--cosign-artifact",
            str(att_file),
            "--json",
        ]
    )
    assert rc_json == 0
    raw_json = capsys.readouterr().out.strip()
    assert "\n" not in raw_json
    assert "\x1b[" not in raw_json
    assert len(raw_json.encode("utf-8")) <= 2048
    meta = json.loads(raw_json)
    assert meta["cosign_bundle_present"] is True
    assert meta["envelope_type"] == "messageSignature"
    assert meta["algorithm"] == "SHA2_256"
    assert meta["short_sha"] == short_out

    header_out = tmp_path / "header.b64"
    rc_hdr = main(
        [
            "--verify-cosign-bundle",
            str(bundle_file),
            "--emit-cosign-header",
            "--output",
            str(header_out),
        ]
    )
    assert rc_hdr == 0
    decoded = json.loads(base64.b64decode(header_out.read_text("utf-8").strip()).decode("utf-8"))
    assert decoded == bundle_doc

    bad_bundle = tmp_path / "bad.cosign.bundle"
    bad_bundle.write_text('{"messageSignature":{}}', encoding="utf-8")
    never_written = tmp_path / "never.out"
    assert main(["--verify-cosign-bundle", str(bad_bundle), "--output", str(never_written)]) == 1
    assert "ERROR:" in capsys.readouterr().err
    assert not never_written.exists()
