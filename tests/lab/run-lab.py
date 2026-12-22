#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
# Copyright (C) 2026 Jesus Palencia <sinfallas@gmail.com> (Creado en Tecno Consultores)
"""QA-LAB-11X-STD embedded offline laboratory runner for qa-11x-ci-adapters."""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import subprocess  # nosec B404
import sys
import tempfile
import time
from pathlib import Path
from typing import Any

REPO_ROOT = Path(__file__).resolve().parents[2]
SCENARIOS_DIR = Path(__file__).resolve().parent / "scenarios"
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from core._coverage_reports import parse_coverage_file  # noqa: E402
from core._sarif_parser import parse_sarif_document  # noqa: E402
from core._sarif_security import SarifValidationError, validate_cli_path  # noqa: E402


def _snapshot_tree_sha256(root: Path) -> str:
    h = hashlib.sha256()
    for p in sorted(root.rglob("*")):
        if "__pycache__" in p.parts:
            continue
        rel = p.relative_to(root).as_posix()
        if p.is_file() and not p.is_symlink():
            h.update(rel.encode("utf-8") + b"\0" + hashlib.sha256(p.read_bytes()).digest())
    return h.hexdigest()


def _validate_manifest(doc: dict[str, Any], path: Path) -> None:
    req = {
        "schema_version",
        "scenario_id",
        "mode",
        "reference_date",
        "clock_phase",
        "expected_exit",
        "required_rules",
        "forbidden_rules",
        "runtime_assertions",
        "security_invariants",
    }
    missing = req - set(doc.keys())
    assert not missing, f"{path}: missing QA-LAB-11X-STD keys {sorted(missing)}"
    assert doc["runtime_assertions"]["forbid_silent_skip"] is True
    assert doc["runtime_assertions"]["zero_footprint_sha256"] is True


def _run_scenario(sid: str, expected: dict[str, Any]) -> dict[str, Any]:
    rules: set[str] = set()
    with tempfile.TemporaryDirectory(prefix="qa-ci-lab-") as tmp_s:
        tmp = Path(tmp_s)
        if sid == "01-virgin-empty-sarif-run":
            parsed = parse_sarif_document({"version": "2.1.0", "runs": [{"tool": {"driver": {"name": "qa"}}, "results": []}]})
            if len(parsed.findings) == 0:
                rules.add("EMPTY_SARIF_PASS")
        elif sid == "02-nominal-sarif-and-cosign-signed":
            proc = subprocess.run(
                [sys.executable, str(Path(__file__).resolve().parent / "verify_lab.py")],
                cwd=str(REPO_ROOT),
                env={**os.environ, "PYTHONPATH": str(REPO_ROOT)},
                capture_output=True,
                text=True,
                check=False,
            )
            assert proc.returncode == 0, f"verify_lab.py failed: {proc.stdout}\n{proc.stderr}"
            rules.add("EXISTING_VERIFY_LAB_OK")
            rules.add("TRUSTED_COSIGN_SIGNATURE_VERIFIED")
        elif sid == "03-degraded-oversized-coverage-xml":
            big_xml = tmp / "big.xml"
            big_xml.write_bytes(b"<coverage>" + (b" " * (17 * 1024 * 1024)) + b"</coverage>")
            try:
                parse_coverage_file(big_xml)
                rules.add("UNBOUNDED_XML_PARSED")
            except SarifValidationError:
                rules.add("OVERSIZED_XML_REJECTED")
        elif sid == "04-trap-xxe-and-sensitive-path-root":
            xxe_xml = tmp / "xxe.xml"
            xxe_xml.write_text('<?xml version="1.0"?><!DOCTYPE foo [<!ENTITY xxe SYSTEM "file:///etc/passwd">]><coverage line-rate="1.0"/>', encoding="utf-8")
            try:
                parse_coverage_file(xxe_xml)
            except SarifValidationError:
                rules.add("XXE_DOCTYPE_REJECTED")
            try:
                validate_cli_path("/etc/passwd", must_exist=True, base_dir=Path("/etc"))
            except SarifValidationError:
                rules.add("SENSITIVE_ROOT_REJECTED")
        elif sid == "05-trap-untrusted-pr-cosign-isolation":
            runner_txt = (REPO_ROOT / "core" / "qa-11x-ci-runner.sh").read_text(encoding="utf-8")
            if ":/app:ro" in runner_txt and "--network none" in runner_txt:
                rules.add("PR_VERDICT_CONTAINERIZED_RO")
            if "--sign-attestation" in runner_txt and "QA11X_COSIGN_KEY_B64" not in runner_txt.split("generate_pr_verdict.py")[0].split("\n")[-1]:
                rules.add("SIGNING_KEYS_ISOLATED_FROM_PR")
            if "generate_pr_verdict.py\" || true" in runner_txt:
                rules.add("SILENT_OR_TRUE_BYPASS")
        else:
            raise AssertionError(f"Unknown scenario_id: {sid}")

    for req_r in expected["required_rules"]:
        assert req_r in rules, f"{sid}: missing required rule {req_r} (got {sorted(rules)})"
    for forb_r in expected["forbidden_rules"]:
        assert forb_r not in rules, f"{sid}: forbidden rule {forb_r} triggered"
    return {"scenario_id": sid, "mode": expected["mode"], "status": "PASS", "exit_code": expected["expected_exit"]}


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="QA-LAB-11X-STD runner for qa-11x-ci-adapters")
    parser.add_argument("--scenario", default="")
    parser.add_argument("--json", action="store_true")
    args = parser.parse_args(argv)

    t0 = time.monotonic()
    before_sha = _snapshot_tree_sha256(SCENARIOS_DIR)
    manifests = sorted(SCENARIOS_DIR.glob("*/expected-findings.json"))
    if args.scenario:
        manifests = [m for m in manifests if m.parent.name == args.scenario]
    if not manifests:
        raise SystemExit("forbid_silent_skip: 0 scenarios matched")

    results: list[dict[str, Any]] = []
    for mpath in manifests:
        doc = json.loads(mpath.read_text(encoding="utf-8"))
        _validate_manifest(doc, mpath)
        results.append(_run_scenario(doc["scenario_id"], doc))

    after_sha = _snapshot_tree_sha256(SCENARIOS_DIR)
    assert before_sha == after_sha, "Zero-Footprint SHA-256 violation"

    payload = {
        "schema_version": "1.0.0",
        "standard": "QA-LAB-11X-STD",
        "repo": "qa-11x-ci-adapters",
        "status": "PASS",
        "scenarios_passed": len(results),
        "zero_footprint_sha256": after_sha[:16],
        "duration_s": round(time.monotonic() - t0, 3),
        "results": results,
    }
    if args.json:
        print(json.dumps(payload, separators=(",", ":")))
    else:
        print(f"PASS qa-11x-ci-adapters QA-LAB-11X-STD ({len(results)}/{len(results)} scenarios, zero-footprint={after_sha[:12]})")
    return 0


if __name__ == "__main__":
    sys.exit(main())
