# SPDX-License-Identifier: MIT
# Copyright (C) 2026 Jesus Palencia <sinfallas@gmail.com> (Creado en Tecno Consultores)
"""Embedded offline laboratory verifier for qa-11x-ci-adapters (REQ-006).

Validates trimodal fixtures (virgin, nominal, degraded), R1/R6 contracts,
zizmor-inspired static CI mutants, fleet.lock.json digest parity, and strict
Zero-Footprint immutability under a < 60s offline budget.
"""

from __future__ import annotations

import hashlib
import json
import sys
import tempfile
import time
from pathlib import Path

from core.sarif_to_ci import (
    ADAPTERS_VERSION,
    MutationSummary,
    SarifValidationError,
    build_ci_gate_result,
    compute_fallback_attestation_sha,
    load_openvex_not_affected,
    load_strict_json,
    merge_sarif_documents,
    parse_coverage_file,
    parse_junit_xml,
    parse_mutation_summary,
    parse_sarif_document,
    to_azure_annotations,
    to_bitbucket_insights,
    to_forgejo_annotations,
    to_gitlab_codequality,
    to_gitlab_sast,
    to_summary_markdown,
    verify_pr_verdict_attestation,
)
from core.validate_adapters import audit_file, check_fleet_lock_parity, discover_adapter_files

LAB_ROOT = Path(__file__).resolve().parent
REPO_ROOT = LAB_ROOT.parent.parent
FIXTURES_DIR = LAB_ROOT / "fixtures"
MUTANTS_DIR = LAB_ROOT / "mutants"
MAX_RUNTIME_SECONDS = 60.0


def _require(condition: bool, message: str) -> None:
    if not condition:
        raise AssertionError(message)


def _snapshot_tree(root: Path) -> dict[str, str]:
    hashes: dict[str, str] = {}
    for subdir in ("core", "templates", "azure-pipelines", "bitbucket", "forgejo", "tests"):
        base = root / subdir
        if not base.is_dir():
            continue
        for path in sorted(base.rglob("*")):
            if "__pycache__" in path.parts or not path.is_file():
                continue
            rel = path.relative_to(root).as_posix()
            hashes[rel] = hashlib.sha256(path.read_bytes()).hexdigest()
    return hashes


def _verify_virgin() -> None:
    """REQ-003 / REQ-006 virgin: empty SARIF yields 0 active findings and clean native reports."""
    doc = load_strict_json((FIXTURES_DIR / "virgin" / "empty.sarif").read_text(encoding="utf-8"))
    parsed = parse_sarif_document(doc)
    _require(parsed.findings == () and parsed.suppressed_count == 0, "Virgin SARIF must be empty")
    sast = to_gitlab_sast(parsed, timestamp="2026-12-14T12:00:00")
    _require(sast["scan"]["analyzer"]["version"] == ADAPTERS_VERSION, "No hardcoded 0.1.0 version")
    _require(to_gitlab_codequality(parsed) == [], "Virgin Code Quality must be empty")
    _require(to_bitbucket_insights(parsed)["report"]["result"] == "PASSED", "Virgin BB PASSED")
    _require(to_forgejo_annotations(parsed) == "", "Virgin Forgejo annotations must be empty")
    _require(to_azure_annotations(parsed) == "", "Virgin Azure annotations must be empty")


def _verify_nominal_sarif_and_annotations() -> None:
    """REQ-003 / REQ-004 nominal: R6 precedence, multi-SARIF dedup, OpenVEX, escaped annotations."""
    nom = FIXTURES_DIR / "nominal"
    primary = load_strict_json((nom / "qa-11x-r6.sarif").read_text(encoding="utf-8"))
    secondary = load_strict_json((nom / "trivy-secondary.sarif").read_text(encoding="utf-8"))
    vex_ids = load_openvex_not_affected(nom / "policy.openvex.json")
    merged = merge_sarif_documents([primary, secondary], vex_not_affected=vex_ids)
    _require(merged.suppressed_count == 2, f"Expected 2 suppressed, got {merged.suppressed_count}")
    sevs = [f.severity for f in merged.findings]
    _require(sevs == ["CRITICAL", "HIGH", "MEDIUM", "LOW"], f"Unexpected R6 order: {sevs}")
    _require(merged.findings[0].fingerprint == "1" * 64, "Must preserve partialFingerprints")
    _require(merged.findings[0].cwe_ids == ("CWE-89", "CWE-94"), "Must merge deduplicated CWEs")

    forgejo = to_forgejo_annotations(merged)
    _require("::error file=src/db.py,line=19" in forgejo, "Missing Forgejo ::error annotation")
    _require("%0Awith %25special] chars" in forgejo, "Forgejo control chars must be escaped")
    azure = to_azure_annotations(merged)
    _require("##vso[task.logissue type=error;sourcepath=src/db.py;" in azure, "Missing Azure issue")
    _require("%3B line2%0Awith %AZP25special%5D chars" in azure, "Azure chars must be escaped")


def _verify_nominal_metrics_and_r1(work_dir: Path) -> None:
    """REQ-002 / REQ-003 / REQ-004: Cobertura, LCOV, JUnit, R1 attestation, ci_gate_result 1.0.0."""
    nom = FIXTURES_DIR / "nominal"
    cob = parse_coverage_file(nom / "cobertura.xml")
    lcov = parse_coverage_file(nom / "coverage.info")
    junit = parse_junit_xml((nom / "junit.xml").read_text(encoding="utf-8"), source="junit.xml")
    _require(cob.line_pct == 97.0 and cob.branch_pct == 96.25, "Cobertura percentages mismatch")
    _require(lcov.line_pct == 97.0 and lcov.branch_pct == 95.0, "LCOV percentages mismatch")
    _require(junit.total == 42 and junit.passed == 41 and junit.skipped == 1, "JUnit mismatch")

    core_doc = load_strict_json((nom / "pr_verdict_attestation_core.json").read_text("utf-8"))
    canonical = json.dumps(core_doc, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    sealed = {**core_doc, "attestation_sha256": hashlib.sha256(canonical.encode()).hexdigest()}
    att_file = work_dir / "pr_verdict_attestation.json"
    att_file.write_text(json.dumps(sealed, indent=2), encoding="utf-8")
    verified = verify_pr_verdict_attestation(att_file)
    _require(verified.manifest_sha256 is None and len(verified.short_sha) == 12, "R1 null failed")

    fallback_sha = compute_fallback_attestation_sha([nom / "qa-11x-r6.sarif"])
    _require(len(fallback_sha) == 64, "Fallback attestation SHA must be 64-hex")

    gate_payload = build_ci_gate_result(
        {
            "QA_GATE_PROVIDER": "gitlab",
            "QA_GATE_TIER": "enterprise",
            "QA_GATE_LANG": "en",
            "QA_GATE_BLAST_PLAN_TIER": "pr-targeted",
            "QA_GATE_SAVINGS_PCT": "60",
            "QA_GATE_GRAPH": "PASS",
            "QA_GATE_SKIPPED_GATES": "0",
            "QA_GATE_SARIF_PATH": ".agents/artifacts/qa-11x-audit.sarif",
            "QA_GATE_VERDICT_SHA": verified.short_sha,
            "QA_GATE_EXPORTS": ".agents/artifacts/gl-sast-report.json",
            "QA_GATE_VERDICT": "PASS",
            "QA_GATE_EXIT_CODE": "0",
        },
        coverage=cob,
        tests=junit,
    )
    _require(gate_payload["schema_version"] == "1.0.0", "ci_gate_result must be schema 1.0.0")
    _require("coverage" in gate_payload and "tests" in gate_payload, "Missing metrics in gate JSON")
    _require("mutation_msi_pct" not in gate_payload, "Mutation fields must omit when absent")

    mut_file = work_dir / "mutation_summary.json"
    mut_file.write_text(
        json.dumps(
            {
                "schema_version": "1.0",
                "mutation_mode": "incremental",
                "mutation_msi_pct": 88.25,
                "status": "PASSED",
            }
        ),
        encoding="utf-8",
    )
    mut_summary = parse_mutation_summary(mut_file)
    _require(mut_summary == MutationSummary(88.25, "incremental"), "Mutation summary mismatch")
    gate_with_mut = build_ci_gate_result(
        {"QA_GATE_VERDICT": "PASS", "QA_GATE_EXIT_CODE": "0"}, mutation=mut_summary
    )
    _require(gate_with_mut["mutation_msi_pct"] == 88.25, "Missing mutation_msi_pct in gate JSON")
    _require(gate_with_mut["mutation_mode"] == "incremental", "Missing mutation_mode in gate JSON")
    parsed = parse_sarif_document(load_strict_json((nom / "qa-11x-r6.sarif").read_text("utf-8")))
    md = to_summary_markdown(parsed, coverage=cob, tests=junit)
    _require("#### Coverage & Test Summary" in md and "Lines `97.00%`" in md, "Missing metrics MD")


def _assert_sarif_fails(path: Path) -> None:
    failed = False
    try:
        parse_sarif_document(load_strict_json(path.read_text(encoding="utf-8")))
    except SarifValidationError:
        failed = True
    _require(failed, f"Degraded fixture '{path.name}' was not rejected fail-closed")


def _verify_degraded() -> None:
    """REQ-003 / REQ-004 / REQ-005 degraded: duplicate keys, traversal, snippets, XXE, tamper."""
    deg = FIXTURES_DIR / "degraded"
    for name in (
        "duplicate-keys.badjson",
        "malformed.badjson",
        "traversal-uri.sarif",
        "snippet-leak.sarif",
    ):
        _assert_sarif_fails(deg / name)

    att_failed = False
    try:
        verify_pr_verdict_attestation(deg / "tampered-attestation.json")
    except SarifValidationError:
        att_failed = True
    _require(att_failed, "Tampered R1 attestation must fail closed")

    xxe_failed = False
    try:
        parse_coverage_file(deg / "xxe-cobertura.xml")
    except SarifValidationError:
        xxe_failed = True
    _require(xxe_failed, "XXE Cobertura XML must fail closed")

    targets = [*discover_adapter_files(REPO_ROOT), REPO_ROOT / "core" / "qa-11x-ci-runner.sh"]
    drift = check_fleet_lock_parity(REPO_ROOT, deg / "drifted-fleet.lock.json", targets)
    _require(any(f.rule_id == "ADAPTER-FLEET-DRIFT" for f in drift), "Fleet drift must be caught")


def _verify_live_repo() -> None:
    """REQ-001 / REQ-005 / REQ-006: live adapters pass 0 findings and fleet.lock parity."""
    live_targets = discover_adapter_files(REPO_ROOT)
    live_findings: list[object] = []
    for target in live_targets:
        live_findings.extend(audit_file(target, root=REPO_ROOT))
    _require(live_findings == [], f"Live repo adapters reported findings: {live_findings}")

    lock_path = FIXTURES_DIR / "nominal" / "fleet.lock.json"
    parity_files = [*live_targets, REPO_ROOT / "core" / "qa-11x-ci-runner.sh"]
    parity = check_fleet_lock_parity(REPO_ROOT, lock_path, parity_files)
    _require(parity == [], f"Live repo drifted from nominal fleet.lock.json: {parity}")


def _verify_mutants() -> None:
    """REQ-005 / REQ-006: all seeded CI, zizmor, Docker, and R6 mutants are caught fail-closed."""
    expected_rules: dict[str, set[str]] = {
        "verify_only_push.yml": {"ADAPTER-VERIFY-ONLY"},
        "npm_unpinned.yml": {
            "ADAPTER-NPM-FORBIDDEN",
            "ADAPTER-IMAGE-UNPINNED",
            "ADAPTER-TIMEOUT-MISSING",
        },
        "unpinned_action_artipacked.yml": {"SEC-CI-ACTION-REF", "SEC-CI-ARTIPACKED-01"},
        "pr_target_inject.yml": {"SEC-CI-PR-TARGET-01", "SEC-CI-INJECT-01"},
        "escape_and_flow_dup.yml": {"QA-CI-ESCAPE-01", "ADAPTER-YAML-DUP-KEY"},
        "docker-compose.bad.yml": {"QA-DOCKER-LOOP-01"},
    }
    for filename, required in expected_rules.items():
        found = {f.rule_id for f in audit_file(MUTANTS_DIR / filename, root=MUTANTS_DIR)}
        _require(required.issubset(found), f"Mutant {filename} missed {required - found}")

    r6_doc = load_strict_json((MUTANTS_DIR / "r6_rejected_suppression.sarif").read_text("utf-8"))
    r6_parsed = parse_sarif_document(r6_doc)
    _require(len(r6_parsed.findings) == 1 and r6_parsed.findings[0].severity == "HIGH", "R6 fail")


def _verify_token_economy() -> None:
    """REQ-001/004: verify QA-AI-TOKEN-ECON-01 compact ANSI-free JSON, bounded FAIL, doc budgets."""
    import contextlib
    import io

    from core.validate_adapters import AuditFinding, _format_json_findings
    from core.validate_adapters import main as va_main

    _require((REPO_ROOT / "llms.txt").stat().st_size <= 4096, "llms.txt exceeds 4096 B")
    _require((REPO_ROOT / "AGENTS.md").stat().st_size <= 8192, "AGENTS.md exceeds 8192 B")

    buf = io.StringIO()
    with contextlib.redirect_stdout(buf):
        rc_pass = va_main(["--root", str(REPO_ROOT), "--json"])
    pass_raw = buf.getvalue().strip()
    _require(rc_pass == 0, "PASS validate_adapters --json returned non-zero")
    _require("\n" not in pass_raw and "\x1b[" not in pass_raw, "PASS JSON not compact/ANSI-free")
    _require(len(pass_raw.encode("utf-8")) <= 2048, "PASS --json exceeded 2048 B")

    massive = [
        AuditFinding(
            file=f"wf-{i:03d}.yml",
            line=i + 1,
            rule_id="ADAPTER-VERIFY-ONLY",
            message="\x1b[31mForbidden push\x1b[0m",
        )
        for i in range(40)
    ]
    fail_raw = _format_json_findings(massive, limit=15, full=False).strip()
    _require("\n" not in fail_raw and "\x1b[" not in fail_raw, "FAIL JSON not compact/ANSI-free")
    _require(len(fail_raw.encode("utf-8")) <= 8192, "Massive FAIL --json exceeded 8192 B")
    fail_doc = json.loads(fail_raw)
    _require(fail_doc.get("truncated") is True, "Massive FAIL missing truncated=true")
    _require(fail_doc.get("remaining") == 25, "Massive FAIL wrong remaining")
    _require(len(fail_doc.get("findings", [])) == 15, "Massive FAIL wrong capped length")


def main() -> int:
    """Execute full offline embedded lab asserting < 60s budget and Zero-Footprint."""
    started = time.monotonic()
    before = _snapshot_tree(REPO_ROOT)
    with tempfile.TemporaryDirectory(prefix="qa-11x-ci-adapters-lab-") as tmp:
        _verify_virgin()
        _verify_nominal_sarif_and_annotations()
        _verify_nominal_metrics_and_r1(Path(tmp))
        _verify_degraded()
        _verify_live_repo()
        _verify_mutants()
        _verify_token_economy()
    after = _snapshot_tree(REPO_ROOT)
    elapsed = time.monotonic() - started
    _require(before == after, "Zero-Footprint violation: repository tree mutated during lab")
    _require(elapsed < MAX_RUNTIME_SECONDS, f"Lab exceeded {MAX_RUNTIME_SECONDS}s: {elapsed:.2f}s")
    print(
        f"✅ [qa-lab] Python embedded lab+token-econ passed (Zero-Footprint, {elapsed:.2f}s < 60s)."
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())
