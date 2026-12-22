# SPDX-License-Identifier: MIT
# Copyright (C) 2026 Jesus Palencia <sinfallas@gmail.com> (Creado en Tecno Consultores)
"""Trimodal unit tests for core/sarif_to_ci.py & helper modules (REQ-002, REQ-003, REQ-004, REQ-007)."""

from __future__ import annotations

import hashlib
import hmac
import json
from pathlib import Path
from typing import Any

import pytest

from core._coverage_reports import parse_cobertura_xml, parse_lcov_info
from core.sarif_to_ci import (
    ADAPTERS_VERSION,
    BITBUCKET_MAX_ANNOTATIONS,
    NormalizedFinding,
    ParsedSarif,
    SarifValidationError,
    build_ci_gate_result,
    compute_fallback_attestation_sha,
    load_openvex_not_affected,
    load_strict_json,
    main,
    merge_sarif_documents,
    parse_coverage_file,
    parse_junit_xml,
    parse_sarif_document,
    redact_secrets,
    render_metrics_markdown,
    render_output,
    sanitize_artifact_uri,
    to_azure_annotations,
    to_bitbucket_insights,
    to_forgejo_annotations,
    to_gitlab_codequality,
    to_gitlab_sast,
    to_summary_markdown,
    validate_cli_path,
    verify_pr_verdict_attestation,
)


def _virgin_sarif() -> dict[str, Any]:
    return {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "QA-11X Security Scanner",
                        "version": "3.23.1",
                        "rules": [],
                    }
                },
                "results": [],
            }
        ],
    }


def _nominal_sarif() -> dict[str, Any]:
    return {
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "QA-11X Security Scanner",
                        "version": "3.23.1",
                        "rules": [
                            {
                                "id": "SEC-SQLI-01",
                                "name": "SQLInjection",
                                "properties": {
                                    "security-severity": "9.8",
                                    "tags": [
                                        "security",
                                        "external/cwe/cwe-89",
                                        "external/cwe/CWE-89",
                                    ],
                                },
                            },
                            {
                                "id": "SEC-CI-INJECT-01",
                                "name": "TemplateInjection",
                                "defaultConfiguration": {"level": "error"},
                                "properties": {"tags": ["external/cwe/cwe-78"]},
                            },
                            {
                                "id": "QA-WARN-01",
                                "name": "MissingTimeout",
                                "defaultConfiguration": {"level": "warning"},
                            },
                            {
                                "id": "QA-NOTE-01",
                                "name": "InfoHint",
                                "defaultConfiguration": {"level": "note"},
                                "properties": {"security-severity": "not-a-number"},
                            },
                        ],
                    }
                },
                "results": [
                    {
                        "ruleId": "QA-NOTE-01",
                        "message": {"text": "Note | pipe\nline"},
                        "locations": [
                            {
                                "physicalLocation": {
                                    "artifactLocation": {"uri": "./docs/guide.md"},
                                    "region": {"startLine": 7},
                                }
                            }
                        ],
                    },
                    {
                        "ruleId": "QA-WARN-01",
                        "level": "warning",
                        "message": {"text": "Timeout missing in workflow"},
                        "locations": [
                            {
                                "physicalLocation": {
                                    "artifactLocation": {"uri": "ci/pipeline.yml"},
                                    "region": {"startLine": 12},
                                }
                            }
                        ],
                    },
                    {
                        "ruleId": "SEC-CI-INJECT-01",
                        "level": "error",
                        "message": {"text": "Untrusted expression in run block"},
                        "suppressions": [{"kind": "inSource", "status": "rejected"}],
                        "locations": [
                            {
                                "physicalLocation": {
                                    "artifactLocation": {"uri": "forgejo/qa-11x-gate/action.yml"},
                                    "region": {"startLine": 44},
                                }
                            }
                        ],
                    },
                    {
                        "ruleId": "SEC-SQLI-01",
                        "level": "error",
                        "message": {"text": "Raw SQL concatenation"},
                        "partialFingerprints": {
                            "primaryLocationLineHash": "a" * 64,
                        },
                        "locations": [
                            {
                                "physicalLocation": {
                                    "artifactLocation": {"uri": "src/db.py"},
                                    "region": {"startLine": 19},
                                }
                            }
                        ],
                    },
                    {
                        "ruleId": "SEC-SQLI-01",
                        "level": "error",
                        "message": {"text": "Accepted suppression should be skipped"},
                        "suppressions": [{"kind": "inSource", "status": "accepted"}],
                        "locations": [
                            {
                                "physicalLocation": {
                                    "artifactLocation": {"uri": "src/legacy.py"},
                                    "region": {"startLine": 5},
                                }
                            }
                        ],
                    },
                    {
                        "ruleId": "QA-WARN-01",
                        "level": "warning",
                        "message": {"text": "Implicit accepted suppression"},
                        "suppressions": [{"kind": "inSource"}],
                        "locations": [],
                    },
                ],
            }
        ],
    }


def _seal_attestation(core_payload: dict[str, Any], hmac_key: str | None = None) -> dict[str, Any]:
    canonical = json.dumps(core_payload, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    sealed: dict[str, Any] = {
        **core_payload,
        "attestation_sha256": hashlib.sha256(canonical.encode()).hexdigest(),
    }
    if hmac_key is not None:
        sealed["hmac_sha256"] = hmac.new(
            hmac_key.encode(), canonical.encode(), hashlib.sha256
        ).hexdigest()
    return sealed


def test_req_003_virgin_sarif_all_formats_and_no_hardcoded_010() -> None:
    """REQ-003: Virgin SARIF emits clean outputs with dynamic ADAPTERS_VERSION (no 0.1.0)."""
    parsed = parse_sarif_document(_virgin_sarif())
    assert parsed.findings == ()
    assert parsed.suppressed_count == 0
    assert ADAPTERS_VERSION != "0.1.0"

    sast = to_gitlab_sast(parsed, timestamp="2026-12-14T00:00:00")
    assert sast["version"] == "15.0.7"
    assert sast["vulnerabilities"] == []
    assert sast["scan"]["status"] == "success"
    assert sast["scan"]["analyzer"]["version"] == ADAPTERS_VERSION
    assert sast["scan"]["start_time"] == "2026-12-14T00:00:00"

    assert to_gitlab_codequality(parsed) == []
    bb = to_bitbucket_insights(parsed)
    assert bb["report"]["result"] == "PASSED"
    assert bb["annotations"] == []
    assert bb["truncated"] is False
    assert bb["total_findings"] == 0

    md = to_summary_markdown(parsed)
    assert "| **Total Active** | **0** |" in md
    assert "| Severity | Rule | Location | Message |" not in md
    assert to_forgejo_annotations(parsed) == ""
    assert to_azure_annotations(parsed) == ""

    empty_runs = parse_sarif_document({"version": "2.1.0", "runs": []})
    assert empty_runs.tool_name == "QA-11X"
    assert empty_runs.tool_version == ADAPTERS_VERSION


def test_req_003_nominal_r6_precedence_partial_fingerprints_and_suppressions() -> None:
    """REQ-003: Enforces R6 4-level precedence, ignores rejected suppressions, preserves hashes."""
    parsed = parse_sarif_document(_nominal_sarif())
    assert parsed.suppressed_count == 2
    assert [f.severity for f in parsed.findings] == ["CRITICAL", "HIGH", "MEDIUM", "LOW"]
    assert parsed.findings[0].fingerprint == "a" * 64
    expected_fallback = hashlib.sha256(b"QA-WARN-01|ci/pipeline.yml|12").hexdigest()
    assert parsed.findings[2].fingerprint == expected_fallback

    sast_a = to_gitlab_sast(parsed, timestamp="2026-12-14T12:00:00")
    sast_b = to_gitlab_sast(parsed, timestamp="2026-12-14T12:00:00")
    assert sast_a == sast_b
    vulns = sast_a["vulnerabilities"]
    assert [v["severity"] for v in vulns] == ["Critical", "High", "Medium", "Low"]
    assert vulns[0]["id"] == "a" * 64
    assert vulns[0]["location"] == {"file": "src/db.py", "start_line": 19}
    assert any(i["type"] == "cwe" and i["value"] == "89" for i in vulns[0]["identifiers"])

    cq = to_gitlab_codequality(parsed)
    assert [c["severity"] for c in cq] == ["blocker", "critical", "major", "minor"]
    assert cq[0]["fingerprint"] == "a" * 64
    assert cq[0]["location"] == {"path": "src/db.py", "lines": {"begin": 19}}

    bb = to_bitbucket_insights(parsed)
    assert bb["report"]["result"] == "FAILED"
    assert bb["truncated"] is False
    assert bb["annotations"][0]["severity"] == "CRITICAL"
    assert bb["annotations"][0]["result"] == "FAILED"
    assert bb["annotations"][2]["result"] == "PASSED"

    md = to_summary_markdown(parsed)
    assert "Note \\| pipe line" in md
    assert "| CRITICAL | 1 |" in md
    assert "| Suppressed | 2 |" in md


def test_req_003_r6_score_boundaries_info_mapping_and_non_finite_guards() -> None:
    """REQ-003: Covers 9.0/7.0/4.0 thresholds, INFO->LOW, NaN/Inf/bool guards, and fallbacks."""
    doc: dict[str, Any] = {
        "version": "2.1.0",
        "runs": [
            {
                "tool": {"driver": {"name": "   "}},
                "results": [
                    {
                        "ruleId": "R-CRIT",
                        "properties": {"severity": "CRITICAL", "security-severity": "1.0"},
                        "locations": ["not-a-dict"],
                    },
                    {
                        "ruleId": "R-CRIT-BOUND",
                        "properties": {"security-severity": 9.0},
                        "locations": [{"physicalLocation": "not-a-dict"}],
                    },
                    {
                        "ruleId": "R-HIGH-BOUND",
                        "properties": {"security-severity": "7.0"},
                        "locations": [{"physicalLocation": {"artifactLocation": {}}}],
                    },
                    {
                        "ruleId": "R-MED-BOUND",
                        "properties": {"security-severity": 4.0},
                        "locations": [
                            {
                                "physicalLocation": {
                                    "artifactLocation": {"uri": "m.py"},
                                    "region": {"startLine": 1},
                                }
                            }
                        ],
                    },
                    {
                        "ruleId": "R-LOW-SCORE",
                        "properties": {"security-severity": 3.9},
                        "locations": [
                            {
                                "physicalLocation": {
                                    "artifactLocation": {"uri": "a.py"},
                                    "region": {"startLine": 0},
                                }
                            }
                        ],
                    },
                    {
                        "ruleId": "R-INFO",
                        "properties": {"severity": "INFO"},
                        "locations": [
                            {
                                "physicalLocation": {
                                    "artifactLocation": {"uri": "b.py"},
                                    "region": {"startLine": 2},
                                }
                            }
                        ],
                    },
                    {
                        "ruleId": "R-NAN-BOOL",
                        "level": "warning",
                        "properties": {"security-severity": "NaN"},
                        "suppressions": ["non-dict-entry"],
                        "locations": [
                            {
                                "physicalLocation": {
                                    "artifactLocation": {"uri": "c.py"},
                                    "region": {"startLine": True},
                                }
                            }
                        ],
                    },
                    {
                        "ruleId": "R-INF-BOOL",
                        "level": "none",
                        "properties": {"security-severity": True},
                        "locations": [
                            {
                                "physicalLocation": {
                                    "artifactLocation": {"uri": "d.py"},
                                    "region": {"startLine": 3},
                                }
                            }
                        ],
                    },
                ],
            }
        ],
    }
    parsed = parse_sarif_document(doc)
    assert parsed.tool_name == "QA-11X"
    by_rule = {f.rule_id: f for f in parsed.findings}
    assert by_rule["R-CRIT"].severity == "CRITICAL"
    assert by_rule["R-CRIT-BOUND"].severity == "CRITICAL"
    assert by_rule["R-HIGH-BOUND"].severity == "HIGH"
    assert by_rule["R-MED-BOUND"].severity == "MEDIUM"
    assert by_rule["R-LOW-SCORE"].severity == "LOW"
    assert by_rule["R-LOW-SCORE"].start_line == 1
    assert by_rule["R-INFO"].severity == "LOW"
    assert by_rule["R-NAN-BOOL"].severity == "MEDIUM"
    assert by_rule["R-NAN-BOOL"].start_line == 1
    assert by_rule["R-INF-BOOL"].severity == "LOW"
    assert by_rule["R-CRIT"].file_path == "unknown"
    assert by_rule["R-CRIT"].message == "Rule R-CRIT violation"


def test_req_003_multi_sarif_dedup_openvex_and_sec_06_snippets(tmp_path: Path) -> None:
    """REQ-003: Merges multi-SARIF keeping max severity, applies OpenVEX, rejects snippets."""
    doc_a = _nominal_sarif()
    doc_b: dict[str, Any] = {
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "Trivy",
                        "version": "0.60.0",
                        "rules": [
                            {
                                "id": "SEC-SQLI-01",
                                "properties": {"tags": ["external/cwe/cwe-94"]},
                            },
                            {
                                "id": "CVE-2026-5555",
                                "properties": {"severity": "HIGH"},
                            },
                        ],
                    }
                },
                "results": [
                    {
                        "ruleId": "SEC-SQLI-01",
                        "level": "warning",
                        "partialFingerprints": {"primaryLocationLineHash": "a" * 64},
                        "message": {"text": "Lower severity duplicate"},
                        "locations": [
                            {
                                "physicalLocation": {
                                    "artifactLocation": {"uri": "src/db.py"},
                                    "region": {"startLine": 19},
                                }
                            }
                        ],
                    },
                    {
                        "ruleId": "CVE-2026-5555",
                        "level": "error",
                        "message": {"text": "Filtered via OpenVEX"},
                        "locations": [
                            {
                                "physicalLocation": {
                                    "artifactLocation": {"uri": "Dockerfile"},
                                    "region": {"startLine": 2},
                                }
                            }
                        ],
                    },
                ],
            }
        ],
    }
    vex_file = tmp_path / "policy.openvex.json"
    vex_file.write_text(
        json.dumps(
            {
                "statements": [
                    {
                        "status": "not_affected",
                        "vulnerability": {
                            "name": "CVE-2026-5555",
                            "aliases": ["GHSA-1111"],
                        },
                    },
                    {"status": "affected", "vulnerability": {"name": "SEC-SQLI-01"}},
                    {"status": "not_affected", "vulnerability": "ignored-non-dict"},
                ]
            }
        ),
        encoding="utf-8",
    )
    vex_ids = load_openvex_not_affected(vex_file)
    assert "CVE-2026-5555" in vex_ids
    assert "GHSA-1111" in vex_ids
    assert "SEC-SQLI-01" not in vex_ids

    merged = merge_sarif_documents([doc_b, doc_a], vex_not_affected=vex_ids)
    assert merged.suppressed_count == 3
    sqli = next(f for f in merged.findings if f.fingerprint == "a" * 64)
    assert sqli.severity == "CRITICAL"
    assert sqli.cwe_ids == ("CWE-89", "CWE-94")
    assert not any(f.rule_id == "CVE-2026-5555" for f in merged.findings)

    bad_vex = tmp_path / "bad.openvex.json"
    bad_vex.write_text(json.dumps({"statements": "invalid"}), encoding="utf-8")
    with pytest.raises(SarifValidationError, match="statements"):
        load_openvex_not_affected(bad_vex)
    bad_vex.write_text(json.dumps({"statements": ["bad"]}), encoding="utf-8")
    with pytest.raises(SarifValidationError, match="OpenVEX statement"):
        load_openvex_not_affected(bad_vex)

    for forbidden_key in ("snippet", "contextRegion", "contents", "rendered"):
        bad_doc = _virgin_sarif()
        bad_doc["runs"][0][forbidden_key] = {"text": "leaked"}
        with pytest.raises(SarifValidationError, match="SEC-06"):
            parse_sarif_document(bad_doc)


def test_req_003_r1_attestation_verification_and_fallback_sha(tmp_path: Path) -> None:
    """REQ-003: Verifies R1 manifest_sha256: null|64-hex, canonical SHA-256, HMAC & fallback."""
    core_null = {
        "schema_version": 1,
        "manifest_sha256": None,
        "verdict": "APTO PARA MERGE",
    }
    att_null = tmp_path / "att_null.json"
    att_null.write_text(json.dumps(_seal_attestation(core_null)), encoding="utf-8")
    verified_null = verify_pr_verdict_attestation(att_null)
    assert verified_null.manifest_sha256 is None
    assert verified_null.verdict == "APTO PARA MERGE"
    assert verified_null.hmac_verified is False
    assert len(verified_null.short_sha) == 12

    core_hex = {
        "schema_version": 1,
        "manifest_sha256": "b" * 64,
        "verdict": "BLOQUEADO",
    }
    att_hmac = tmp_path / "att_hmac.json"
    att_hmac.write_text(
        json.dumps(_seal_attestation(core_hex, hmac_key="test-key")), encoding="utf-8"
    )
    verified_hmac = verify_pr_verdict_attestation(att_hmac, hmac_key="test-key")
    assert verified_hmac.manifest_sha256 == "b" * 64
    assert verified_hmac.hmac_verified is True

    with pytest.raises(SarifValidationError, match="hmac_sha256 verification failed"):
        verify_pr_verdict_attestation(att_hmac, hmac_key="wrong-key")

    with pytest.raises(SarifValidationError, match="Missing hmac_sha256"):
        verify_pr_verdict_attestation(att_null, hmac_key="required-key")

    bad_cases: list[tuple[dict[str, Any], str]] = [
        ({"schema_version": True, "attestation_sha256": "a" * 64}, "schema_version"),
        ({"schema_version": 1, "manifest_sha256": "short", "attestation_sha256": "a" * 64}, "R1"),
        ({"schema_version": 1, "manifest_sha256": None, "attestation_sha256": "bad"}, "64-hex"),
        (
            {"schema_version": 1, "manifest_sha256": None, "attestation_sha256": "0" * 64},
            "mismatch",
        ),
        (
            {**_seal_attestation(core_null), "hmac_sha256": "not-hex"},
            "hmac_sha256 format",
        ),
    ]
    for idx, (payload, pattern) in enumerate(bad_cases):
        bad_file = tmp_path / f"bad_{idx}.json"
        bad_file.write_text(json.dumps(payload), encoding="utf-8")
        with pytest.raises(SarifValidationError, match=pattern):
            verify_pr_verdict_attestation(bad_file)

    sha_a = compute_fallback_attestation_sha([att_null, att_hmac])
    sha_b = compute_fallback_attestation_sha([att_hmac, att_null])
    assert sha_a == sha_b
    assert len(sha_a) == 64
    with pytest.raises(SarifValidationError, match="At least one artifact"):
        compute_fallback_attestation_sha([])


def test_req_002_req_004_annotations_coverage_junit_xxe_and_ci_gate_result(
    tmp_path: Path,
) -> None:
    """REQ-002 / REQ-004: Escaped annotations, Cobertura/LCOV/JUnit, XXE block & gate JSON."""
    doc = {
        "version": "2.1.0",
        "runs": [
            {
                "tool": {"driver": {"name": "QA-11X", "version": "3.23.1"}},
                "results": [
                    {
                        "ruleId": "SEC-01",
                        "level": "error",
                        "message": {"text": "Bad%line\r\n;end]"},
                        "locations": [
                            {
                                "physicalLocation": {
                                    "artifactLocation": {"uri": "src/a:b,c.py"},
                                    "region": {"startLine": 5},
                                }
                            }
                        ],
                    },
                    {
                        "ruleId": "QA-02",
                        "level": "warning",
                        "message": {"text": "Warn msg"},
                        "locations": [
                            {
                                "physicalLocation": {
                                    "artifactLocation": {"uri": "src/w.py"},
                                    "region": {"startLine": 9},
                                }
                            }
                        ],
                    },
                ],
            }
        ],
    }
    parsed = parse_sarif_document(doc)
    fg = to_forgejo_annotations(parsed)
    assert "::error file=src/a%3Ab%2Cc.py,line=5,title=SEC-01 (HIGH)::Bad%25line%0D%0A;end]" in fg
    assert "::warning file=src/w.py,line=9,title=QA-02 (MEDIUM)::Warn msg" in fg

    az = to_azure_annotations(parsed)
    assert "##vso[task.logissue type=error;sourcepath=src/a:b,c.py;linenumber=5;code=SEC-01]" in az
    assert "Bad%AZP25line%0D%0A%3Bend%5D" in az
    assert "type=warning;sourcepath=src/w.py" in az

    with pytest.raises(SarifValidationError, match="Anti-XXE"):
        parse_cobertura_xml(
            '<!DOCTYPE coverage SYSTEM "http://cobertura.sourceforge.net/xml/coverage-04.dtd">'
            '<coverage lines-valid="100" lines-covered="96" branches-valid="50" branches-covered="48"/>',
            source="external-dtd.xml",
        )
    cob = parse_cobertura_xml(
        '<coverage lines-valid="100" lines-covered="96" branches-valid="50" branches-covered="48"/>',
        source="python.xml",
    )
    assert cob.line_pct == 96.0
    assert cob.branch_pct == 96.0
    cob_rate = parse_cobertura_xml('<coverage line-rate="0.955" branch-rate="0.95"/>', "r.xml")
    assert cob_rate.line_pct == 95.5
    assert cob_rate.branch_pct == 95.0

    # Oversized coverage report (>MAX_REPORT_BYTES) and sensitive system path rejected
    with pytest.raises(SarifValidationError, match="SEC-PATH-01"):
        validate_cli_path("/etc/passwd", must_exist=False)
    with pytest.raises(SarifValidationError, match="SEC-PATH-01"):
        validate_cli_path(
            str(tmp_path / "outside.xml"), must_exist=False, base_dir=tmp_path / "sub"
        )

    lcov_path = tmp_path / "cov.info"
    lcov_path.write_text("SF:core/a.py\nLF:20\nLH:19\nBRF:10\nBRH:9\nend_of_record\n", "utf-8")
    lcov = parse_coverage_file(lcov_path)
    assert lcov.fmt == "lcov"
    assert lcov.line_pct == 95.0
    assert lcov.branch_pct == 90.0
    lcov_nob = parse_lcov_info("SF:a.py\nLF:0\nLH:0\nend_of_record\n", "empty.info")
    assert lcov_nob.line_pct == 0.0
    assert lcov_nob.branch_pct is None

    junit = parse_junit_xml(
        '<testsuites><testsuite tests="10" failures="1" errors="0" skipped="2"/></testsuites>',
        source="junit.xml",
    )
    assert junit.total == 10
    assert junit.passed == 7
    assert junit.failed == 1
    assert junit.skipped == 2
    junit_fb = parse_junit_xml(
        '<testsuite name="s"><testcase name="a"/><testcase name="b"><failure/></testcase>'
        '<testcase name="c"><skipped/></testcase></testsuite>',
        source="fb.xml",
    )
    assert junit_fb.total == 3
    assert junit_fb.passed == 1
    assert junit_fb.failed == 1
    junit_empty = parse_junit_xml('<testsuite name="empty"/>', source="e.xml")
    assert junit_empty.total == 0

    assert render_metrics_markdown(None, None) == ""
    md = render_metrics_markdown(cob, junit)
    assert "Lines `96.00%`" in md
    assert "Total `10`" in md

    gate = build_ci_gate_result(
        {
            "QA_GATE_PROVIDER": "forgejo",
            "QA_GATE_TIER": "enterprise",
            "QA_GATE_LANG": "en",
            "QA_GATE_BLAST_PLAN_TIER": "pr-targeted",
            "QA_GATE_SAVINGS_PCT": "55",
            "QA_GATE_GRAPH": "PASS",
            "QA_GATE_SKIPPED_GATES": "0",
            "QA_GATE_SARIF_PATH": ".agents/artifacts/qa-11x-audit.sarif",
            "QA_GATE_VERDICT_SHA": "abcdef012345",
            "QA_GATE_EXPORTS": ".agents/artifacts/sarif-summary.md",
            "QA_GATE_VERDICT": "PASS",
            "QA_GATE_EXIT_CODE": "0",
        },
        coverage=cob,
        tests=junit,
    )
    assert gate["schema_version"] == "1.0.0"
    assert gate["estimated_savings_pct"] == 55
    assert gate["coverage"]["line_pct"] == 96.0
    assert gate["tests"]["passed"] == 7

    xxe_payload = '<!DOCTYPE c [<!ENTITY x SYSTEM "file:///etc/passwd">]><coverage/>'
    with pytest.raises(SarifValidationError, match="Anti-XXE"):
        parse_cobertura_xml(xxe_payload, "x")
    with pytest.raises(SarifValidationError, match="missing <coverage>"):
        parse_cobertura_xml("<notcoverage/>", "bad.xml")
    with pytest.raises(SarifValidationError, match="missing line-rate"):
        parse_cobertura_xml("<coverage/>", "bad.xml")
    with pytest.raises(SarifValidationError, match="Invalid integer"):
        parse_cobertura_xml('<coverage lines-valid="abc"/>', "bad.xml")
    with pytest.raises(SarifValidationError, match="Negative metric"):
        parse_cobertura_xml('<coverage lines-valid="-1"/>', "bad.xml")
    with pytest.raises(SarifValidationError, match="Invalid floating-point"):
        parse_cobertura_xml('<coverage line-rate="abc"/>', "bad.xml")
    with pytest.raises(SarifValidationError, match="Out-of-range"):
        parse_cobertura_xml('<coverage line-rate="1.5"/>', "bad.xml")
    with pytest.raises(SarifValidationError, match="no LCOV records"):
        parse_lcov_info("random text", "bad.info")
    with pytest.raises(SarifValidationError, match="missing <testsuite>"):
        parse_junit_xml("<root/>", "bad.xml")
    with pytest.raises(SarifValidationError, match="Invalid integer field"):
        build_ci_gate_result({"QA_GATE_EXIT_CODE": "not-an-int"})


def test_req_003_degraded_json_schema_and_sec_path_01() -> None:
    """REQ-003: Rejects corrupt JSON, duplicate keys, bad SARIF schema, and traversal URIs."""
    with pytest.raises(SarifValidationError, match="Malformed JSON"):
        load_strict_json("{bad json")
    with pytest.raises(SarifValidationError, match="JSON object"):
        load_strict_json("[]")
    with pytest.raises(SarifValidationError, match="Duplicate JSON key"):
        load_strict_json('{"version": "2.1.0", "version": "2.1.0", "runs": []}')
    with pytest.raises(SarifValidationError, match="Unsupported SARIF version"):
        parse_sarif_document({"version": "2.0.0", "runs": []})
    with pytest.raises(SarifValidationError, match="'runs' list"):
        parse_sarif_document({"version": "2.1.0", "runs": {}})
    with pytest.raises(SarifValidationError, match="SARIF run entry"):
        parse_sarif_document({"version": "2.1.0", "runs": ["bad"]})
    with pytest.raises(SarifValidationError, match="rules must be a list"):
        parse_sarif_document({"version": "2.1.0", "runs": [{"tool": {"driver": {"rules": {}}}}]})
    with pytest.raises(SarifValidationError, match="results must be a list"):
        parse_sarif_document({"version": "2.1.0", "runs": [{"results": "bad"}]})
    with pytest.raises(SarifValidationError, match="result entry"):
        parse_sarif_document({"version": "2.1.0", "runs": [{"results": ["bad"]}]})
    with pytest.raises(SarifValidationError, match="Unsupported output format"):
        render_output(parse_sarif_document(_virgin_sarif()), "unknown-fmt")


@pytest.mark.parametrize(
    "bad_uri",
    [
        "",
        "src/\x00evil.py",
        "../etc/passwd",
        "src/../../secret.env",
        "/etc/passwd",
        "file:///etc/passwd",
        "C:secret.txt",
        "src\\windows.py",
        ".",
    ],
)
def test_req_003_sec_path_01_rejects_traversal_uris(bad_uri: str) -> None:
    """REQ-003: SEC-PATH-01 rejects path traversal, absolute URIs, backslashes, and NUL bytes."""
    with pytest.raises(SarifValidationError):
        sanitize_artifact_uri(bad_uri)


def test_req_003_bitbucket_truncates_over_1000_preserving_criticals() -> None:
    """REQ-003: Bitbucket Code Insights caps annotations at 1000 keeping highest severities."""
    results: list[dict[str, Any]] = [
        {
            "ruleId": f"LOW-{i}",
            "level": "note",
            "message": {"text": f"Low issue {i}"},
            "locations": [
                {
                    "physicalLocation": {
                        "artifactLocation": {"uri": f"src/file_{i}.py"},
                        "region": {"startLine": i + 1},
                    }
                }
            ],
        }
        for i in range(1005)
    ]
    results.append(
        {
            "ruleId": "CRIT-001",
            "level": "error",
            "properties": {"severity": "CRITICAL"},
            "message": {"text": "Critical auth bypass"},
            "locations": [
                {
                    "physicalLocation": {
                        "artifactLocation": {"uri": "src/auth.py"},
                        "region": {"startLine": 10},
                    }
                }
            ],
        }
    )
    parsed = parse_sarif_document({"version": "2.1.0", "runs": [{"results": results}]})
    bb = to_bitbucket_insights(parsed)
    assert bb["total_findings"] == 1006
    assert bb["truncated"] is True
    assert len(bb["annotations"]) == BITBUCKET_MAX_ANNOTATIONS
    assert bb["annotations"][0]["severity"] == "CRITICAL"
    assert "additional finding(s) omitted" in to_summary_markdown(parsed)


def test_req_002_req_004_req_007_cli_modes_and_error_paths(
    tmp_path: Path, capsys: pytest.CaptureFixture[str], monkeypatch: pytest.MonkeyPatch
) -> None:
    """REQ-002 / REQ-004 / REQ-007: Exercises all CLI modes, symlinks, and error exits."""
    sarif_file = tmp_path / "audit.sarif"
    sarif_file.write_text(json.dumps(_nominal_sarif()), encoding="utf-8")
    cob_file = tmp_path / "cov.xml"
    cob_file.write_text('<coverage lines-valid="10" lines-covered="10"/>', encoding="utf-8")
    junit_file = tmp_path / "junit.xml"
    junit_file.write_text('<testsuite tests="5" failures="0" errors="0" skipped="0"/>', "utf-8")
    vex_file = tmp_path / "vex.json"
    vex_file.write_text(json.dumps({"statements": []}), encoding="utf-8")
    att_file = tmp_path / "att.json"
    att_file.write_text(
        json.dumps(_seal_attestation({"schema_version": 1, "manifest_sha256": None})), "utf-8"
    )

    out_sast = tmp_path / "out" / "gl-sast-report.json"
    assert (
        main(
            [
                "--input",
                str(sarif_file),
                "--openvex",
                str(vex_file),
                "--coverage",
                str(cob_file),
                "--junit",
                str(junit_file),
                "--format",
                "gitlab-sast",
                "--output",
                str(out_sast),
                "--timestamp",
                "2026-12-14T10:00:00",
            ]
        )
        == 0
    )
    assert json.loads(out_sast.read_text("utf-8"))["version"] == "15.0.7"

    for fmt in (
        "gitlab-codequality",
        "bitbucket-insights",
        "summary-md",
        "forgejo-annotations",
        "azure-annotations",
    ):
        assert main(["--input", str(sarif_file), "--format", fmt]) == 0
        assert capsys.readouterr().out.strip()

    assert main(["--verify-attestation", str(att_file)]) == 0
    assert len(capsys.readouterr().out.strip()) == 12

    assert main(["--fallback-attestation", str(sarif_file)]) == 0
    assert len(capsys.readouterr().out.strip()) == 12

    gate_out = tmp_path / "ci_gate_result.json"
    monkeypatch.setenv("QA_GATE_PROVIDER", "gitlab")
    monkeypatch.setenv("QA_GATE_VERDICT", "PASS")
    monkeypatch.setenv("QA_GATE_EXIT_CODE", "0")
    emit_args = [
        "--emit-ci-result",
        str(gate_out),
        "--coverage",
        str(cob_file),
        "--junit",
        str(junit_file),
    ]
    assert main(emit_args) == 0
    assert json.loads(gate_out.read_text("utf-8"))["schema_version"] == "1.0.0"

    metrics_out = tmp_path / "metrics.md"
    assert main(["--metrics-md", str(metrics_out), "--coverage", str(cob_file)]) == 0
    assert "Lines `100.00%`" in metrics_out.read_text("utf-8")

    assert main([]) == 1
    assert "ERROR:" in capsys.readouterr().err
    assert main(["--input", str(tmp_path / "missing.sarif"), "--format", "summary-md"]) == 1
    assert "ERROR:" in capsys.readouterr().err

    symlink_in = tmp_path / "link.sarif"
    symlink_in.symlink_to(sarif_file)
    assert main(["--input", str(symlink_in), "--format", "summary-md"]) == 1
    assert "Symlink" in capsys.readouterr().err

    rel_dir = tmp_path / "real_sub"
    rel_dir.mkdir()
    (rel_dir / "f.sarif").write_text("{}", encoding="utf-8")
    link_dir = tmp_path / "link_sub"
    link_dir.symlink_to(rel_dir)
    monkeypatch.chdir(tmp_path)
    with pytest.raises(SarifValidationError, match="Symlink"):
        validate_cli_path("link_sub/f.sarif", must_exist=True)

    with pytest.raises(SarifValidationError, match="Path traversal"):
        validate_cli_path("../escape.json", must_exist=False)
    with pytest.raises(SarifValidationError, match="empty or NUL"):
        validate_cli_path("", must_exist=False)


_SYNTHETIC_SECRET_MSG = (
    "Leaked AKIAFAKETESTONLY1234 "
    "ghp_FAKE_TEST_ONLY_1234567890 "
    "postgres://fake_u:FAKE_TEST_ONLY_PG@db.local:5432/app "
    "Bearer FAKE_TEST_ONLY_BEARER_999 "
    "Authorization: FAKE_TEST_ONLY_AUTH_999 "
    "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJGQUtFX1RFU1QifQ.FAKE_TEST_ONLY_SIG_123 "
    "-----BEGIN RSA PRIVATE KEY-----\nFAKE_TEST_ONLY_PEM_BODY\n-----END RSA PRIVATE KEY-----"
)
_SYNTHETIC_LEAK_MARKERS: tuple[str, ...] = (
    "AKIAFAKETESTONLY1234",
    "ghp_FAKE_TEST_ONLY_1234567890",
    "FAKE_TEST_ONLY_PG",
    "fake_u",
    "FAKE_TEST_ONLY_BEARER_999",
    "FAKE_TEST_ONLY_AUTH_999",
    "FAKE_TEST_ONLY_SIG_123",
    "FAKE_TEST_ONLY_PEM_BODY",
    "BEGIN RSA PRIVATE KEY",
)


def _assert_redacted_output(rendered: str, leak_markers: tuple[str, ...]) -> None:
    assert "[REDACTED" in rendered
    for marker in leak_markers:
        assert marker not in rendered


def _secret_sarif_doc() -> dict[str, Any]:
    return {
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "QA-11X Security Scanner",
                        "version": "3.23.1",
                        "rules": [
                            {
                                "id": "SEC-SECRET-01",
                                "name": "Rule glpat-FAKE_TEST_ONLY_RULE_99",
                                "properties": {"severity": "CRITICAL"},
                            }
                        ],
                    }
                },
                "results": [
                    {
                        "ruleId": "SEC-SECRET-01",
                        "level": "error",
                        "message": {"text": _SYNTHETIC_SECRET_MSG},
                        "locations": [
                            {
                                "physicalLocation": {
                                    "artifactLocation": {"uri": "src/auth.py"},
                                    "region": {"startLine": 12},
                                }
                            }
                        ],
                    }
                ],
            }
        ],
    }


def _unredacted_secret_parsed() -> ParsedSarif:
    finding = NormalizedFinding(
        fingerprint="c" * 64,
        rule_id="SEC-SECRET-01",
        rule_name="Rule glpat-FAKE_TEST_ONLY_RULE_99",
        severity="CRITICAL",
        message=_SYNTHETIC_SECRET_MSG,
        file_path="src/auth.py",
        start_line=12,
        cwe_ids=("CWE-798",),
    )
    return ParsedSarif(
        tool_name="QA-11X Security Scanner",
        tool_version="3.23.1",
        findings=(finding,),
        suppressed_count=0,
    )


def test_h06_sec_06_redact_secrets_catalog_and_idempotency() -> None:
    """H-06 / SEC-06: Redacts full canonical secret catalog idempotently without false positives."""
    cases: tuple[tuple[str, str], ...] = (
        ("key AKIAFAKETESTONLY1234", "key [REDACTED]"),
        ("tok ghp_FAKE_TEST_ONLY_1234567890", "tok [REDACTED]"),
        ("pat github_pat_FAKE_TEST_ONLY_123456", "pat [REDACTED]"),
        ("gl glpat-FAKE_TEST_ONLY_12345", "gl [REDACTED]"),
        ("ai sk-FAKE_TEST_ONLY_123456", "ai [REDACTED]"),
        ("ant sk-ant-api03-FAKE_TEST_ONLY_123", "ant [REDACTED]"),
        ("slack xoxb-FAKE-TEST-ONLY-12345", "slack [REDACTED]"),
        ("slackp xoxp-FAKE-TEST-ONLY-12345", "slackp [REDACTED]"),
        ("gcp AIzaSyFAKE_TEST_ONLY_123456789", "gcp [REDACTED]"),
        (
            "pem -----BEGIN RSA PRIVATE KEY-----\nFAKE_TEST_ONLY\n-----END RSA PRIVATE KEY-----",
            "pem [REDACTED]",
        ),
        ("hdr -----BEGIN EC PRIVATE KEY-----", "hdr [REDACTED]"),
        (
            "jwt eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJGQUtFX1RFU1QifQ.FAKE_TEST_ONLY_SIG_123",
            "jwt [REDACTED]",
        ),
        ("Bearer FAKE_TEST_ONLY_BEARER_999", "Bearer [REDACTED]"),
        ("bearer FAKE_TEST_ONLY_LOWER_999", "bearer [REDACTED]"),
        ("Authorization: Bearer FAKE_TEST_ONLY_TOK_1", "Authorization: [REDACTED]"),
        ("authorization: FAKE_TEST_ONLY_RAW_2", "authorization: [REDACTED]"),
        ('{"Authorization": "FAKE_TEST_ONLY_JSON_3"}', '{"Authorization": "[REDACTED]"}'),
        (
            "postgres://fake_u:FAKE_TEST_ONLY_PG@db.local:5432/app",
            "postgres://[REDACTED]@db.local:5432/app",
        ),
        (
            "mysql://fake_u:FAKE_TEST_ONLY_MY@mysql.local:3306/app",
            "mysql://[REDACTED]@mysql.local:3306/app",
        ),
        (
            "redis://:FAKE_TEST_ONLY_RD@redis.local:6379/0",
            "redis://[REDACTED]@redis.local:6379/0",
        ),
        (
            "amqp://fake_u:FAKE_TEST_ONLY_MQ@mq.local:5672/vhost",
            "amqp://[REDACTED]@mq.local:5672/vhost",
        ),
        ("api_key=FAKE_TEST_ONLY_KV_1", "api_key=[REDACTED]"),
        ("PASSWORD=FAKE_TEST_ONLY_KV_2&user=demo", "PASSWORD=[REDACTED]&user=demo"),
    )
    for raw, expected in cases:
        redacted = redact_secrets(raw)
        assert redacted == expected
        assert redact_secrets(redacted) == expected

    benign_npm = "Basic auth check in https://registry.npmjs.org/@sinfallas/mcp-qa-11x"
    assert redact_secrets(benign_npm) == benign_npm
    benign_url = 'URL "http://example.com:8080",contact@example.com'
    assert redact_secrets(benign_url) == benign_url


def test_h06_sec_06_redacts_across_parser_all_renderers_and_ci_gate_result(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """H-06 / SEC-06: Secrets in SARIF messages/rules/env never leak into any renderer or JSON."""
    parsed = parse_sarif_document(_secret_sarif_doc())
    _assert_redacted_output(parsed.findings[0].message, _SYNTHETIC_LEAK_MARKERS)
    assert "FAKE_TEST_ONLY_RULE_99" not in parsed.findings[0].rule_name
    assert "[REDACTED]" in parsed.findings[0].rule_name

    direct = _unredacted_secret_parsed()
    direct_outputs = (
        json.dumps(to_gitlab_sast(direct, timestamp="2026-12-18T00:00:00")),
        json.dumps(to_gitlab_codequality(direct)),
        json.dumps(to_bitbucket_insights(direct)),
        to_summary_markdown(direct),
        to_forgejo_annotations(direct),
        to_azure_annotations(direct),
    )
    for rendered in direct_outputs:
        _assert_redacted_output(rendered, _SYNTHETIC_LEAK_MARKERS)
    assert "FAKE_TEST_ONLY_RULE_99" not in direct_outputs[0]

    sarif_file = tmp_path / "secret.sarif"
    sarif_file.write_text(json.dumps(_secret_sarif_doc()), encoding="utf-8")
    for fmt in (
        "gitlab-sast",
        "gitlab-codequality",
        "bitbucket-insights",
        "summary-md",
        "forgejo-annotations",
        "azure-annotations",
    ):
        assert main(["--input", str(sarif_file), "--format", fmt]) == 0
        _assert_redacted_output(capsys.readouterr().out, _SYNTHETIC_LEAK_MARKERS)

    gate = build_ci_gate_result(
        {
            "QA_GATE_SARIF_PATH": "https://u:FAKE_TEST_ONLY_GATE_1@ci.local/audit.sarif",
            "QA_GATE_VERDICT_SHA": "ghp_FAKE_TEST_ONLY_GATE_2",
            "QA_GATE_EXPORTS": "AKIAFAKETESTONLY9999",
            "QA_GATE_VERDICT": "PASS",
            "QA_GATE_EXIT_CODE": "0",
        }
    )
    gate_json = json.dumps(gate)
    _assert_redacted_output(
        gate_json,
        ("FAKE_TEST_ONLY_GATE_1", "FAKE_TEST_ONLY_GATE_2", "AKIAFAKETESTONLY9999"),
    )


def test_h06_sec_path_01_rejects_absolute_parent_symlink_paths(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """H-06 / SEC-PATH-01: Absolute CLI paths with symlinked ancestor dirs fail closed."""
    real_dir = tmp_path / "real_parent"
    nested_dir = real_dir / "sub"
    nested_dir.mkdir(parents=True)
    real_file = nested_dir / "audit.sarif"
    real_file.write_text(json.dumps(_virgin_sarif()), encoding="utf-8")

    assert validate_cli_path(str(real_file), must_exist=True) == real_file
    real_out = real_dir / "new_out" / "report.md"
    assert validate_cli_path(str(real_out), must_exist=False) == real_out

    link_dir = tmp_path / "link_parent"
    link_dir.symlink_to(real_dir, target_is_directory=True)

    with pytest.raises(SarifValidationError, match="Symlink"):
        validate_cli_path(str(link_dir / "sub" / "audit.sarif"), must_exist=True)
    with pytest.raises(SarifValidationError, match="Symlink"):
        validate_cli_path(str(link_dir / "nonexistent" / "out.json"), must_exist=False)

    assert main(["--input", str(link_dir / "sub" / "audit.sarif"), "--format", "summary-md"]) == 1
    assert "Symlink" in capsys.readouterr().err

    out_via_link = link_dir / "escaped" / "out.md"
    out_args = ["--input", str(real_file), "--format", "summary-md", "--output", str(out_via_link)]
    assert main(out_args) == 1
    assert "Symlink" in capsys.readouterr().err
    assert not (real_dir / "escaped").exists()


def test_con02_trusted_sign_attestation_hmac_and_cosign_errors(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """[CON-02] Trusted --sign-attestation seals HMAC and fails closed on missing/failing cosign."""
    from core._cosign_bundle import sign_attestation_trusted
    from core._coverage_reports import read_bounded_report_text

    att = tmp_path / "pr_verdict_attestation.json"
    att.write_text(json.dumps({"schema_version": 1, "verdict": "APTO PARA MERGE"}), "utf-8")
    monkeypatch.setenv("QA11X_ATTESTATION_KEY", "unit-hmac-secret-32-bytes-minimum")
    assert main(["--sign-attestation", str(att)]) == 0
    sealed = json.loads(att.read_text("utf-8"))
    assert len(sealed["attestation_hmac_sha256"]) == 64

    bad_att = tmp_path / "bad.json"
    bad_att.write_text("[]", "utf-8")
    with pytest.raises(SarifValidationError, match="JSON object"):
        sign_attestation_trusted(bad_att, hmac_key="k")

    key_file = tmp_path / "cosign.key"
    key_file.write_text("FAKE_TEST_ONLY_KEY", "utf-8")
    monkeypatch.setattr("shutil.which", lambda _name: None)
    with pytest.raises(SarifValidationError, match="Cosign binary unavailable"):
        sign_attestation_trusted(att, key_path=key_file)

    bad_utf8 = tmp_path / "bad.xml"
    bad_utf8.write_bytes(b"\xff\xfe<coverage/>")
    with pytest.raises(SarifValidationError, match="Invalid UTF-8"):
        read_bounded_report_text(bad_utf8)


def test_con02_trusted_sign_attestation_cosign_invocations_and_size_cap(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """[CON-02 / CON-24] Cover cosign sign-blob fail/pass paths and bounded report size guard."""
    import base64
    import subprocess

    from core import _coverage_reports as cov_mod
    from core._cosign_bundle import sign_attestation_trusted

    att = tmp_path / "pr_verdict_attestation.json"
    att_bytes = json.dumps({"schema_version": 1, "verdict": "OK"}).encode("utf-8")
    att.write_bytes(att_bytes)
    key_file = tmp_path / "cosign.key"
    key_file.write_text("FAKE_TEST_ONLY_KEY", "utf-8")
    monkeypatch.setattr("shutil.which", lambda _name: "/usr/bin/cosign")
    monkeypatch.setenv("COSIGN_PASSWORD", "test-pass")

    def _fail_run(*_args: object, **_kwargs: object) -> subprocess.CompletedProcess[str]:
        return subprocess.CompletedProcess(args=["cosign"], returncode=2, stdout="", stderr="err")

    monkeypatch.setattr("subprocess.run", _fail_run)
    with pytest.raises(SarifValidationError, match="Trusted cosign sign-blob failed"):
        sign_attestation_trusted(att, key_path=key_file)

    def _ok_run(cmd: list[str], **_kwargs: object) -> subprocess.CompletedProcess[str]:
        bundle_dest = Path(cmd[cmd.index("--bundle") + 1])
        digest_b64 = base64.b64encode(hashlib.sha256(att_bytes).digest()).decode("ascii")
        bundle = {
            "mediaType": "application/vnd.dev.sigstore.bundle.v0.3+json",
            "messageSignature": {
                "messageDigest": {"algorithm": "SHA2_256", "digest": digest_b64},
                "signature": base64.b64encode(b"FAKE_TEST_SIG").decode("ascii"),
            },
        }
        bundle_dest.write_text(json.dumps(bundle), encoding="utf-8")
        return subprocess.CompletedProcess(args=cmd, returncode=0, stdout="", stderr="")

    monkeypatch.setattr("subprocess.run", _ok_run)
    out = sign_attestation_trusted(att, key_path=key_file)
    assert out is not None
    assert out.is_file()

    big = tmp_path / "big.xml"
    big.write_bytes(b"a" * 32)
    monkeypatch.setattr(cov_mod, "MAX_REPORT_BYTES", 16)
    with pytest.raises(SarifValidationError, match="exceeds maximum allowed size"):
        cov_mod.read_bounded_report_text(big)
