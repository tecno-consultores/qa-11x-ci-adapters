# SPDX-License-Identifier: MIT
# Copyright (C) 2026 Jesus Palencia <sinfallas@gmail.com> (Creado en Tecno Consultores)
"""High-precision boundary and mutation-killing tests across core/ modules (REQ-002, REQ-003..REQ-007)."""

from __future__ import annotations

import hashlib
import json
from pathlib import Path
from typing import Any

import pytest

from core._coverage_reports import (
    MutationSummary,
    parse_cobertura_xml,
    parse_lcov_info,
    parse_mutation_summary,
)
from core.sarif_to_ci import (
    ADAPTERS_VERSION,
    BITBUCKET_MAX_ANNOTATIONS,
    SUMMARY_MAX_ROWS,
    NormalizedFinding,
    ParsedSarif,
    SarifValidationError,
    build_ci_gate_result,
    compute_fallback_attestation_sha,
    load_openvex_not_affected,
    merge_sarif_documents,
    parse_junit_xml,
    parse_sarif_document,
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
from core.validate_adapters import (
    AuditFinding,
    check_checkout_persist_credentials,
    check_ci_shell_escape,
    check_docker_hardening,
    check_fleet_lock_parity,
    check_inline_flow_duplicate_keys,
)


def test_req_005_yaml_flow_comments_quotes_nesting_and_block_scalars() -> None:
    """REQ-005 / REQ-007: Kills mutants in core/_yaml_flow.py comment/quote/scope scanner."""
    lines = [
        'env: {k: "val#1", k: "val#2"} # {ignored: 1, ignored: 2}',
        "single: {'a#b': 'x#y', 'a#b': 'z'}",
        "url_map: {u: https://example.com:8080, u: other}",
        "nested_list: {a: [{x: 1, x: 2}], b: [1, 2], a: 3}",
        "unmatched: } {m: 1, m: 2}",
        "steps:",
        "  - run: |",
        "      # blank and comment inside block scalar",
        "",
        "      {blk: 1, blk: 2}",
        "  script: |",
        "    {blk2: 1, blk2: 2}",
        "  after: {dup: 1, dup: 2}",
    ]
    hits = check_inline_flow_duplicate_keys("flow.yml", lines)
    assert [(h.file, h.line, h.rule_id, h.message) for h in hits] == [
        ("flow.yml", 1, "ADAPTER-YAML-DUP-KEY", "Duplicate flow-mapping key 'k'."),
        ("flow.yml", 2, "ADAPTER-YAML-DUP-KEY", "Duplicate flow-mapping key 'a#b'."),
        ("flow.yml", 3, "ADAPTER-YAML-DUP-KEY", "Duplicate flow-mapping key 'u'."),
        ("flow.yml", 4, "ADAPTER-YAML-DUP-KEY", "Duplicate flow-mapping key 'x'."),
        ("flow.yml", 4, "ADAPTER-YAML-DUP-KEY", "Duplicate flow-mapping key 'a'."),
        ("flow.yml", 5, "ADAPTER-YAML-DUP-KEY", "Duplicate flow-mapping key 'm'."),
        ("flow.yml", 13, "ADAPTER-YAML-DUP-KEY", "Duplicate flow-mapping key 'dup'."),
    ]


def test_req_005_yaml_flow_quoted_colon_and_escape_semantics() -> None:
    """REQ-005 / REQ-007: Verifies quoted colons, single-quote literal backslash & double escape."""
    lines = [
        'q1: {"a:b": 1, "a:b": 2}',
        r"q2: {'a\': 1, 'a\': 2}",
        r'q3: {"a\"b": 1, "a\"b": 2}',
        "clean: {a: [1, 2], b: {c: 3}}",
    ]
    hits = check_inline_flow_duplicate_keys("q.yml", lines)
    assert [(h.line, h.message) for h in hits] == [
        (1, "Duplicate flow-mapping key 'a:b'."),
        (2, r"Duplicate flow-mapping key 'a\'."),
        (3, "Duplicate flow-mapping key 'a\"b'."),
    ]


def test_req_003_sarif_parser_exact_r6_boundaries_and_tool_meta_fallback() -> None:
    """REQ-003 / REQ-007: Kills boundary mutants in core/_sarif_parser.py severity & metadata."""
    doc: dict[str, Any] = {
        "version": "2.1.0",
        "runs": [
            {"tool": "bad", "results": []},
            {
                "tool": {
                    "driver": {
                        "name": "Scanner Two",
                        "version": "   ",
                        "rules": [
                            "ignore-non-dict",
                            {"id": 123},
                            {
                                "id": "R-RULE-INFO",
                                "name": "RuleInfo",
                                "properties": {
                                    "severity": "INFO",
                                    "tags": ["cwe-89", "external/cwe-89", "misc"],
                                },
                            },
                            {
                                "id": "R-RULE-ERR",
                                "defaultConfiguration": {"level": "error"},
                            },
                            {"id": "R-90", "properties": {"security-severity": "9.0"}},
                            {"id": "R-899", "properties": {"security-severity": "8.99"}},
                            {"id": "R-70", "properties": {"security-severity": "7.0"}},
                            {"id": "R-699", "properties": {"security-severity": "6.99"}},
                            {"id": "R-40", "properties": {"security-severity": "4.0"}},
                            {"id": "R-399", "properties": {"security-severity": "3.99"}},
                            {"id": "R-BOOL", "properties": {"security-severity": True}},
                        ],
                    }
                },
                "results": [
                    {
                        "ruleId": "R-RULE-INFO",
                        "message": {"text": "   "},
                        "locations": [
                            {
                                "physicalLocation": {
                                    "artifactLocation": {"uri": "./src//b.py"},
                                    "region": {"startLine": True},
                                }
                            }
                        ],
                    },
                    {
                        "ruleId": "R-RULE-ERR",
                        "partialFingerprints": {"primaryLocationLineHash": "  fp-trimmed  "},
                        "suppressions": [{"status": " REJECTED "}],
                        "locations": [
                            {
                                "physicalLocation": {
                                    "artifactLocation": {"uri": "src/a.py"},
                                    "region": {"startLine": 0},
                                }
                            }
                        ],
                    },
                    {"ruleId": "R-90", "locations": []},
                    {
                        "ruleId": "R-899",
                        "suppressions": [{"status": "rejected"}, {"status": "underReview"}],
                        "locations": [],
                    },
                    {"ruleId": "R-70", "locations": []},
                    {"ruleId": "R-699", "locations": []},
                    {"ruleId": "R-40", "locations": []},
                    {"ruleId": "R-399", "locations": []},
                    {"ruleId": "R-BOOL", "level": "warning", "locations": []},
                    {"ruleId": "", "level": "unknown-lvl", "locations": []},
                ],
            },
        ],
    }
    parsed = parse_sarif_document(doc)
    assert parsed.tool_name == "Scanner Two"
    assert parsed.tool_version == ADAPTERS_VERSION
    assert parsed.suppressed_count == 1
    by_rule = {f.rule_id: f for f in parsed.findings}
    assert by_rule["R-RULE-INFO"].severity == "LOW"
    assert by_rule["R-RULE-INFO"].rule_name == "RuleInfo"
    assert by_rule["R-RULE-INFO"].message == "Rule R-RULE-INFO violation"
    assert by_rule["R-RULE-INFO"].file_path == "src/b.py"
    assert by_rule["R-RULE-INFO"].start_line == 1
    assert by_rule["R-RULE-INFO"].cwe_ids == ("CWE-89",)
    assert by_rule["R-RULE-ERR"].severity == "HIGH"
    assert by_rule["R-RULE-ERR"].fingerprint == "fp-trimmed"
    assert by_rule["R-RULE-ERR"].start_line == 1
    assert by_rule["R-90"].severity == "CRITICAL"
    assert by_rule["R-70"].severity == "HIGH"
    assert by_rule["R-699"].severity == "MEDIUM"
    assert by_rule["R-40"].severity == "MEDIUM"
    assert by_rule["R-399"].severity == "LOW"
    assert by_rule["R-BOOL"].severity == "MEDIUM"
    assert by_rule["QA-11X-UNKNOWN"].severity == "LOW"
    assert by_rule["QA-11X-UNKNOWN"].rule_name == "QA-11X-UNKNOWN"


def test_req_003_sarif_dedup_symmetry_vex_cwe_and_fallback_hash() -> None:
    """REQ-003 / REQ-007: Verifies symmetric multi-SARIF dedup, CWE VEX filter & sort order."""
    shared_fp = hashlib.sha256(b"SEC-1|src/x.py|5").hexdigest()
    doc_hi: dict[str, Any] = {
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "A",
                        "version": "1.0",
                        "rules": [
                            {"id": "SEC-1", "properties": {"tags": ["cwe-89", "misc"]}},
                            {"id": "SEC-VEX", "properties": {"tags": ["cwe-79"]}},
                        ],
                    }
                },
                "results": [
                    {
                        "ruleId": "SEC-1",
                        "properties": {"severity": "CRITICAL"},
                        "message": {"text": "High prio"},
                        "locations": [
                            {
                                "physicalLocation": {
                                    "artifactLocation": {"uri": "src/x.py"},
                                    "region": {"startLine": 5},
                                }
                            }
                        ],
                    },
                    {
                        "ruleId": "SEC-VEX",
                        "level": "error",
                        "message": {"text": "Filtered by CWE-79"},
                        "locations": [],
                    },
                ],
            }
        ],
    }
    doc_lo: dict[str, Any] = {
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "B",
                        "version": "2.0",
                        "rules": [{"id": "SEC-1", "properties": {"tags": ["cwe-20"]}}],
                    }
                },
                "results": [
                    {
                        "ruleId": "SEC-1",
                        "properties": {"severity": "LOW"},
                        "partialFingerprints": {"primaryLocationLineHash": shared_fp},
                        "message": {"text": "Low prio"},
                        "locations": [
                            {
                                "physicalLocation": {
                                    "artifactLocation": {"uri": "src/x.py"},
                                    "region": {"startLine": 5},
                                }
                            }
                        ],
                    }
                ],
            }
        ],
    }
    ab = merge_sarif_documents([doc_hi, doc_lo], vex_not_affected=frozenset({"CWE-79"}))
    ba = merge_sarif_documents([doc_lo, doc_hi], vex_not_affected=frozenset({"CWE-79"}))
    assert ab.suppressed_count == 1
    assert ba.suppressed_count == 1
    assert ab.findings == ba.findings
    assert len(ab.findings) == 1
    assert ab.findings[0].severity == "CRITICAL"
    assert ab.findings[0].message == "High prio"
    assert ab.findings[0].cwe_ids == ("CWE-20", "CWE-89")


def test_req_003_security_uri_vex_symlink_and_attestation_boundaries(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """REQ-003 / REQ-007: Kills mutants in core/_sarif_security.py URI/VEX/R1/fallback paths."""
    assert sanitize_artifact_uri("./src//pkg/app.py") == "src/pkg/app.py"
    for bad_uri in ("", "a\x00b", "file:///etc/passwd", r"src\a.py", "C:src/a.py", "src/%2e%2e/x"):
        with pytest.raises(SarifValidationError):
            sanitize_artifact_uri(bad_uri)

    real_dir = tmp_path / "real"
    real_dir.mkdir()
    target = real_dir / "data.json"
    target.write_text("{}", encoding="utf-8")
    link_dir = tmp_path / "link_dir"
    link_dir.symlink_to(real_dir, target_is_directory=True)
    monkeypatch.chdir(tmp_path)
    with pytest.raises(SarifValidationError, match="Symlink"):
        validate_cli_path("link_dir/data.json", must_exist=True)

    vex_path = tmp_path / "sample.openvex.json"
    vex_doc = {
        "statements": [
            {"status": "affected", "vulnerability": {"name": "CVE-KEEP"}},
            {"status": "not_affected", "vulnerability": "not-a-dict"},
            {
                "status": " NOT_AFFECTED ",
                "vulnerability": {
                    "name": "   ",
                    "id": "ghsa-1",
                    "aliases": ["  ", 42, "cve-2026-1"],
                },
            },
        ]
    }
    vex_path.write_text(json.dumps(vex_doc), encoding="utf-8")
    assert load_openvex_not_affected(vex_path) == frozenset({"GHSA-1", "CVE-2026-1"})

    manifest_sha = "a" * 64
    core_att = {"manifest_sha256": manifest_sha, "schema_version": 1, "verdict": ""}
    canonical = json.dumps(core_att, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    att_sha = hashlib.sha256(canonical.encode()).hexdigest()
    att_file = tmp_path / "att.json"
    att_file.write_text(
        json.dumps({**core_att, "attestation_sha256": att_sha}),
        encoding="utf-8",
    )
    verified = verify_pr_verdict_attestation(att_file)
    assert verified.verdict == "UNKNOWN"
    assert verified.manifest_sha256 == manifest_sha
    assert verified.short_sha == att_sha[:12]
    assert verified.hmac_verified is False

    f1 = tmp_path / "b.txt"
    f2 = tmp_path / "a.txt"
    f1.write_text("one", encoding="utf-8")
    f2.write_text("two", encoding="utf-8")
    assert compute_fallback_attestation_sha([f1, f2]) == compute_fallback_attestation_sha([f2, f1])
    with pytest.raises(SarifValidationError, match="At least one"):
        compute_fallback_attestation_sha([])


def test_req_004_coverage_junit_exact_dicts_comments_and_boundaries() -> None:
    """REQ-004 / REQ-007: Kills boundary & serialization mutants in core/_coverage_reports.py."""
    comment = '<!-- <coverage line-rate="0.0"/> -->'
    doctype = '<!DOCTYPE coverage SYSTEM "http://example.com/cobertura.dtd">'
    with pytest.raises(SarifValidationError, match="Anti-XXE"):
        parse_cobertura_xml(doctype + "<coverage line-rate='0.0'/>", source="dtd.xml")
    raw_cob = comment + "<coverage line-rate='0.0' branch-rate='1.0'/>"
    cob = parse_cobertura_xml(raw_cob, source="sq.xml")
    assert cob.to_dict() == {
        "format": "cobertura",
        "source": "sq.xml",
        "line_pct": 0.0,
        "branch_pct": 100.0,
        "lines_covered": 0,
        "lines_valid": 0,
        "branches_covered": 0,
        "branches_valid": 0,
    }

    counted = parse_cobertura_xml(
        '<coverage lines-covered="3" lines-valid="4" line-rate="0.1"/>',
        source="cnt.xml",
    )
    assert counted.line_pct == 75.0

    lcov_zero = parse_lcov_info("SF:x.py\nLF:0\nLH:0\nBRF:4\nBRH:3\nend_of_record\n", "z.info")
    assert lcov_zero.line_pct == 0.0
    assert lcov_zero.branch_pct == 75.0
    lcov_no_br = parse_lcov_info("SF:x.py\nLF:4\nLH:3\nend_of_record\n", "x.info")
    assert "Branches `N/A`" in render_metrics_markdown(lcov_no_br, None)

    multi_junit = parse_junit_xml(
        '<testsuites><testsuite tests="3" failures="2" errors="2" skipped="1"/>'
        '<testsuite tests="1" failures="0" errors="0" skipped="0"/></testsuites>',
        source="multi.xml",
    )
    assert multi_junit.to_dict() == {
        "source": "multi.xml",
        "total": 4,
        "passed": 0,
        "failed": 2,
        "errors": 2,
        "skipped": 1,
    }
    assert "Total `4`" in render_metrics_markdown(None, multi_junit)

    fb_xml = (
        '<testsuite tests="0"><testcase name="ok"/>'
        '<testcase name="f"><failure/></testcase>'
        '<testcase name="s"><skipped/></testcase></testsuite>'
    )
    fb_junit = parse_junit_xml(fb_xml, source="fb.xml")
    assert fb_junit.to_dict() == {
        "source": "fb.xml",
        "total": 3,
        "passed": 1,
        "failed": 1,
        "errors": 0,
        "skipped": 1,
    }
    empty_junit = parse_junit_xml('<testsuite tests="0"/>', source="empty.xml")
    assert empty_junit.total == 0
    assert empty_junit.passed == 0


def test_req_004_coverage_errors_and_ci_gate_result_serialization() -> None:
    """REQ-004 / REQ-007: Verifies XXE/rate rejection and exact ci_gate_result.json dicts."""
    for bad_rate in ("-0.01", "1.01", "nan", "inf"):
        with pytest.raises(SarifValidationError, match="Out-of-range"):
            parse_cobertura_xml(f'<coverage line-rate="{bad_rate}"/>', "bad.xml")

    for bad_xml in (
        "<!ELEMENT foo ANY><coverage line-rate='1.0'/>",
        "<!ATTLIST foo bar CDATA #IMPLIED><coverage line-rate='1.0'/>",
    ):
        with pytest.raises(SarifValidationError, match="Anti-XXE"):
            parse_cobertura_xml(bad_xml, "xxe.xml")

    defaults = build_ci_gate_result({})
    assert defaults == {
        "schema_version": "1.0.0",
        "provider": "local",
        "tier": "standard",
        "lang": "auto",
        "blast_plan_tier": "pr-targeted",
        "estimated_savings_pct": 0,
        "graph": "SKIPPED",
        "skipped_gates": 0,
        "sarif_path": "",
        "verdict_sha": "",
        "exports": "",
        "verdict": "FAIL",
        "exit_code": 1,
    }
    cov = parse_lcov_info("SF:a.py\nLF:2\nLH:2\nend_of_record\n", "a.info")
    tests = parse_junit_xml('<testsuite tests="2" failures="0"/>', "j.xml")
    full = build_ci_gate_result({"QA_GATE_VERDICT": "PASS", "QA_GATE_EXIT_CODE": "0"}, cov, tests)
    assert full["coverage"] == cov.to_dict()
    assert full["tests"] == tests.to_dict()
    assert full["verdict"] == "PASS"
    assert full["exit_code"] == 0


def test_req_003_renderers_exact_metadata_truncation_and_summary_boundary() -> None:
    """REQ-003 / REQ-007: Kills mutants in core/_sarif_renderers.py boundaries & metadata."""
    long_msg = "M" * 500
    items = [
        {
            "ruleId": f"R-{i:02d}",
            "level": "note",
            "message": {"text": long_msg if i == 0 else f"msg|pipe\nline {i}"},
            "locations": [
                {
                    "physicalLocation": {
                        "artifactLocation": {"uri": f"f{i:02d}.py"},
                        "region": {"startLine": 1},
                    }
                }
            ],
        }
        for i in range(SUMMARY_MAX_ROWS)
    ]
    doc25: dict[str, Any] = {
        "version": "2.1.0",
        "runs": [{"tool": {"driver": {"name": "!!!"}}, "results": items}],
    }
    parsed25 = parse_sarif_document(doc25)
    sast = to_gitlab_sast(parsed25, timestamp="2026-12-14T00:00:00")
    assert sast["scan"]["scanner"]["id"] == "qa_11x"
    assert sast["scan"]["analyzer"]["id"] == "qa-11x-ci-adapters"
    assert sast["scan"]["analyzer"]["version"] == ADAPTERS_VERSION

    md25 = to_summary_markdown(parsed25)
    assert "omitted from compact summary" not in md25
    assert r"msg\|pipe line 1" in md25

    cq = to_gitlab_codequality(parsed25)
    assert cq[1]["severity"] == "minor"
    assert cq[1]["location"] == {"path": "f01.py", "lines": {"begin": 1}}

    bb = to_bitbucket_insights(parsed25)
    assert bb["report"]["result"] == "PASSED"
    assert len(bb["annotations"][0]["summary"]) == 450
    assert len(bb["annotations"][0]["external_id"]) == 40
    assert bb["report"]["data"][3] == {"title": "Low", "type": "NUMBER", "value": 25}


def test_req_005_adapter_docker_and_fleet_parity_edge_cases(tmp_path: Path) -> None:
    """REQ-005 / REQ-007: Kills edge-case mutants in _adapter_rules, _docker_rules, _fleet_parity."""
    eof_checkout = ["steps:", "  - uses: actions/checkout@" + "a" * 40]
    eof_hits = check_checkout_persist_credentials("eof.yml", eof_checkout)
    assert len(eof_hits) == 1
    assert eof_hits[0].rule_id == "SEC-CI-ARTIPACKED-01"

    escaped_ok = ["steps:", r'  - run: echo "\$$SAFE"']
    assert check_ci_shell_escape("esc.yml", escaped_ok) == []

    compose_partial = [
        "services:",
        "  no-restart:",
        "    memory: 256m",
        "    cpus: 1.0",
        "    pids_limit: 64",
        "  no-pids:",
        '    restart: "no"',
        "    mem_limit: 256m",
        "    cpus: 1.0",
    ]
    d_hits = check_docker_hardening("docker-compose.yml", compose_partial)
    assert len(d_hits) == 2
    assert 'restart: "no"' in d_hits[0].message
    assert "mem_limit/cpus/pids_limit" in d_hits[1].message

    digest = "sha256:" + "9" * 64
    lock = tmp_path / "fleet.lock.json"
    lock_doc = {
        "schema_version": "1.0",
        "images": [{"repo": "sinfallas/base-bash-qa", "tag": "latest", "digest": digest}],
    }
    lock.write_text(json.dumps(lock_doc), encoding="utf-8")
    ok_file = tmp_path / "ok.yml"
    ok_file.write_text(
        f"a: sinfallas/base-bash-qa@{digest}\nb: sinfallas/base-bash-qa:latest@{digest}\n",
        encoding="utf-8",
    )
    missing_file = tmp_path / "does_not_exist.yml"
    assert check_fleet_lock_parity(tmp_path, lock, [ok_file, missing_file]) == []


def _four_level_parsed() -> ParsedSarif:
    return ParsedSarif(
        tool_name="My--Scan v2!",
        tool_version="3.23.1",
        findings=(
            NormalizedFinding(
                fingerprint="f" * 44,
                rule_id="R1:2,3;4]5",
                rule_name="Crit Rule",
                severity="CRITICAL",
                message="m%1\r\n;]|x",
                file_path="a%b:c,d;e]f.py",
                start_line=7,
                cwe_ids=("CWE-89",),
            ),
            NormalizedFinding("h" * 40, "R-HI", "High Rule", "HIGH", "hi msg", "h.py", 2, ()),
            NormalizedFinding("m" * 40, "R-MED", "Med Rule", "MEDIUM", "med msg", "m.py", 3, ()),
            NormalizedFinding("l" * 40, "R-LOW", "Low Rule", "LOW", "low msg", "l.py", 4, ()),
        ),
        suppressed_count=2,
    )


def test_req_003_renderers_exact_gitlab_and_bitbucket_contracts() -> None:
    """REQ-003 / REQ-007: Exact schema equality kills mutants in GitLab & Bitbucket renderers."""
    parsed = _four_level_parsed()
    sast = to_gitlab_sast(parsed, timestamp="2026-12-14T12:00:00")
    assert sast == {
        "version": "15.2.5",
        "vulnerabilities": [
            {
                "id": "f" * 44,
                "category": "sast",
                "name": "Crit Rule",
                "description": "m%1\r\n;]|x",
                "severity": "Critical",
                "location": {"file": "a%b:c,d;e]f.py", "start_line": 7},
                "identifiers": [
                    {"type": "qa_11x_rule", "name": "R1:2,3;4]5", "value": "R1:2,3;4]5"},
                    {"type": "cwe", "name": "CWE-89", "value": "89"},
                ],
            },
            {
                "id": "h" * 40,
                "category": "sast",
                "name": "High Rule",
                "description": "hi msg",
                "severity": "High",
                "location": {"file": "h.py", "start_line": 2},
                "identifiers": [{"type": "qa_11x_rule", "name": "R-HI", "value": "R-HI"}],
            },
            {
                "id": "m" * 40,
                "category": "sast",
                "name": "Med Rule",
                "description": "med msg",
                "severity": "Medium",
                "location": {"file": "m.py", "start_line": 3},
                "identifiers": [{"type": "qa_11x_rule", "name": "R-MED", "value": "R-MED"}],
            },
            {
                "id": "l" * 40,
                "category": "sast",
                "name": "Low Rule",
                "description": "low msg",
                "severity": "Low",
                "location": {"file": "l.py", "start_line": 4},
                "identifiers": [{"type": "qa_11x_rule", "name": "R-LOW", "value": "R-LOW"}],
            },
        ],
        "scan": {
            "analyzer": {
                "id": "qa-11x-ci-adapters",
                "name": "QA-11X CI Adapters",
                "vendor": {"name": "Tecno Consultores"},
                "version": ADAPTERS_VERSION,
            },
            "scanner": {
                "id": "my--scan_v2",
                "name": "My--Scan v2!",
                "vendor": {"name": "Tecno Consultores"},
                "version": "3.23.1",
            },
            "type": "sast",
            "status": "success",
            "start_time": "2026-12-14T12:00:00",
            "end_time": "2026-12-14T12:00:00",
        },
    }
    auto_sast = to_gitlab_sast(parsed)
    assert len(auto_sast["scan"]["start_time"]) == 19
    assert auto_sast["scan"]["start_time"] == auto_sast["scan"]["end_time"]

    assert to_gitlab_codequality(parsed) == [
        {
            "description": "[R1:2,3;4]5] m%1\r\n;]|x",
            "check_name": "R1:2,3;4]5",
            "fingerprint": "f" * 44,
            "severity": "blocker",
            "location": {"path": "a%b:c,d;e]f.py", "lines": {"begin": 7}},
        },
        {
            "description": "[R-HI] hi msg",
            "check_name": "R-HI",
            "fingerprint": "h" * 40,
            "severity": "critical",
            "location": {"path": "h.py", "lines": {"begin": 2}},
        },
        {
            "description": "[R-MED] med msg",
            "check_name": "R-MED",
            "fingerprint": "m" * 40,
            "severity": "major",
            "location": {"path": "m.py", "lines": {"begin": 3}},
        },
        {
            "description": "[R-LOW] low msg",
            "check_name": "R-LOW",
            "fingerprint": "l" * 40,
            "severity": "minor",
            "location": {"path": "l.py", "lines": {"begin": 4}},
        },
    ]

    bb = to_bitbucket_insights(parsed)
    assert bb == {
        "report": {
            "title": "QA-11X Security & Quality Gate",
            "details": "Active findings: 4 (CRITICAL=1, HIGH=1, MEDIUM=1, LOW=1, suppressed=2).",
            "report_type": "SECURITY",
            "reporter": "qa-11x-ci-adapters",
            "result": "FAILED",
            "data": [
                {"title": "Critical", "type": "NUMBER", "value": 1},
                {"title": "High", "type": "NUMBER", "value": 1},
                {"title": "Medium", "type": "NUMBER", "value": 1},
                {"title": "Low", "type": "NUMBER", "value": 1},
                {"title": "Suppressed", "type": "NUMBER", "value": 2},
                {"title": "Truncated", "type": "BOOLEAN", "value": False},
            ],
        },
        "annotations": [
            {
                "external_id": "f" * 40,
                "annotation_type": "VULNERABILITY",
                "severity": "CRITICAL",
                "summary": "[R1:2,3;4]5] m%1\r\n;]|x",
                "path": "a%b:c,d;e]f.py",
                "line": 7,
                "result": "FAILED",
            },
            {
                "external_id": "h" * 40,
                "annotation_type": "VULNERABILITY",
                "severity": "HIGH",
                "summary": "[R-HI] hi msg",
                "path": "h.py",
                "line": 2,
                "result": "FAILED",
            },
            {
                "external_id": "m" * 40,
                "annotation_type": "VULNERABILITY",
                "severity": "MEDIUM",
                "summary": "[R-MED] med msg",
                "path": "m.py",
                "line": 3,
                "result": "PASSED",
            },
            {
                "external_id": "l" * 40,
                "annotation_type": "VULNERABILITY",
                "severity": "LOW",
                "summary": "[R-LOW] low msg",
                "path": "l.py",
                "line": 4,
                "result": "PASSED",
            },
        ],
        "truncated": False,
        "total_findings": 4,
    }
    hi_only = ParsedSarif("S", "1", (parsed.findings[1],), 0)
    crit_only = ParsedSarif("S", "1", (parsed.findings[0],), 0)
    assert to_bitbucket_insights(hi_only)["report"]["result"] == "FAILED"
    assert to_bitbucket_insights(crit_only)["report"]["result"] == "FAILED"
    exact_cap = ParsedSarif("S", "1", (parsed.findings[3],) * BITBUCKET_MAX_ANNOTATIONS, 0)
    assert to_bitbucket_insights(exact_cap)["truncated"] is False


def test_req_004_renderers_exact_markdown_annotations_and_dispatch() -> None:
    """REQ-004 / REQ-007: Exact Markdown, Forgejo/Azure escaping & render_output dispatch."""
    parsed = _four_level_parsed()
    pair = ParsedSarif("Scan", "1.2", (parsed.findings[0], parsed.findings[2]), 1)
    assert to_forgejo_annotations(pair) == (
        "::error file=a%25b%3Ac%2Cd;e]f.py,line=7,"
        "title=R1%3A2%2C3;4]5 (CRITICAL)::m%251%0D%0A;]|x\n"
        "::warning file=m.py,line=3,title=R-MED (MEDIUM)::med msg\n"
    )
    assert to_azure_annotations(pair) == (
        "##vso[task.logissue type=error;sourcepath=a%AZP25b:c,d%3Be%5Df.py;"
        "linenumber=7;code=R1:2,3%3B4%5D5][CRITICAL%5D m%AZP251%0D%0A%3B%5D|x\n"
        "##vso[task.logissue type=warning;sourcepath=m.py;"
        "linenumber=3;code=R-MED][MEDIUM%5D med msg\n"
    )

    empty = ParsedSarif("Scan", "1.2", (), 0)
    assert to_forgejo_annotations(empty) == ""
    assert to_azure_annotations(empty) == ""
    assert to_summary_markdown(empty) == (
        "#### SARIF Findings Summary (Scan 1.2)\n"
        "\n"
        "| Severity | Count |\n"
        "| :--- | ---: |\n"
        "| CRITICAL | 0 |\n"
        "| HIGH | 0 |\n"
        "| MEDIUM | 0 |\n"
        "| LOW | 0 |\n"
        "| Suppressed | 0 |\n"
        "| **Total Active** | **0** |\n"
    )

    cov = parse_lcov_info("SF:a.py\nLF:2\nLH:2\nend_of_record\n", "a.info")
    tests = parse_junit_xml('<testsuite tests="2" failures="0"/>', "j.xml")
    single = ParsedSarif("Scan", "1.2", (parsed.findings[0],), 1)
    assert to_summary_markdown(single, coverage=cov, tests=tests) == (
        "#### SARIF Findings Summary (Scan 1.2)\n"
        "\n"
        "| Severity | Count |\n"
        "| :--- | ---: |\n"
        "| CRITICAL | 1 |\n"
        "| HIGH | 0 |\n"
        "| MEDIUM | 0 |\n"
        "| LOW | 0 |\n"
        "| Suppressed | 1 |\n"
        "| **Total Active** | **1** |\n"
        "\n"
        "| Severity | Rule | Location | Message |\n"
        "| :--- | :--- | :--- | :--- |\n"
        "| CRITICAL | `R1:2,3;4]5` | `a%b:c,d;e]f.py:7` | m%1  ;]\\|x |\n"
        "\n"
        "#### Coverage & Test Summary\n"
        "\n"
        "| Metric | Value |\n"
        "| :--- | :--- |\n"
        "| Coverage (lcov) | Lines `100.00%`, Branches `N/A` (`a.info`) |\n"
        "| JUnit Tests | Total `2` (passed `2`, failed `0`, errors `0`, skipped `0`) |\n"
    )

    over = ParsedSarif("Scan", "1.2", (parsed.findings[3],) * (SUMMARY_MAX_ROWS + 1), 0)
    assert to_summary_markdown(over).endswith(
        "\n_...and 1 additional finding(s) omitted from compact summary._\n"
    )

    for fmt in ("gitlab-sast", "gitlab-codequality", "bitbucket-insights"):
        out = render_output(pair, fmt, timestamp="2026-12-14T12:00:00")
        assert out.endswith("\n")
        assert json.loads(out) is not None
    expected_md = to_summary_markdown(pair, coverage=cov, tests=tests)
    assert render_output(pair, "summary-md", metrics=(cov, tests)) == expected_md
    assert render_output(pair, "forgejo-annotations") == to_forgejo_annotations(pair)
    assert render_output(pair, "azure-annotations") == to_azure_annotations(pair)
    with pytest.raises(SarifValidationError, match="Unsupported output format: 'nope'"):
        render_output(pair, "nope")


def test_req_005_docker_hardening_exact_findings_and_section_reset() -> None:
    """REQ-005 / REQ-007: Kills mutants in core/_docker_rules.py controls & top-level resets."""
    lines = [
        "# /var/run/docker.sock",
        "# ipc: host",
        "volumes:",
        "  ignored-vol:",
        "    driver: local",
        "services:",
        "  good:",
        '    restart: "no" # ephemeral',
        "    mem_limit: 512m",
        "    cpus: 1.0",
        "    pids_limit: 128",
        "  no-mem:",
        '    restart: "no"',
        "    cpus: 1.0",
        "    pids_limit: 64",
        "  no-cpu:",
        '    restart: "no"',
        "    mem_limit: 256m",
        "    pids_limit: 64",
        "  bare:",
        "    image: alpine",
        "    volumes:",
        "      - /var/run/docker.sock:/var/run/docker.sock",
        "    ipc: host",
        "networks:",
        "  net1:",
        "    driver: bridge",
    ]
    msg = "Service 'bare' missing required hardening: restart: \"no\", mem_limit/cpus/pids_limit."
    assert check_docker_hardening("c.yml", lines) == [
        AuditFinding(
            "c.yml",
            23,
            "QA-DOCKER-LOOP-01",
            "Forbidden /var/run/docker.sock mount detected.",
        ),
        AuditFinding(
            "c.yml",
            24,
            "QA-DOCKER-LOOP-01",
            "Forbidden ipc: host detected; use bounded shm_size instead.",
        ),
        AuditFinding(
            "c.yml",
            12,
            "QA-DOCKER-LOOP-01",
            "Service 'no-mem' missing required hardening: mem_limit/cpus/pids_limit.",
        ),
        AuditFinding(
            "c.yml",
            16,
            "QA-DOCKER-LOOP-01",
            "Service 'no-cpu' missing required hardening: mem_limit/cpus/pids_limit.",
        ),
        AuditFinding("c.yml", 20, "QA-DOCKER-LOOP-01", msg),
    ]


def _write_mut_json(path: Path, payload: dict[str, Any]) -> None:
    path.write_text(json.dumps(payload), encoding="utf-8")


def test_m06_mutation_summary_rejects_skipped_and_enforces_boundaries(tmp_path: Path) -> None:
    """M-06 / REQ-007: Accepts ONLY full|incremental modes; rejects skipped & bad MSI."""
    p = tmp_path / "mut.json"
    base: dict[str, Any] = {"schema_version": "1.0"}
    _write_mut_json(p, {**base, "mutation_mode": "full", "mutation_msi_pct": 0.0})
    assert parse_mutation_summary(p) == MutationSummary(msi_pct=0.0, mode="full")
    _write_mut_json(p, {**base, "mutation_mode": "incremental", "mutation_msi_pct": 100.0})
    assert parse_mutation_summary(p) == MutationSummary(msi_pct=100.0, mode="incremental")
    _write_mut_json(p, {**base, "mutation_mode": "full", "mutation_msi_pct": None})
    assert parse_mutation_summary(p) == MutationSummary(msi_pct=None, mode="full")
    _write_mut_json(p, {**base, "mutation_mode": "full", "mutation_msi_pct": 88.756})
    assert parse_mutation_summary(p) == MutationSummary(msi_pct=88.76, mode="full")

    for bad_mode in ("skipped", "SKIPPED", "FULL", "", None, 123):
        _write_mut_json(p, {**base, "mutation_mode": bad_mode, "mutation_msi_pct": None})
        with pytest.raises(SarifValidationError, match="Invalid mutation_mode"):
            parse_mutation_summary(p)

    _write_mut_json(p, {**base, "mutation_mode": "skipped", "mutation_msi_pct": 90.0})
    with pytest.raises(SarifValidationError, match="Invalid mutation_mode"):
        parse_mutation_summary(p)

    for bad_msi in (-0.01, 100.01, float("nan"), float("inf"), False, "85"):
        _write_mut_json(p, {**base, "mutation_mode": "full", "mutation_msi_pct": bad_msi})
        with pytest.raises(SarifValidationError, match="mutation_msi_pct"):
            parse_mutation_summary(p)
