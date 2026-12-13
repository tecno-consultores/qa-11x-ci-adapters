# SPDX-License-Identifier: MIT
# Copyright (C) 2026 Jesus Palencia <sinfallas@gmail.com> (Creado en Tecno Consultores)
"""Trimodal unit tests for core/sarif_to_ci.py (Virgin / Nominal / Degraded)."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest

from sarif_to_ci import (
    BITBUCKET_MAX_ANNOTATIONS,
    SarifValidationError,
    load_strict_json,
    main,
    parse_sarif_document,
    render_output,
    sanitize_artifact_uri,
    to_bitbucket_insights,
    to_gitlab_codequality,
    to_gitlab_sast,
    to_summary_markdown,
    validate_cli_path,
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
                        "version": "3.20.0",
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
                        "version": "3.20.0",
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


def test_virgin_sarif_all_formats() -> None:
    """Virgin fixture (0 findings) renders clean empty reports across all formats."""
    parsed = parse_sarif_document(_virgin_sarif())
    assert parsed.findings == ()
    assert parsed.suppressed_count == 0

    sast = to_gitlab_sast(parsed, timestamp="2026-12-13T00:00:00")
    assert sast["version"] == "15.0.7"
    assert sast["vulnerabilities"] == []
    assert sast["scan"]["status"] == "success"
    assert sast["scan"]["start_time"] == "2026-12-13T00:00:00"

    assert to_gitlab_codequality(parsed) == []

    bb = to_bitbucket_insights(parsed)
    assert bb["report"]["result"] == "PASSED"
    assert bb["annotations"] == []
    assert bb["truncated"] is False
    assert bb["total_findings"] == 0

    md = to_summary_markdown(parsed)
    assert "| **Total Active** | **0** |" in md
    assert "| Severity | Rule | Location | Message |" not in md


def test_virgin_sarif_empty_runs_uses_default_tool_meta() -> None:
    """Empty runs list falls back to default QA-11X tool metadata."""
    parsed = parse_sarif_document({"version": "2.1.0", "runs": []})
    assert parsed.tool_name == "QA-11X"
    assert parsed.tool_version == "0.1.0"


def test_nominal_sarif_severity_ordering_suppressions_and_determinism() -> None:
    """Nominal fixture maps CRITICAL/HIGH/MEDIUM/LOW, filters suppressions, and stays deterministic."""
    parsed = parse_sarif_document(_nominal_sarif())
    assert parsed.suppressed_count == 2
    assert [f.severity for f in parsed.findings] == ["CRITICAL", "HIGH", "MEDIUM", "LOW"]

    sast_a = to_gitlab_sast(parsed, timestamp="2026-12-13T12:00:00")
    sast_b = to_gitlab_sast(parsed, timestamp="2026-12-13T12:00:00")
    assert sast_a == sast_b
    vulns = sast_a["vulnerabilities"]
    assert [v["severity"] for v in vulns] == ["Critical", "High", "Medium", "Low"]
    assert len(vulns[0]["id"]) == 64
    assert vulns[0]["location"] == {"file": "src/db.py", "start_line": 19}
    assert any(i["type"] == "cwe" and i["value"] == "89" for i in vulns[0]["identifiers"])

    cq = to_gitlab_codequality(parsed)
    assert [c["severity"] for c in cq] == ["blocker", "critical", "major", "minor"]
    assert cq[0]["fingerprint"] == vulns[0]["id"]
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


def test_nominal_score_severity_buckets_and_fallback_fields() -> None:
    """Covers security-severity float buckets, explicit severity, and missing location/message fallbacks."""
    doc: dict[str, Any] = {
        "version": "2.1.0",
        "runs": [
            {
                "tool": {"driver": {"name": "   "}},
                "results": [
                    {
                        "ruleId": "R-CRIT",
                        "properties": {"severity": "critical"},
                        "locations": ["not-a-dict"],
                    },
                    {
                        "ruleId": "R-HIGH",
                        "properties": {"security-severity": 7.5},
                        "locations": [{"physicalLocation": "not-a-dict"}],
                    },
                    {
                        "ruleId": "R-MED",
                        "properties": {"security-severity": "5.1"},
                        "locations": [{"physicalLocation": {"artifactLocation": {}}}],
                    },
                    {
                        "ruleId": "R-LOW",
                        "properties": {"security-severity": 1.2},
                        "locations": [
                            {
                                "physicalLocation": {
                                    "artifactLocation": {"uri": "a.py"},
                                    "region": {"startLine": 0},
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
    assert [f.severity for f in parsed.findings] == ["CRITICAL", "HIGH", "MEDIUM", "LOW"]
    assert parsed.findings[0].file_path == "unknown"
    assert parsed.findings[0].start_line == 1
    assert parsed.findings[0].message == "Rule R-CRIT violation"
    assert parsed.findings[3].start_line == 1


def test_degraded_json_corrupt_duplicate_keys_and_invalid_schema() -> None:
    """Rejects corrupt JSON, duplicate keys, non-object roots, and invalid SARIF schema."""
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
def test_degraded_sec_path_01_rejects_traversal_uris(bad_uri: str) -> None:
    """SEC-PATH-01 rejects path traversal, absolute URIs, backslashes, and NUL bytes."""
    with pytest.raises(SarifValidationError):
        sanitize_artifact_uri(bad_uri)


def test_degraded_bitbucket_truncates_over_1000_preserving_criticals() -> None:
    """Bitbucket Code Insights caps annotations at 1000 while keeping highest-severity findings."""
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

    md = to_summary_markdown(parsed)
    assert "additional finding(s) omitted" in md


def test_cli_main_success_and_error_paths(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """CLI writes output files, streams stdout, and rejects bad paths/symlinks."""
    sarif_file = tmp_path / "audit.sarif"
    sarif_file.write_text(json.dumps(_nominal_sarif()), encoding="utf-8")

    out_sast = tmp_path / "out" / "gl-sast-report.json"
    rc = main(
        [
            "--input",
            str(sarif_file),
            "--format",
            "gitlab-sast",
            "--output",
            str(out_sast),
            "--timestamp",
            "2026-12-13T10:00:00",
        ]
    )
    assert rc == 0
    assert json.loads(out_sast.read_text(encoding="utf-8"))["version"] == "15.0.7"

    for fmt in ("gitlab-codequality", "bitbucket-insights", "summary-md"):
        assert main(["--input", str(sarif_file), "--format", fmt]) == 0
        assert capsys.readouterr().out.strip()

    assert main(["--input", str(tmp_path / "missing.sarif"), "--format", "summary-md"]) == 1
    assert "ERROR:" in capsys.readouterr().err

    symlink_in = tmp_path / "link.sarif"
    symlink_in.symlink_to(sarif_file)
    assert main(["--input", str(symlink_in), "--format", "summary-md"]) == 1
    assert "Symlink" in capsys.readouterr().err

    with pytest.raises(SarifValidationError, match="Path traversal"):
        validate_cli_path("../escape.json", must_exist=False)

    with pytest.raises(SarifValidationError, match="empty or NUL"):
        validate_cli_path("", must_exist=False)
