# SPDX-License-Identifier: MIT
# Copyright (C) 2026 Jesus Palencia <sinfallas@gmail.com> (Creado en Tecno Consultores)
"""Pure-stdlib offline JSON Schema validators & v1.0.0 contract freeze tests (REQ-004)."""

from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Any

from core.sarif_to_ci import (
    ADAPTERS_VERSION,
    CoverageSummary,
    MutationSummary,
    SarifValidationError,
    TestSummary,
    build_ci_gate_result,
    load_strict_json,
    merge_sarif_documents,
    parse_mutation_summary,
    parse_sarif_document,
    render_metrics_markdown,
    to_bitbucket_insights,
    to_gitlab_codequality,
    to_gitlab_sast,
)
from core.sarif_to_ci import main as sarif_cli_main
from core.validate_adapters import audit_file, discover_adapter_files

REPO_ROOT = Path(__file__).resolve().parent.parent
SCHEMAS_DIR = REPO_ROOT / "schemas"

_TYPE_CHECKERS: dict[str, Any] = {
    "object": lambda v: isinstance(v, dict),
    "array": lambda v: isinstance(v, list),
    "string": lambda v: isinstance(v, str),
    "integer": lambda v: isinstance(v, int) and not isinstance(v, bool),
    "number": lambda v: isinstance(v, (int, float)) and not isinstance(v, bool),
    "boolean": lambda v: isinstance(v, bool),
    "null": lambda v: v is None,
}


def _matches_schema_type(value: Any, expected: str | list[str]) -> bool:
    allowed = [expected] if isinstance(expected, str) else expected
    return any(_TYPE_CHECKERS[kind](value) for kind in allowed)


def _check_scalar_constraints(value: Any, schema: dict[str, Any], path: str) -> list[str]:
    errors: list[str] = []
    if "const" in schema and value != schema["const"]:
        errors.append(f"{path}: expected const {schema['const']!r}, got {value!r}")
    if "enum" in schema and value not in schema["enum"]:
        errors.append(f"{path}: value {value!r} not in enum {schema['enum']!r}")
    if isinstance(value, str):
        errors.extend(_check_string_constraints(value, schema, path))
    if isinstance(value, (int, float)) and not isinstance(value, bool):
        errors.extend(_check_number_constraints(value, schema, path))
    return errors


def _check_string_constraints(value: str, schema: dict[str, Any], path: str) -> list[str]:
    errors: list[str] = []
    if "minLength" in schema and len(value) < int(schema["minLength"]):
        errors.append(f"{path}: string shorter than minLength {schema['minLength']}")
    if "maxLength" in schema and len(value) > int(schema["maxLength"]):
        errors.append(f"{path}: string longer than maxLength {schema['maxLength']}")
    if "pattern" in schema and not re.search(str(schema["pattern"]), value):
        errors.append(f"{path}: {value!r} does not match pattern {schema['pattern']!r}")
    return errors


def _check_number_constraints(value: int | float, schema: dict[str, Any], path: str) -> list[str]:
    errors: list[str] = []
    if "minimum" in schema and value < schema["minimum"]:
        errors.append(f"{path}: {value} < minimum {schema['minimum']}")
    if "maximum" in schema and value > schema["maximum"]:
        errors.append(f"{path}: {value} > maximum {schema['maximum']}")
    return errors


def _check_object_keys(value: dict[str, Any], schema: dict[str, Any], path: str) -> list[str]:
    missing = [
        f"{path}: missing required key {req_key!r}"
        for req_key in schema.get("required", ())
        if req_key not in value
    ]
    if schema.get("additionalProperties") is not False:
        return missing
    extras = sorted(set(value) - set(schema.get("properties", {})))
    return [*missing, f"{path}: unexpected additional properties {extras!r}"] if extras else missing


def _check_object_constraints(
    value: dict[str, Any], schema: dict[str, Any], path: str
) -> list[str]:
    errors = _check_object_keys(value, schema, path)
    props: dict[str, dict[str, Any]] = schema.get("properties", {})
    for key, sub_schema in props.items():
        if key in value:
            errors.extend(validate_schema_instance(value[key], sub_schema, f"{path}.{key}"))
    return errors


def _check_array_constraints(value: list[Any], schema: dict[str, Any], path: str) -> list[str]:
    errors: list[str] = []
    if "maxItems" in schema and len(value) > int(schema["maxItems"]):
        errors.append(f"{path}: array length {len(value)} exceeds maxItems {schema['maxItems']}")
    item_schema = schema.get("items")
    if isinstance(item_schema, dict):
        for idx, item in enumerate(value):
            errors.extend(validate_schema_instance(item, item_schema, f"{path}[{idx}]"))
    return errors


def validate_schema_instance(value: Any, schema: dict[str, Any], path: str = "$") -> list[str]:
    """Pure-stdlib Draft 2020-12 subset validator (zero external dependencies)."""
    expected_type = schema.get("type")
    if expected_type is not None and not _matches_schema_type(value, expected_type):
        return [f"{path}: expected type {expected_type!r}, got {type(value).__name__}"]
    errors = _check_scalar_constraints(value, schema, path)
    if isinstance(value, dict):
        errors.extend(_check_object_constraints(value, schema, path))
    elif isinstance(value, list):
        errors.extend(_check_array_constraints(value, schema, path))
    return errors


def _load_schema(filename: str) -> dict[str, Any]:
    raw = (SCHEMAS_DIR / filename).read_text(encoding="utf-8")
    loaded = load_strict_json(raw)
    assert isinstance(loaded, dict)
    return loaded


def _sample_sarif_doc() -> dict[str, Any]:
    return {
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "qa-11x-security-audit",
                        "version": "3.23.1",
                        "rules": [
                            {
                                "id": "STIG-001",
                                "name": "HardcodedCredential",
                                "properties": {"severity": "CRITICAL", "tags": ["CWE-798"]},
                            },
                            {
                                "id": "ASVS-002",
                                "name": "MissingTimeout",
                                "properties": {"severity": "MEDIUM", "tags": ["CWE-400"]},
                            },
                        ],
                    }
                },
                "results": [
                    {
                        "ruleId": "STIG-001",
                        "level": "error",
                        "message": {"text": "Credential detected in config"},
                        "partialFingerprints": {"primaryLocationLineHash": "abc1234567890def"},
                        "locations": [
                            {
                                "physicalLocation": {
                                    "artifactLocation": {"uri": "src/config.py"},
                                    "region": {"startLine": 42},
                                }
                            }
                        ],
                    },
                    {
                        "ruleId": "ASVS-002",
                        "level": "warning",
                        "message": {"text": "Explicit timeout missing"},
                        "locations": [
                            {
                                "physicalLocation": {
                                    "artifactLocation": {"uri": "src/client.py"},
                                    "region": {"startLine": 19},
                                }
                            }
                        ],
                    },
                ],
            }
        ],
    }


def test_v100_frozen_native_report_schemas_pass_offline() -> None:
    """REQ-004: vendor pure-stdlib schema validation for GitLab SAST v15, CQ, and Bitbucket."""
    assert ADAPTERS_VERSION == "1.1.3"
    parsed = parse_sarif_document(_sample_sarif_doc())

    gl_sast = to_gitlab_sast(parsed, timestamp="2026-12-15T12:00:00")
    assert gl_sast["scan"]["analyzer"]["version"] == "1.1.3"
    assert validate_schema_instance(gl_sast, _load_schema("gitlab-sast.v15.schema.json")) == []

    gl_cq = to_gitlab_codequality(parsed)
    assert validate_schema_instance(gl_cq, _load_schema("gitlab-codequality.v1.schema.json")) == []

    bb_insights = to_bitbucket_insights(parsed)
    assert (
        validate_schema_instance(
            bb_insights, _load_schema("bitbucket-code-insights.v1.schema.json")
        )
        == []
    )

    # SEC-06: zero source snippets in serialized outputs
    serialized = json.dumps({"sast": gl_sast, "cq": gl_cq, "bb": bb_insights})
    for forbidden_key in ('"snippet"', '"contextRegion"', '"source_code"'):
        assert forbidden_key not in serialized


def test_v100_ci_gate_result_schema_and_hub_compliance_compatibility() -> None:
    """REQ-004: freeze ci_gate_result.json 1.0.0 and verify Hub/Compliance metadata compatibility."""
    schema = _load_schema("ci-gate-result.v1.schema.json")
    env = {
        "QA_GATE_PROVIDER": "gitlab",
        "QA_GATE_TIER": "enterprise",
        "QA_GATE_LANG": "en",
        "QA_GATE_BLAST_PLAN_TIER": "pr-targeted",
        "QA_GATE_SAVINGS_PCT": "45",
        "QA_GATE_GRAPH": "UPDATED",
        "QA_GATE_SKIPPED_GATES": "0",
        "QA_GATE_SARIF_PATH": ".agents/artifacts/qa-11x-audit.sarif",
        "QA_GATE_VERDICT_SHA": "a" * 64,
        "QA_GATE_EXPORTS": "gl-sast-report.json,gl-code-quality-report.json",
        "QA_GATE_VERDICT": "PASS",
        "QA_GATE_EXIT_CODE": "0",
    }
    cov = CoverageSummary("cobertura", "python.xml", 99.5, 97.2, 199, 200, 97, 100)
    tests = TestSummary("junit.xml", 50, 50, 0, 0, 0)
    payload = build_ci_gate_result(env, coverage=cov, tests=tests)
    assert validate_schema_instance(payload, schema) == []

    # Compliance Bundle & Hub consumer contract invariants (metadata-only, zero snippets)
    assert payload["schema_version"] == "1.0.0"
    assert payload["verdict"] in {"PASS", "FAIL", "SKIPPED"}
    assert isinstance(payload["exit_code"], int)
    assert "snippet" not in json.dumps(payload)

    # C-02: detached .cosign.bundle in exports preserves frozen ci-gate-result.v1.schema.json
    cosign_env = {
        **env,
        "QA_GATE_EXPORTS": (
            ".agents/artifacts/gl-sast-report.json,"
            ".agents/artifacts/pr_verdict_attestation.json.cosign.bundle"
        ),
    }
    cosign_payload = build_ci_gate_result(cosign_env, coverage=cov, tests=tests)
    assert validate_schema_instance(cosign_payload, schema) == []
    assert ".cosign.bundle" in cosign_payload["exports"]


def test_v100_schema_validators_fail_closed_on_breaking_mutations() -> None:
    """REQ-004: verify offline JSON Schema validators reject breaking contract mutations."""
    ci_schema = _load_schema("ci-gate-result.v1.schema.json")
    bad_ci = build_ci_gate_result({"QA_GATE_VERDICT": "PASS", "QA_GATE_EXIT_CODE": "0"})
    bad_ci["schema_version"] = "2.0.0"
    bad_ci["unexpected_extra"] = True
    errors = validate_schema_instance(bad_ci, ci_schema)
    assert any("schema_version" in err for err in errors)
    assert any("unexpected_extra" in err for err in errors)

    sast_schema = _load_schema("gitlab-sast.v15.schema.json")
    bad_sast = to_gitlab_sast(parse_sarif_document(_sample_sarif_doc()), "2026-12-15T12:00:00")
    bad_sast["vulnerabilities"][0]["severity"] = "SUPER_HIGH"
    assert validate_schema_instance(bad_sast, sast_schema) != []


def test_v100_four_platform_templates_stay_verification_only() -> None:
    """REQ-004: all 4 CI platform templates stay frozen Verification-Only with 0 findings."""
    files = discover_adapter_files(REPO_ROOT)
    rel_paths = {p.relative_to(REPO_ROOT).as_posix() for p in files}
    assert "templates/qa-11x-gate/template.yml" in rel_paths
    assert "azure-pipelines/qa-11x-gate.yml" in rel_paths
    assert "bitbucket/qa-11x-gate.yml" in rel_paths
    assert "forgejo/qa-11x-gate/action.yml" in rel_paths
    for path in files:
        assert audit_file(path, REPO_ROOT) == []


def test_v110_additive_mutation_summary_and_wave5_sarif_ingestion(tmp_path: Path) -> None:
    """REQ-001 (Step 20B): optional mutation_summary.json emission + Squawk/OpenGrep SARIF."""
    import pytest

    schema = _load_schema("ci-gate-result.v1.schema.json")
    mut_file = tmp_path / "mutation_summary.json"
    mut_file.write_text(
        json.dumps(
            {
                "schema_version": "1.0",
                "generated_at_utc": "2026-12-16T18:00:00Z",
                "mutation_mode": "incremental",
                "mutation_msi_pct": 88.75,
                "min_msi_pct": 80,
                "status": "PASSED",
            }
        ),
        encoding="utf-8",
    )
    parsed_mut = parse_mutation_summary(mut_file)
    assert parsed_mut == MutationSummary(msi_pct=88.75, mode="incremental")

    env = {
        "QA_GATE_PROVIDER": "github",
        "QA_GATE_TIER": "enterprise",
        "QA_GATE_LANG": "en",
        "QA_GATE_BLAST_PLAN_TIER": "pr-targeted",
        "QA_GATE_SAVINGS_PCT": "50",
        "QA_GATE_GRAPH": "PASS",
        "QA_GATE_SKIPPED_GATES": "0",
        "QA_GATE_SARIF_PATH": ".agents/artifacts/qa-11x-audit.sarif",
        "QA_GATE_VERDICT_SHA": "a" * 64,
        "QA_GATE_EXPORTS": ".agents/artifacts/sarif-summary.md",
        "QA_GATE_VERDICT": "PASS",
        "QA_GATE_EXIT_CODE": "0",
    }
    payload_with_mut = build_ci_gate_result(env, mutation=parsed_mut)
    assert validate_schema_instance(payload_with_mut, schema) == []
    assert payload_with_mut["mutation_msi_pct"] == 88.75
    assert payload_with_mut["mutation_mode"] == "incremental"

    # Without mutation summary, v1.0.0 keys remain untouched (omitted)
    payload_without = build_ci_gate_result(env)
    assert "mutation_msi_pct" not in payload_without
    assert "mutation_mode" not in payload_without

    # Markdown metrics rendering includes mutation MSI row
    md = render_metrics_markdown(None, None, parsed_mut)
    assert "Mutation MSI (incremental)" in md
    assert "88.75%" in md
    assert "N/A" in render_metrics_markdown(None, None, MutationSummary(None, "full"))

    # M-06: frozen mutation-summary.v1.schema.json allows ONLY "full" | "incremental";
    # "skipped" MUST fail closed in both parser and ci-gate-result schema.
    skipped_file = tmp_path / "skipped.json"
    skipped_file.write_text(
        json.dumps(
            {
                "schema_version": "1.0",
                "mutation_mode": "skipped",
                "mutation_msi_pct": None,
                "status": "SKIPPED",
            }
        ),
        encoding="utf-8",
    )
    with pytest.raises(SarifValidationError, match="Invalid mutation_mode"):
        parse_mutation_summary(skipped_file)
    assert validate_schema_instance({**payload_with_mut, "mutation_mode": "skipped"}, schema)

    # CLI --emit-ci-result with --mutation-summary (valid vs rejected "skipped")
    out_gate = tmp_path / "ci_gate_result.json"
    rc = sarif_cli_main(["--emit-ci-result", str(out_gate), "--mutation-summary", str(mut_file)])
    assert rc == 0
    written = json.loads(out_gate.read_text(encoding="utf-8"))
    assert written["mutation_msi_pct"] == 88.75
    bad_out = tmp_path / "rejected_ci_gate_result.json"
    rc_bad = sarif_cli_main(
        ["--emit-ci-result", str(bad_out), "--mutation-summary", str(skipped_file)]
    )
    assert rc_bad == 1

    # Invalid / out-of-range / malformed mutation summaries fail closed
    bad_docs: tuple[Any, ...] = (
        [],
        {"schema_version": "2.0", "mutation_mode": "full", "mutation_msi_pct": 85.0},
        {"schema_version": "1.0", "mutation_mode": "skipped", "mutation_msi_pct": 85.0},
        {"schema_version": "1.0", "mutation_mode": "invalid", "mutation_msi_pct": 85.0},
        {"schema_version": "1.0", "mutation_mode": "full", "mutation_msi_pct": True},
        {"schema_version": "1.0", "mutation_mode": "full", "mutation_msi_pct": 150.0},
    )
    for bad_doc in bad_docs:
        bad_file = tmp_path / "bad.json"
        bad_file.write_text(json.dumps(bad_doc), encoding="utf-8")
        with pytest.raises(SarifValidationError):
            parse_mutation_summary(bad_file)

    # Wave 5 Squawk & OpenGrep zero-snippet SARIF 2.1.0 ingest transparently
    squawk_sarif = {
        "version": "2.1.0",
        "runs": [
            {
                "tool": {"driver": {"name": "squawk-pg17", "rules": []}},
                "results": [
                    {
                        "ruleId": "require-concurrent-index-creation",
                        "level": "error",
                        "message": {"text": "CREATE INDEX missing CONCURRENTLY"},
                        "partialFingerprints": {"primaryLocationLineHash": "1" * 64},
                        "locations": [
                            {
                                "physicalLocation": {
                                    "artifactLocation": {"uri": "migrations/0003.sql"},
                                    "region": {"startLine": 12},
                                }
                            }
                        ],
                    }
                ],
            }
        ],
    }
    opengrep_sarif = {
        "version": "2.1.0",
        "runs": [
            {
                "tool": {"driver": {"name": "opengrep-sast", "rules": []}},
                "results": [
                    {
                        "ruleId": "qa11x-py-eval-exec",
                        "level": "error",
                        "message": {"text": "Dynamic eval() call detected"},
                        "partialFingerprints": {"primaryLocationLineHash": "2" * 64},
                        "locations": [
                            {
                                "physicalLocation": {
                                    "artifactLocation": {"uri": "src/app.py"},
                                    "region": {"startLine": 7},
                                }
                            }
                        ],
                    }
                ],
            }
        ],
    }
    merged = merge_sarif_documents([squawk_sarif, opengrep_sarif])
    assert len(merged.findings) == 2
    assert {f.rule_id for f in merged.findings} == {
        "require-concurrent-index-creation",
        "qa11x-py-eval-exec",
    }
