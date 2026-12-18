# SPDX-License-Identifier: MIT
# Copyright (C) 2026 Jesus Palencia <sinfallas@gmail.com> (Creado en Tecno Consultores)
"""SARIF v2.1.0 (R6) parser, 4-level severity resolver, OpenVEX filter, and merger."""

from __future__ import annotations

import hashlib
import math
import re
from collections.abc import Sequence
from typing import Any

from core._sarif_renderers import SEVERITY_RANK, NormalizedFinding, ParsedSarif
from core._sarif_security import (
    SarifValidationError,
    assert_no_forbidden_source_fields,
    redact_secrets,
    sanitize_artifact_uri,
)
from core._version import ADAPTERS_VERSION

SARIF_SUPPORTED_VERSION = "2.1.0"
CWE_TAG_RE = re.compile(r"(?:^|/)cwe-(\d+)$", re.IGNORECASE)
LEVEL_FALLBACK: dict[str, str] = {
    "error": "HIGH",
    "warning": "MEDIUM",
    "note": "LOW",
    "none": "LOW",
}


def _is_named_rule(rule: Any) -> bool:
    return isinstance(rule, dict) and isinstance(rule.get("id"), str)


def _index_named_rules(rules_raw: list[Any]) -> dict[str, dict[str, Any]]:
    return {str(rule["id"]): rule for rule in rules_raw if _is_named_rule(rule)}


def _extract_rules(run: dict[str, Any]) -> dict[str, dict[str, Any]]:
    driver = _extract_driver_dict(run)
    if driver is None:
        return {}
    rules_raw = driver.get("rules", [])
    if not isinstance(rules_raw, list):
        raise SarifValidationError("SARIF run.tool.driver.rules must be a list.")
    return _index_named_rules(rules_raw)


def _extract_driver_dict(run: Any) -> dict[str, Any] | None:
    tool = run.get("tool") if isinstance(run, dict) else None
    driver = tool.get("driver") if isinstance(tool, dict) else None
    return driver if isinstance(driver, dict) else None


def _normalize_nonempty(raw: Any, fallback: str) -> str:
    cleaned = str(raw).strip() if raw is not None else ""
    return cleaned if cleaned else fallback


def _driver_meta_from_run(run: Any) -> tuple[str, str] | None:
    driver = _extract_driver_dict(run)
    raw_name = driver.get("name") if driver is not None else None
    if not isinstance(raw_name, str) or driver is None:
        return None
    name = _normalize_nonempty(raw_name, "QA-11X")
    version = _normalize_nonempty(driver.get("version"), ADAPTERS_VERSION)
    return name, version


def _extract_tool_meta(runs: Sequence[Any]) -> tuple[str, str]:
    for run in runs:
        meta = _driver_meta_from_run(run)
        if meta is not None:
            return meta
    return "QA-11X", ADAPTERS_VERSION


def _is_active_suppression(entry: Any) -> bool:
    if not isinstance(entry, dict):
        return False
    return str(entry.get("status", "accepted")).strip().lower() != "rejected"


def _is_suppressed(result: dict[str, Any]) -> bool:
    suppressions = result.get("suppressions")
    if not isinstance(suppressions, list):
        return False
    return any(_is_active_suppression(entry) for entry in suppressions)


def _score_to_severity(score: float) -> str:
    if score >= 9.0:
        return "CRITICAL"
    if score >= 7.0:
        return "HIGH"
    if score >= 4.0:
        return "MEDIUM"
    return "LOW"


def _parse_security_score(raw_score: Any) -> str | None:
    if raw_score is None or isinstance(raw_score, bool):
        return None
    try:
        score = float(raw_score)
    except (TypeError, ValueError):
        return None
    return _score_to_severity(score) if math.isfinite(score) else None


def _severity_from_properties(props: dict[str, Any]) -> str | None:
    explicit = str(props.get("severity", "")).strip().upper()
    if explicit == "INFO":
        return "LOW"
    if explicit in SEVERITY_RANK:
        return explicit
    return _parse_security_score(props.get("security-severity"))


def _resolve_level_fallback(result: dict[str, Any], rule: dict[str, Any]) -> str:
    level = str(result.get("level") or "").strip().lower()
    if not level:
        default_cfg = rule.get("defaultConfiguration")
        raw_default = default_cfg.get("level", "") if isinstance(default_cfg, dict) else "note"
        level = str(raw_default).strip().lower()
    return LEVEL_FALLBACK.get(level, "LOW")


def _resolve_severity(result: dict[str, Any], rule: dict[str, Any]) -> str:
    for container in (result, rule):
        props = container.get("properties")
        if isinstance(props, dict):
            mapped = _severity_from_properties(props)
            if mapped is not None:
                return mapped
    return _resolve_level_fallback(result, rule)


def _extract_physical_location(result: dict[str, Any]) -> dict[str, Any] | None:
    locations = result.get("locations")
    if not isinstance(locations, list) or not locations:
        return None
    first = locations[0]
    physical = first.get("physicalLocation") if isinstance(first, dict) else None
    return physical if isinstance(physical, dict) else None


def _extract_start_line(physical: dict[str, Any]) -> int:
    region = physical.get("region")
    raw_line = region.get("startLine", 1) if isinstance(region, dict) else 1
    return raw_line if type(raw_line) is int and raw_line >= 1 else 1


def _extract_location(result: dict[str, Any]) -> tuple[str, int]:
    physical = _extract_physical_location(result)
    if physical is None:
        return "unknown", 1
    artifact = physical.get("artifactLocation")
    raw_uri = artifact.get("uri") if isinstance(artifact, dict) else None
    file_path = sanitize_artifact_uri(raw_uri) if isinstance(raw_uri, str) else "unknown"
    return file_path, _extract_start_line(physical)


def _append_unique_cwe(cwes: list[str], tag: Any) -> None:
    match = CWE_TAG_RE.search(str(tag))
    if match is None:
        return
    cwe = f"CWE-{match.group(1)}"
    if cwe not in cwes:
        cwes.append(cwe)


def _extract_cwes(rule: dict[str, Any]) -> tuple[str, ...]:
    props = rule.get("properties")
    tags = props.get("tags") if isinstance(props, dict) else None
    if not isinstance(tags, list):
        return ()
    cwes: list[str] = []
    for tag in tags:
        _append_unique_cwe(cwes, tag)
    return tuple(cwes)


def _extract_message(result: dict[str, Any], rule_id: str) -> str:
    msg = result.get("message")
    text = msg.get("text") if isinstance(msg, dict) else None
    cleaned = redact_secrets(text).strip() if isinstance(text, str) else ""
    return cleaned if cleaned else f"Rule {rule_id} violation"


def _resolve_fingerprint(
    result: dict[str, Any], rule_id: str, file_path: str, start_line: int
) -> str:
    partials = result.get("partialFingerprints")
    primary = partials.get("primaryLocationLineHash") if isinstance(partials, dict) else None
    if isinstance(primary, str) and primary.strip():
        return primary.strip()
    digest_input = f"{rule_id}|{file_path}|{start_line}".encode()
    return hashlib.sha256(digest_input).hexdigest()


def _build_finding(result: dict[str, Any], rules: dict[str, dict[str, Any]]) -> NormalizedFinding:
    rule_id = _normalize_nonempty(result.get("ruleId"), "QA-11X-UNKNOWN")
    rule = rules.get(rule_id, {})
    rule_name = redact_secrets(_normalize_nonempty(rule.get("name"), rule_id))
    file_path, start_line = _extract_location(result)
    return NormalizedFinding(
        fingerprint=_resolve_fingerprint(result, rule_id, file_path, start_line),
        rule_id=rule_id,
        rule_name=rule_name,
        severity=_resolve_severity(result, rule),
        message=_extract_message(result, rule_id),
        file_path=file_path,
        start_line=start_line,
        cwe_ids=_extract_cwes(rule),
    )


def _is_vex_not_affected(finding: NormalizedFinding, vex_ids: frozenset[str]) -> bool:
    if not vex_ids:
        return False
    return finding.rule_id.upper() in vex_ids or any(c.upper() in vex_ids for c in finding.cwe_ids)


def _ingest_result_item(
    item: Any,
    rules: dict[str, dict[str, Any]],
    findings: list[NormalizedFinding],
    vex_ids: frozenset[str],
) -> bool:
    if not isinstance(item, dict):
        raise SarifValidationError("Each SARIF result entry must be a JSON object.")
    if _is_suppressed(item):
        return True
    finding = _build_finding(item, rules)
    if _is_vex_not_affected(finding, vex_ids):
        return True
    findings.append(finding)
    return False


def _process_run(
    run: dict[str, Any], findings: list[NormalizedFinding], vex_ids: frozenset[str]
) -> int:
    rules = _extract_rules(run)
    results = run.get("results", [])
    if not isinstance(results, list):
        raise SarifValidationError("SARIF run.results must be a list.")
    suppressed = 0
    for item in results:
        if _ingest_result_item(item, rules, findings, vex_ids):
            suppressed += 1
    return suppressed


def _validate_document_runs(document: dict[str, Any]) -> list[dict[str, Any]]:
    assert_no_forbidden_source_fields(document)
    if document.get("version") != SARIF_SUPPORTED_VERSION:
        raise SarifValidationError(
            f"Unsupported SARIF version '{document.get('version')}'; expected '2.1.0'."
        )
    runs = document.get("runs")
    if not isinstance(runs, list):
        raise SarifValidationError("SARIF document must contain a 'runs' list.")
    for run in runs:
        if not isinstance(run, dict):
            raise SarifValidationError("Each SARIF run entry must be a JSON object.")
    return runs


def _merge_duplicate_finding(
    existing: NormalizedFinding, candidate: NormalizedFinding
) -> NormalizedFinding:
    keep_candidate = SEVERITY_RANK[candidate.severity] < SEVERITY_RANK[existing.severity]
    winner = candidate if keep_candidate else existing
    merged_cwes = tuple(sorted(set(existing.cwe_ids) | set(candidate.cwe_ids)))
    return NormalizedFinding(
        fingerprint=winner.fingerprint,
        rule_id=winner.rule_id,
        rule_name=winner.rule_name,
        severity=winner.severity,
        message=winner.message,
        file_path=winner.file_path,
        start_line=winner.start_line,
        cwe_ids=merged_cwes,
    )


def _finding_sort_key(finding: NormalizedFinding) -> tuple[int, str, int, str, str]:
    return (
        SEVERITY_RANK[finding.severity],
        finding.file_path,
        finding.start_line,
        finding.rule_id,
        finding.fingerprint,
    )


def _deduplicate_findings(findings: Sequence[NormalizedFinding]) -> list[NormalizedFinding]:
    by_fp: dict[str, NormalizedFinding] = {}
    for item in findings:
        existing = by_fp.get(item.fingerprint)
        by_fp[item.fingerprint] = (
            item if existing is None else _merge_duplicate_finding(existing, item)
        )
    return sorted(by_fp.values(), key=_finding_sort_key)


def merge_sarif_documents(
    documents: Sequence[dict[str, Any]], vex_not_affected: frozenset[str] = frozenset()
) -> ParsedSarif:
    """Validate, merge, deduplicate, and OpenVEX-filter one or more SARIF v2.1.0 docs."""
    all_runs: list[dict[str, Any]] = []
    findings: list[NormalizedFinding] = []
    suppressed = 0
    for doc in documents:
        runs = _validate_document_runs(doc)
        all_runs.extend(runs)
        for run in runs:
            suppressed += _process_run(run, findings, vex_not_affected)
    tool_name, tool_version = _extract_tool_meta(all_runs)
    return ParsedSarif(
        tool_name=tool_name,
        tool_version=tool_version,
        findings=tuple(_deduplicate_findings(findings)),
        suppressed_count=suppressed,
    )


def parse_sarif_document(document: dict[str, Any]) -> ParsedSarif:
    """Validate a single SARIF v2.1.0 dict and extract sorted active findings (R6)."""
    return merge_sarif_documents([document])
