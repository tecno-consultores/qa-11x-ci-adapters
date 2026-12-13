# SPDX-License-Identifier: MIT
# Copyright (C) 2026 Jesus Palencia <sinfallas@gmail.com> (Creado en Tecno Consultores)
"""Deterministic SARIF v2.1.0 validator and multi-CI report converter (stdlib only)."""

from __future__ import annotations

import argparse
import hashlib
import json
import re
import sys
from collections.abc import Sequence
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Any
from urllib.parse import unquote

SARIF_SUPPORTED_VERSION = "2.1.0"
GITLAB_SAST_SCHEMA_VERSION = "15.0.7"
BITBUCKET_MAX_ANNOTATIONS = 1000
SUMMARY_MAX_ROWS = 25

SEVERITY_RANK: dict[str, int] = {
    "CRITICAL": 0,
    "HIGH": 1,
    "MEDIUM": 2,
    "LOW": 3,
}

GITLAB_SAST_SEVERITY: dict[str, str] = {
    "CRITICAL": "Critical",
    "HIGH": "High",
    "MEDIUM": "Medium",
    "LOW": "Low",
}

GITLAB_CQ_SEVERITY: dict[str, str] = {
    "CRITICAL": "blocker",
    "HIGH": "critical",
    "MEDIUM": "major",
    "LOW": "minor",
}

CWE_TAG_RE = re.compile(r"(?:^|/)cwe-(\d+)$", re.IGNORECASE)
WINDOWS_DRIVE_RE = re.compile(r"^[A-Za-z]:")


class SarifValidationError(ValueError):
    """Raised when SARIF input violates schema, JSON integrity, or SEC-PATH-01."""


@dataclass(frozen=True)
class NormalizedFinding:
    """Canonical representation of a single unsuppressed SARIF finding."""

    fingerprint: str
    rule_id: str
    rule_name: str
    severity: str
    message: str
    file_path: str
    start_line: int
    cwe_ids: tuple[str, ...]


@dataclass(frozen=True)
class ParsedSarif:
    """Validated findings and tool metadata extracted from a SARIF v2.1.0 document."""

    tool_name: str
    tool_version: str
    findings: tuple[NormalizedFinding, ...]
    suppressed_count: int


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


def sanitize_artifact_uri(uri: str) -> str:
    """Validate and normalize a SARIF artifact URI per SEC-PATH-01."""
    decoded = unquote(uri.strip())
    if not decoded or "\x00" in decoded:
        raise SarifValidationError("Invalid empty or NUL artifact URI.")
    if decoded.startswith(("file://", "/", "\\")) or "\\" in decoded:
        raise SarifValidationError(f"Unsafe absolute or backslash artifact URI: '{uri}'.")
    if WINDOWS_DRIVE_RE.match(decoded):
        raise SarifValidationError(f"Unsafe drive-qualified artifact URI: '{uri}'.")
    parts = [part for part in decoded.split("/") if part not in ("", ".")]
    if not parts or ".." in parts:
        raise SarifValidationError(f"Path traversal detected in artifact URI: '{uri}'.")
    return "/".join(parts)


def validate_cli_path(raw_path: str, must_exist: bool) -> Path:
    """Validate CLI file paths against NUL bytes, traversal segments, and symlinks."""
    if not raw_path or "\x00" in raw_path:
        raise SarifValidationError("Invalid empty or NUL CLI path.")
    candidate = Path(raw_path)
    if ".." in candidate.parts:
        raise SarifValidationError(f"Path traversal forbidden in CLI path: '{raw_path}'.")
    if candidate.is_symlink():
        raise SarifValidationError(f"Symlink path forbidden: '{raw_path}'.")
    if must_exist and not candidate.is_file():
        raise SarifValidationError(f"Input file does not exist: '{raw_path}'.")
    return candidate


def _extract_rules(run: dict[str, Any]) -> dict[str, dict[str, Any]]:
    tool = run.get("tool")
    if not isinstance(tool, dict):
        return {}
    driver = tool.get("driver")
    if not isinstance(driver, dict):
        return {}
    rules_raw = driver.get("rules", [])
    if not isinstance(rules_raw, list):
        raise SarifValidationError("SARIF run.tool.driver.rules must be a list.")
    return {
        str(rule["id"]): rule
        for rule in rules_raw
        if isinstance(rule, dict) and isinstance(rule.get("id"), str)
    }


def _extract_tool_meta(runs: list[Any]) -> tuple[str, str]:
    for run in runs:
        if not isinstance(run, dict):
            continue
        driver = run.get("tool", {}).get("driver", {}) if isinstance(run.get("tool"), dict) else {}
        if isinstance(driver, dict) and isinstance(driver.get("name"), str):
            name = driver["name"].strip() or "QA-11X"
            version = str(driver.get("version") or "0.1.0")
            return name, version
    return "QA-11X", "0.1.0"


def _is_suppressed(result: dict[str, Any]) -> bool:
    suppressions = result.get("suppressions")
    if not isinstance(suppressions, list) or not suppressions:
        return False
    for entry in suppressions:
        status = str(entry.get("status", "accepted")).lower() if isinstance(entry, dict) else ""
        if status != "rejected":
            return True
    return False


def _severity_from_properties(props: dict[str, Any]) -> str | None:
    explicit = str(props.get("severity", "")).upper()
    if explicit in SEVERITY_RANK:
        return explicit
    raw_score = props.get("security-severity")
    if raw_score is None:
        return None
    try:
        score = float(raw_score)
    except (TypeError, ValueError):
        return None
    return _score_to_severity(score)


def _score_to_severity(score: float) -> str:
    if score >= 9.0:
        return "CRITICAL"
    if score >= 7.0:
        return "HIGH"
    if score >= 4.0:
        return "MEDIUM"
    return "LOW"


def _resolve_severity(result: dict[str, Any], rule: dict[str, Any]) -> str:
    for container in (result, rule):
        props = container.get("properties")
        if isinstance(props, dict):
            mapped = _severity_from_properties(props)
            if mapped is not None:
                return mapped
    level = str(result.get("level") or "").lower()
    if not level:
        default_cfg = rule.get("defaultConfiguration")
        level = (
            str(default_cfg.get("level", "")).lower() if isinstance(default_cfg, dict) else "note"
        )
    return {"error": "HIGH", "warning": "MEDIUM", "note": "LOW", "none": "LOW"}.get(level, "LOW")


def _extract_location(result: dict[str, Any]) -> tuple[str, int]:
    locations = result.get("locations")
    if not isinstance(locations, list) or not locations:
        return "unknown", 1
    first = locations[0]
    if not isinstance(first, dict):
        return "unknown", 1
    physical = first.get("physicalLocation")
    if not isinstance(physical, dict):
        return "unknown", 1
    artifact = physical.get("artifactLocation")
    raw_uri = artifact.get("uri") if isinstance(artifact, dict) else None
    file_path = sanitize_artifact_uri(raw_uri) if isinstance(raw_uri, str) else "unknown"
    region = physical.get("region")
    raw_line = region.get("startLine", 1) if isinstance(region, dict) else 1
    start_line = raw_line if isinstance(raw_line, int) and raw_line >= 1 else 1
    return file_path, start_line


def _extract_cwes(rule: dict[str, Any]) -> tuple[str, ...]:
    props = rule.get("properties")
    if not isinstance(props, dict) or not isinstance(props.get("tags"), list):
        return ()
    cwes: list[str] = []
    for tag in props["tags"]:
        match = CWE_TAG_RE.search(str(tag))
        if match:
            cwe = f"CWE-{match.group(1)}"
            if cwe not in cwes:
                cwes.append(cwe)
    return tuple(cwes)


def _extract_message(result: dict[str, Any], rule_id: str) -> str:
    msg = result.get("message")
    if isinstance(msg, dict):
        text = msg.get("text")
        if isinstance(text, str) and text.strip():
            return text.strip()
    return f"Rule {rule_id} violation"


def _build_finding(result: dict[str, Any], rules: dict[str, dict[str, Any]]) -> NormalizedFinding:
    rule_id = str(result.get("ruleId") or "QA-11X-UNKNOWN").strip() or "QA-11X-UNKNOWN"
    rule = rules.get(rule_id, {})
    rule_name = str(rule.get("name") or rule_id).strip() or rule_id
    file_path, start_line = _extract_location(result)
    message = _extract_message(result, rule_id)
    severity = _resolve_severity(result, rule)
    digest_input = f"{rule_id}|{file_path}|{start_line}|{message}".encode()
    fingerprint = hashlib.sha256(digest_input).hexdigest()
    return NormalizedFinding(
        fingerprint=fingerprint,
        rule_id=rule_id,
        rule_name=rule_name,
        severity=severity,
        message=message,
        file_path=file_path,
        start_line=start_line,
        cwe_ids=_extract_cwes(rule),
    )


def _process_run(
    run: dict[str, Any],
    findings: list[NormalizedFinding],
) -> int:
    rules = _extract_rules(run)
    results = run.get("results", [])
    if not isinstance(results, list):
        raise SarifValidationError("SARIF run.results must be a list.")
    suppressed = 0
    for item in results:
        if not isinstance(item, dict):
            raise SarifValidationError("Each SARIF result entry must be a JSON object.")
        if _is_suppressed(item):
            suppressed += 1
            continue
        findings.append(_build_finding(item, rules))
    return suppressed


def parse_sarif_document(document: dict[str, Any]) -> ParsedSarif:
    """Validate a parsed SARIF v2.1.0 dict and extract sorted active findings."""
    if document.get("version") != SARIF_SUPPORTED_VERSION:
        raise SarifValidationError(
            f"Unsupported SARIF version '{document.get('version')}'; expected '2.1.0'."
        )
    runs = document.get("runs")
    if not isinstance(runs, list):
        raise SarifValidationError("SARIF document must contain a 'runs' list.")
    findings: list[NormalizedFinding] = []
    suppressed = 0
    for run in runs:
        if not isinstance(run, dict):
            raise SarifValidationError("Each SARIF run entry must be a JSON object.")
        suppressed += _process_run(run, findings)
    findings.sort(
        key=lambda f: (
            SEVERITY_RANK[f.severity],
            f.file_path,
            f.start_line,
            f.rule_id,
            f.fingerprint,
        )
    )
    tool_name, tool_version = _extract_tool_meta(runs)
    return ParsedSarif(
        tool_name=tool_name,
        tool_version=tool_version,
        findings=tuple(findings),
        suppressed_count=suppressed,
    )


def _build_gitlab_identifiers(finding: NormalizedFinding) -> list[dict[str, str]]:
    identifiers = [
        {
            "type": "qa_11x_rule",
            "name": finding.rule_id,
            "value": finding.rule_id,
        }
    ]
    for cwe in finding.cwe_ids:
        identifiers.append({"type": "cwe", "name": cwe, "value": cwe.removeprefix("CWE-")})
    return identifiers


def to_gitlab_sast(parsed: ParsedSarif, timestamp: str | None = None) -> dict[str, Any]:
    """Convert parsed SARIF findings to GitLab SAST Report v15 format."""
    stamp = timestamp or datetime.now(tz=UTC).strftime("%Y-%m-%dT%H:%M:%S")
    scanner_id = re.sub(r"[^a-z0-9_-]+", "_", parsed.tool_name.lower()).strip("_") or "qa_11x"
    vulnerabilities = [
        {
            "id": f.fingerprint,
            "category": "sast",
            "name": f.rule_name,
            "description": f.message,
            "severity": GITLAB_SAST_SEVERITY[f.severity],
            "location": {"file": f.file_path, "start_line": f.start_line},
            "identifiers": _build_gitlab_identifiers(f),
        }
        for f in parsed.findings
    ]
    return {
        "version": GITLAB_SAST_SCHEMA_VERSION,
        "vulnerabilities": vulnerabilities,
        "scan": {
            "analyzer": {
                "id": "qa-11x-ci-adapters",
                "name": "QA-11X CI Adapters",
                "vendor": {"name": "Tecno Consultores"},
                "version": "0.1.0",
            },
            "scanner": {
                "id": scanner_id,
                "name": parsed.tool_name,
                "vendor": {"name": "Tecno Consultores"},
                "version": parsed.tool_version,
            },
            "type": "sast",
            "status": "success",
            "start_time": stamp,
            "end_time": stamp,
        },
    }


def to_gitlab_codequality(parsed: ParsedSarif) -> list[dict[str, Any]]:
    """Convert parsed SARIF findings to GitLab Code Quality JSON array."""
    return [
        {
            "description": f"[{f.rule_id}] {f.message}",
            "check_name": f.rule_id,
            "fingerprint": f.fingerprint,
            "severity": GITLAB_CQ_SEVERITY[f.severity],
            "location": {
                "path": f.file_path,
                "lines": {"begin": f.start_line},
            },
        }
        for f in parsed.findings
    ]


def _count_by_severity(findings: Sequence[NormalizedFinding]) -> dict[str, int]:
    counts = dict.fromkeys(SEVERITY_RANK, 0)
    for finding in findings:
        counts[finding.severity] += 1
    return counts


def to_bitbucket_insights(parsed: ParsedSarif) -> dict[str, Any]:
    """Convert parsed SARIF findings to Bitbucket Code Insights (max 1000 annotations)."""
    counts = _count_by_severity(parsed.findings)
    total = len(parsed.findings)
    truncated = total > BITBUCKET_MAX_ANNOTATIONS
    bounded = parsed.findings[:BITBUCKET_MAX_ANNOTATIONS]
    failed = counts["CRITICAL"] > 0 or counts["HIGH"] > 0
    annotations = [
        {
            "external_id": f.fingerprint[:40],
            "annotation_type": "VULNERABILITY",
            "severity": f.severity,
            "summary": f"[{f.rule_id}] {f.message}"[:450],
            "path": f.file_path,
            "line": f.start_line,
            "result": "FAILED" if f.severity in ("CRITICAL", "HIGH") else "PASSED",
        }
        for f in bounded
    ]
    return {
        "report": {
            "title": "QA-11X Security & Quality Gate",
            "details": (
                f"Active findings: {total} "
                f"(CRITICAL={counts['CRITICAL']}, HIGH={counts['HIGH']}, "
                f"MEDIUM={counts['MEDIUM']}, LOW={counts['LOW']}, "
                f"suppressed={parsed.suppressed_count})."
            ),
            "report_type": "SECURITY",
            "reporter": "qa-11x-ci-adapters",
            "result": "FAILED" if failed else "PASSED",
            "data": [
                {"title": "Critical", "type": "NUMBER", "value": counts["CRITICAL"]},
                {"title": "High", "type": "NUMBER", "value": counts["HIGH"]},
                {"title": "Medium", "type": "NUMBER", "value": counts["MEDIUM"]},
                {"title": "Low", "type": "NUMBER", "value": counts["LOW"]},
                {"title": "Suppressed", "type": "NUMBER", "value": parsed.suppressed_count},
                {"title": "Truncated", "type": "BOOLEAN", "value": truncated},
            ],
        },
        "annotations": annotations,
        "truncated": truncated,
        "total_findings": total,
    }


def _escape_md_cell(text: str) -> str:
    return text.replace("|", "\\|").replace("\n", " ").strip()


def to_summary_markdown(parsed: ParsedSarif) -> str:
    """Render a compact Markdown summary table for Forgejo, Azure, or GitHub."""
    counts = _count_by_severity(parsed.findings)
    lines = [
        f"#### SARIF Findings Summary ({parsed.tool_name} {parsed.tool_version})",
        "",
        "| Severity | Count |",
        "| :--- | ---: |",
        f"| CRITICAL | {counts['CRITICAL']} |",
        f"| HIGH | {counts['HIGH']} |",
        f"| MEDIUM | {counts['MEDIUM']} |",
        f"| LOW | {counts['LOW']} |",
        f"| Suppressed | {parsed.suppressed_count} |",
        f"| **Total Active** | **{len(parsed.findings)}** |",
    ]
    if not parsed.findings:
        return "\n".join(lines) + "\n"
    lines.extend(["", "| Severity | Rule | Location | Message |", "| :--- | :--- | :--- | :--- |"])
    for finding in parsed.findings[:SUMMARY_MAX_ROWS]:
        loc = f"`{finding.file_path}:{finding.start_line}`"
        lines.append(
            f"| {finding.severity} | `{finding.rule_id}` | {loc} | "
            f"{_escape_md_cell(finding.message)} |"
        )
    if len(parsed.findings) > SUMMARY_MAX_ROWS:
        omitted = len(parsed.findings) - SUMMARY_MAX_ROWS
        lines.append(f"\n_...and {omitted} additional finding(s) omitted from compact summary._")
    return "\n".join(lines) + "\n"


def render_output(parsed: ParsedSarif, output_format: str, timestamp: str | None = None) -> str:
    """Serialize parsed SARIF findings into the requested CI native format."""
    if output_format == "gitlab-sast":
        return json.dumps(to_gitlab_sast(parsed, timestamp=timestamp), indent=2) + "\n"
    if output_format == "gitlab-codequality":
        return json.dumps(to_gitlab_codequality(parsed), indent=2) + "\n"
    if output_format == "bitbucket-insights":
        return json.dumps(to_bitbucket_insights(parsed), indent=2) + "\n"
    if output_format == "summary-md":
        return to_summary_markdown(parsed)
    raise SarifValidationError(f"Unsupported output format: '{output_format}'.")


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Validate SARIF v2.1.0 and convert to native CI platform formats."
    )
    parser.add_argument("--input", required=True, help="Path to input SARIF v2.1.0 JSON file.")
    parser.add_argument(
        "--format",
        required=True,
        choices=("gitlab-sast", "gitlab-codequality", "bitbucket-insights", "summary-md"),
        help="Target CI output format.",
    )
    parser.add_argument("--output", help="Optional destination path (writes to stdout if omitted).")
    parser.add_argument(
        "--timestamp",
        help="Optional deterministic ISO-8601 UTC timestamp (YYYY-MM-DDTHH:MM:SS) for GitLab SAST.",
    )
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    """CLI entrypoint returning 0 on success or 1 on validation failure."""
    args = _build_parser().parse_args(argv)
    try:
        input_path = validate_cli_path(args.input, must_exist=True)
        parsed = parse_sarif_document(load_strict_json(input_path.read_text(encoding="utf-8")))
        rendered = render_output(parsed, args.format, timestamp=args.timestamp)
        if args.output:
            output_path = validate_cli_path(args.output, must_exist=False)
            output_path.parent.mkdir(parents=True, exist_ok=True)
            output_path.write_text(rendered, encoding="utf-8")
        else:
            sys.stdout.write(rendered)
    except (SarifValidationError, OSError) as exc:
        sys.stderr.write(f"ERROR: {exc}\n")
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
