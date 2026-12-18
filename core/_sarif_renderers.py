# SPDX-License-Identifier: MIT
# Copyright (C) 2026 Jesus Palencia <sinfallas@gmail.com> (Creado en Tecno Consultores)
"""Native CI platform formatters and escaped inline annotation renderers."""

from __future__ import annotations

import json
import re
from collections.abc import Sequence
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Any

from core._coverage_reports import CoverageSummary, TestSummary, render_metrics_markdown
from core._sarif_security import SarifValidationError, redact_secrets
from core._version import ADAPTERS_VERSION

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
    """Validated findings and tool metadata extracted from one or more SARIF documents."""

    tool_name: str
    tool_version: str
    findings: tuple[NormalizedFinding, ...]
    suppressed_count: int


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
            "name": redact_secrets(f.rule_name),
            "description": redact_secrets(f.message),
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
                "version": ADAPTERS_VERSION,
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
            "description": f"[{f.rule_id}] {redact_secrets(f.message)}",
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
            "summary": f"[{f.rule_id}] {redact_secrets(f.message)}"[:450],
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
    return text.replace("|", "\\|").replace("\r", " ").replace("\n", " ").strip()


def _append_findings_table(lines: list[str], findings: Sequence[NormalizedFinding]) -> None:
    lines.extend(["", "| Severity | Rule | Location | Message |", "| :--- | :--- | :--- | :--- |"])
    for finding in findings[:SUMMARY_MAX_ROWS]:
        loc = f"`{finding.file_path}:{finding.start_line}`"
        safe_msg = _escape_md_cell(redact_secrets(finding.message))
        lines.append(f"| {finding.severity} | `{finding.rule_id}` | {loc} | {safe_msg} |")
    if len(findings) > SUMMARY_MAX_ROWS:
        omitted = len(findings) - SUMMARY_MAX_ROWS
        lines.append(f"\n_...and {omitted} additional finding(s) omitted from compact summary._")


def to_summary_markdown(
    parsed: ParsedSarif,
    coverage: CoverageSummary | None = None,
    tests: TestSummary | None = None,
) -> str:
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
    if parsed.findings:
        _append_findings_table(lines, parsed.findings)
    metrics_md = render_metrics_markdown(coverage, tests)
    if metrics_md:
        lines.extend(["", metrics_md.rstrip("\n")])
    return "\n".join(lines) + "\n"


def _escape_gh_prop(text: str) -> str:
    return (
        text.replace("%", "%25")
        .replace("\r", "%0D")
        .replace("\n", "%0A")
        .replace(":", "%3A")
        .replace(",", "%2C")
    )


def _escape_gh_msg(text: str) -> str:
    return text.replace("%", "%25").replace("\r", "%0D").replace("\n", "%0A")


def to_forgejo_annotations(parsed: ParsedSarif) -> str:
    """Render escaped Forgejo/GitHub workflow commands (::error / ::warning)."""
    lines: list[str] = []
    for finding in parsed.findings:
        cmd = "error" if finding.severity in ("CRITICAL", "HIGH") else "warning"
        file_prop = _escape_gh_prop(finding.file_path)
        title_prop = _escape_gh_prop(f"{finding.rule_id} ({finding.severity})")
        msg = _escape_gh_msg(redact_secrets(finding.message))
        lines.append(
            f"::{cmd} file={file_prop},line={finding.start_line},title={title_prop}::{msg}"
        )
    return ("\n".join(lines) + "\n") if lines else ""


def _escape_azure_val(text: str) -> str:
    return (
        text.replace("%", "%AZP25")
        .replace("\r", "%0D")
        .replace("\n", "%0A")
        .replace(";", "%3B")
        .replace("]", "%5D")
    )


def to_azure_annotations(parsed: ParsedSarif) -> str:
    """Render escaped Azure Pipelines logging commands (##vso[task.logissue ...])."""
    lines: list[str] = []
    for finding in parsed.findings:
        level = "error" if finding.severity in ("CRITICAL", "HIGH") else "warning"
        src = _escape_azure_val(finding.file_path)
        code = _escape_azure_val(finding.rule_id)
        msg = _escape_azure_val(f"[{finding.severity}] {redact_secrets(finding.message)}")
        lines.append(
            f"##vso[task.logissue type={level};sourcepath={src};"
            f"linenumber={finding.start_line};code={code}]{msg}"
        )
    return ("\n".join(lines) + "\n") if lines else ""


def render_output(
    parsed: ParsedSarif,
    output_format: str,
    timestamp: str | None = None,
    metrics: tuple[CoverageSummary | None, TestSummary | None] = (None, None),
) -> str:
    """Serialize parsed SARIF findings into the requested CI native format."""
    json_builders: dict[str, Any] = {
        "gitlab-sast": lambda: to_gitlab_sast(parsed, timestamp=timestamp),
        "gitlab-codequality": lambda: to_gitlab_codequality(parsed),
        "bitbucket-insights": lambda: to_bitbucket_insights(parsed),
    }
    if output_format in json_builders:
        return json.dumps(json_builders[output_format](), indent=2) + "\n"
    text_builders: dict[str, Any] = {
        "summary-md": lambda: to_summary_markdown(parsed, coverage=metrics[0], tests=metrics[1]),
        "forgejo-annotations": lambda: to_forgejo_annotations(parsed),
        "azure-annotations": lambda: to_azure_annotations(parsed),
    }
    if output_format in text_builders:
        return str(text_builders[output_format]())
    raise SarifValidationError(f"Unsupported output format: '{output_format}'.")
