# SPDX-License-Identifier: MIT
# Copyright (C) 2026 Jesus Palencia <sinfallas@gmail.com> (Creado en Tecno Consultores)
"""Offline pure-stdlib Cobertura/LCOV/JUnit parsers and ci_gate_result.json builder."""

from __future__ import annotations

import math
import re
from collections.abc import Mapping
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from core._sarif_security import SarifValidationError, load_strict_json, redact_secrets

CI_GATE_RESULT_SCHEMA_VERSION = "1.0.0"
MUTATION_SUMMARY_SCHEMA_VERSION = "1.0"
MAX_REPORT_BYTES = 16 * 1024 * 1024
_VALID_MUTATION_MODES = frozenset({"full", "incremental"})

XXE_FORBIDDEN_RE = re.compile(r"<!ENTITY|<!DOCTYPE|<!ELEMENT|<!ATTLIST", re.IGNORECASE)
XML_COMMENT_RE = re.compile(r"<!--.*?-->", re.DOTALL)
ATTR_RE = re.compile(r"""([A-Za-z0-9_:-]+)\s*=\s*(?:"([^"]*)"|'([^']*)')""")


@dataclass(frozen=True)
class CoverageSummary:
    """Normalized line and branch coverage summary from Cobertura XML or LCOV."""

    fmt: str
    source: str
    line_pct: float
    branch_pct: float | None
    lines_covered: int
    lines_valid: int
    branches_covered: int
    branches_valid: int

    def to_dict(self) -> dict[str, Any]:
        """Serialize coverage summary for ci_gate_result.json."""
        return {
            "format": self.fmt,
            "source": self.source,
            "line_pct": self.line_pct,
            "branch_pct": self.branch_pct,
            "lines_covered": self.lines_covered,
            "lines_valid": self.lines_valid,
            "branches_covered": self.branches_covered,
            "branches_valid": self.branches_valid,
        }


@dataclass(frozen=True)
class TestSummary:
    """Normalized test execution summary parsed from JUnit XML."""

    source: str
    total: int
    passed: int
    failed: int
    errors: int
    skipped: int

    def to_dict(self) -> dict[str, Any]:
        """Serialize test summary for ci_gate_result.json."""
        return {
            "source": self.source,
            "total": self.total,
            "passed": self.passed,
            "failed": self.failed,
            "errors": self.errors,
            "skipped": self.skipped,
        }


@dataclass(frozen=True)
class MutationSummary:
    """Normalized mutation score summary parsed from .agents/.cache/mutation_summary.json."""

    msi_pct: float | None
    mode: str


def _is_valid_msi_number(raw_msi: Any) -> bool:
    return isinstance(raw_msi, (int, float)) and not isinstance(raw_msi, bool)


def _validate_msi_pct(raw_msi: Any) -> float | None:
    if raw_msi is None:
        return None
    if not _is_valid_msi_number(raw_msi):
        raise SarifValidationError(f"Invalid mutation_msi_pct value: {raw_msi!r}.")
    val = float(raw_msi)
    if math.isfinite(val) and 0.0 <= val <= 100.0:
        return round(val, 2)
    raise SarifValidationError(f"Out-of-range mutation_msi_pct: {raw_msi!r}.")


def _resolve_mutation_mode(raw_mode: Any) -> str:
    if isinstance(raw_mode, str) and raw_mode in _VALID_MUTATION_MODES:
        return raw_mode
    raise SarifValidationError(f"Invalid mutation_mode in mutation_summary.json: {raw_mode!r}.")


def parse_mutation_summary(path: Path) -> MutationSummary:
    """Parse optional .agents/.cache/mutation_summary.json (schema_version 1.0)."""
    doc = load_strict_json(path.read_text(encoding="utf-8"))
    if not isinstance(doc, dict):
        raise SarifValidationError("Malformed mutation_summary.json: expected JSON object.")
    if str(doc.get("schema_version", "")) != MUTATION_SUMMARY_SCHEMA_VERSION:
        raise SarifValidationError(
            f"Unsupported mutation_summary.json schema_version: {doc.get('schema_version')!r}."
        )
    msi_pct = _validate_msi_pct(doc.get("mutation_msi_pct"))
    mode = _resolve_mutation_mode(doc.get("mutation_mode"))
    return MutationSummary(msi_pct=msi_pct, mode=mode)


def read_bounded_report_text(path: Path) -> str:
    """Read a coverage/test report up to MAX_REPORT_BYTES (anti-DoS)."""
    with path.open("rb") as handle:
        data = handle.read(MAX_REPORT_BYTES + 1)
    if len(data) > MAX_REPORT_BYTES:
        raise SarifValidationError(
            f"Report '{path.name}' exceeds maximum allowed size ({MAX_REPORT_BYTES} bytes)."
        )
    try:
        return data.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise SarifValidationError(f"Invalid UTF-8 in report '{path.name}': {exc}") from exc


def _assert_safe_xml(raw_xml: str) -> str:
    if XXE_FORBIDDEN_RE.search(raw_xml):
        raise SarifValidationError("Anti-XXE violation: XML with <!DOCTYPE or <!ENTITY rejected.")
    return XML_COMMENT_RE.sub("", raw_xml)


def _extract_tag_attrs(clean_xml: str, tag: str) -> list[dict[str, str]]:
    pattern = re.compile(rf"<{tag}\b([^<>]*)/?>")
    found: list[dict[str, str]] = []
    for match in pattern.finditer(clean_xml):
        attrs: dict[str, str] = {}
        for attr_match in ATTR_RE.finditer(match.group(1)):
            val = attr_match.group(2) if attr_match.group(2) is not None else attr_match.group(3)
            attrs[attr_match.group(1)] = val
        found.append(attrs)
    return found


def _safe_nonneg_int(raw: str | None) -> int:
    text = (raw or "").strip()
    if not text:
        return 0
    try:
        value = int(text)
    except ValueError as exc:
        raise SarifValidationError(f"Invalid integer metric value: '{raw}'.") from exc
    if value < 0:
        raise SarifValidationError(f"Negative metric value forbidden: '{raw}'.")
    return value


def _validate_rate_bounds(rate: float, raw: str | None) -> float:
    if not math.isfinite(rate) or not (0.0 <= rate <= 1.0):
        raise SarifValidationError(f"Out-of-range coverage rate: '{raw}'.")
    return round(rate * 100.0, 2)


def _safe_rate_pct(raw: str | None) -> float | None:
    text = (raw or "").strip()
    if not text:
        return None
    try:
        rate = float(text)
    except ValueError as exc:
        raise SarifValidationError(f"Invalid floating-point rate: '{raw}'.") from exc
    return _validate_rate_bounds(rate, raw)


def _compute_pct(covered: int, valid: int, fallback_rate: str | None) -> float | None:
    if valid > 0:
        return round((covered * 100.0) / valid, 2)
    return _safe_rate_pct(fallback_rate)


def parse_cobertura_xml(raw_xml: str, source: str) -> CoverageSummary:
    """Parse a Cobertura XML report offline after anti-XXE verification."""
    clean = _assert_safe_xml(raw_xml)
    roots = _extract_tag_attrs(clean, "coverage")
    if not roots:
        raise SarifValidationError("Malformed Cobertura XML: missing <coverage> root element.")
    root = roots[0]
    lines_cov = _safe_nonneg_int(root.get("lines-covered"))
    lines_val = _safe_nonneg_int(root.get("lines-valid"))
    br_cov = _safe_nonneg_int(root.get("branches-covered"))
    br_val = _safe_nonneg_int(root.get("branches-valid"))
    line_pct = _compute_pct(lines_cov, lines_val, root.get("line-rate"))
    if line_pct is None:
        raise SarifValidationError("Malformed Cobertura XML: missing line-rate or lines-valid.")
    branch_pct = _compute_pct(br_cov, br_val, root.get("branch-rate"))
    return CoverageSummary(
        fmt="cobertura",
        source=source,
        line_pct=line_pct,
        branch_pct=branch_pct,
        lines_covered=lines_cov,
        lines_valid=lines_val,
        branches_covered=br_cov,
        branches_valid=br_val,
    )


def _accumulate_lcov_line(line: str, counters: dict[str, int]) -> bool:
    for prefix in ("LF:", "LH:", "BRF:", "BRH:"):
        if line.startswith(prefix):
            counters[prefix] += _safe_nonneg_int(line[len(prefix) :])
            return True
    return line.startswith("SF:") or line == "end_of_record"


def _scan_lcov_counters(raw_lcov: str) -> dict[str, int]:
    counters = {"LF:": 0, "LH:": 0, "BRF:": 0, "BRH:": 0}
    has_records = False
    for raw_line in raw_lcov.splitlines():
        line = raw_line.strip()
        if line and _accumulate_lcov_line(line, counters):
            has_records = True
    if not has_records:
        raise SarifValidationError("Malformed LCOV report: no LCOV records found.")
    return counters


def parse_lcov_info(raw_lcov: str, source: str) -> CoverageSummary:
    """Parse an LCOV .info report offline into normalized line/branch metrics."""
    counters = _scan_lcov_counters(raw_lcov)
    lines_val, lines_cov = counters["LF:"], counters["LH:"]
    br_val, br_cov = counters["BRF:"], counters["BRH:"]
    line_pct = round((lines_cov * 100.0) / lines_val, 2) if lines_val > 0 else 0.0
    branch_pct = round((br_cov * 100.0) / br_val, 2) if br_val > 0 else None
    return CoverageSummary(
        fmt="lcov",
        source=source,
        line_pct=line_pct,
        branch_pct=branch_pct,
        lines_covered=lines_cov,
        lines_valid=lines_val,
        branches_covered=br_cov,
        branches_valid=br_val,
    )


def parse_coverage_file(path: Path) -> CoverageSummary:
    """Auto-detect and parse a Cobertura XML or LCOV .info coverage artifact."""
    raw = read_bounded_report_text(path)
    if path.suffix.lower() == ".xml" or raw.lstrip().startswith("<"):
        return parse_cobertura_xml(raw, source=path.name)
    return parse_lcov_info(raw, source=path.name)


def _sum_suite_counters(suites: list[dict[str, str]]) -> tuple[int, int, int, int]:
    total = sum(_safe_nonneg_int(s.get("tests")) for s in suites)
    failed = sum(_safe_nonneg_int(s.get("failures")) for s in suites)
    errors = sum(_safe_nonneg_int(s.get("errors")) for s in suites)
    skipped = sum(_safe_nonneg_int(s.get("skipped")) for s in suites)
    return total, failed, errors, skipped


def _fallback_testcase_counts(clean_xml: str) -> tuple[int, int, int, int]:
    cases = _extract_tag_attrs(clean_xml, "testcase")
    if not cases:
        return 0, 0, 0, 0
    return (
        len(cases),
        len(_extract_tag_attrs(clean_xml, "failure")),
        len(_extract_tag_attrs(clean_xml, "error")),
        len(_extract_tag_attrs(clean_xml, "skipped")),
    )


def parse_junit_xml(raw_xml: str, source: str) -> TestSummary:
    """Parse a JUnit XML report offline after anti-XXE verification."""
    clean = _assert_safe_xml(raw_xml)
    suites = _extract_tag_attrs(clean, "testsuite")
    if not suites:
        raise SarifValidationError("Malformed JUnit XML: missing <testsuite> element.")
    total, failed, errors, skipped = _sum_suite_counters(suites)
    if total == 0:
        total, failed, errors, skipped = _fallback_testcase_counts(clean)
    passed = max(0, total - failed - errors - skipped)
    return TestSummary(
        source=source,
        total=total,
        passed=passed,
        failed=failed,
        errors=errors,
        skipped=skipped,
    )


def _format_coverage_row(coverage: CoverageSummary) -> str:
    branch_lbl = f"{coverage.branch_pct:.2f}%" if coverage.branch_pct is not None else "N/A"
    return (
        f"| Coverage ({coverage.fmt}) | Lines `{coverage.line_pct:.2f}%`, "
        f"Branches `{branch_lbl}` (`{coverage.source}`) |"
    )


def _format_mutation_row(mutation: MutationSummary) -> str:
    msi_lbl = f"{mutation.msi_pct:.2f}%" if mutation.msi_pct is not None else "N/A"
    return f"| Mutation MSI ({mutation.mode}) | `{msi_lbl}` |"


def _collect_metric_rows(
    coverage: CoverageSummary | None,
    tests: TestSummary | None,
    mutation: MutationSummary | None,
) -> list[str]:
    rows: list[str] = []
    if coverage is not None:
        rows.append(_format_coverage_row(coverage))
    if tests is not None:
        rows.append(
            f"| JUnit Tests | Total `{tests.total}` (passed `{tests.passed}`, "
            f"failed `{tests.failed}`, errors `{tests.errors}`, skipped `{tests.skipped}`) |"
        )
    if mutation is not None:
        rows.append(_format_mutation_row(mutation))
    return rows


def render_metrics_markdown(
    coverage: CoverageSummary | None,
    tests: TestSummary | None,
    mutation: MutationSummary | None = None,
) -> str:
    """Render compact Markdown coverage, JUnit test, and mutation summary tables."""
    rows = _collect_metric_rows(coverage, tests, mutation)
    if not rows:
        return ""
    header = ["#### Coverage & Test Summary", "", "| Metric | Value |", "| :--- | :--- |"]
    return "\n".join([*header, *rows]) + "\n"


def _parse_int_env(env: Mapping[str, str], key: str, default: int = 0) -> int:
    raw = env.get(key, "").strip()
    if not raw:
        return default
    try:
        return int(raw)
    except ValueError as exc:
        raise SarifValidationError(f"Invalid integer field {key}='{raw}'.") from exc


def build_ci_gate_result(
    env: Mapping[str, str],
    coverage: CoverageSummary | None = None,
    tests: TestSummary | None = None,
    mutation: MutationSummary | None = None,
) -> dict[str, Any]:
    """Build deterministic ci_gate_result.json (schema_version 1.0.0) without shell printf."""
    payload: dict[str, Any] = {
        "schema_version": CI_GATE_RESULT_SCHEMA_VERSION,
        "provider": env.get("QA_GATE_PROVIDER", "local"),
        "tier": env.get("QA_GATE_TIER", "standard"),
        "lang": env.get("QA_GATE_LANG", "auto"),
        "blast_plan_tier": env.get("QA_GATE_BLAST_PLAN_TIER", "pr-targeted"),
        "estimated_savings_pct": _parse_int_env(env, "QA_GATE_SAVINGS_PCT", 0),
        "graph": env.get("QA_GATE_GRAPH", "SKIPPED"),
        "skipped_gates": _parse_int_env(env, "QA_GATE_SKIPPED_GATES", 0),
        "sarif_path": redact_secrets(env.get("QA_GATE_SARIF_PATH", "")),
        "verdict_sha": redact_secrets(env.get("QA_GATE_VERDICT_SHA", "")),
        "exports": redact_secrets(env.get("QA_GATE_EXPORTS", "")),
        "verdict": env.get("QA_GATE_VERDICT", "FAIL"),
        "exit_code": _parse_int_env(env, "QA_GATE_EXIT_CODE", 1),
    }
    if coverage is not None:
        payload["coverage"] = coverage.to_dict()
    if tests is not None:
        payload["tests"] = tests.to_dict()
    if mutation is not None:
        payload["mutation_msi_pct"] = mutation.msi_pct
        payload["mutation_mode"] = mutation.mode
    return payload
