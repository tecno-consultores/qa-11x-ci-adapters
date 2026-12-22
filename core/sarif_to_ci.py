# SPDX-License-Identifier: MIT
# Copyright (C) 2026 Jesus Palencia <sinfallas@gmail.com> (Creado en Tecno Consultores)
"""CLI entrypoint and public facade for SARIF v2.1.0 (R6), R1 attestation, and CI exports."""

from __future__ import annotations

import argparse
import json
import os
import sys
from collections.abc import Sequence
from pathlib import Path

sys.path.append(str(Path(__file__).resolve().parent.parent))

from core._cosign_bundle import (
    COSIGN_BUNDLE_REL,
    COSIGN_HEADER_NAME,
    MAX_COSIGN_BUNDLE_BYTES,
    CosignBundleVerification,
    build_cosign_hub_headers,
    format_cosign_bundle_status,
    sign_attestation_trusted,
    verify_cosign_bundle_sidecar,
)
from core._coverage_reports import (
    CoverageSummary,
    MutationSummary,
    TestSummary,
    build_ci_gate_result,
    parse_coverage_file,
    parse_junit_xml,
    parse_mutation_summary,
    read_bounded_report_text,
    render_metrics_markdown,
)
from core._sarif_parser import (
    SARIF_SUPPORTED_VERSION,
    merge_sarif_documents,
    parse_sarif_document,
)
from core._sarif_renderers import (
    BITBUCKET_MAX_ANNOTATIONS,
    GITLAB_CQ_SEVERITY,
    GITLAB_SAST_SCHEMA_VERSION,
    GITLAB_SAST_SEVERITY,
    SEVERITY_RANK,
    SUMMARY_MAX_ROWS,
    NormalizedFinding,
    ParsedSarif,
    render_output,
    to_azure_annotations,
    to_bitbucket_insights,
    to_forgejo_annotations,
    to_gitlab_codequality,
    to_gitlab_sast,
    to_summary_markdown,
)
from core._sarif_security import (
    AttestationVerification,
    SarifValidationError,
    compute_fallback_attestation_sha,
    load_openvex_not_affected,
    load_strict_json,
    redact_secrets,
    sanitize_artifact_uri,
    validate_cli_path,
    verify_pr_verdict_attestation,
)
from core._version import ADAPTERS_VERSION

__all__ = [
    "ADAPTERS_VERSION",
    "BITBUCKET_MAX_ANNOTATIONS",
    "COSIGN_BUNDLE_REL",
    "COSIGN_HEADER_NAME",
    "GITLAB_CQ_SEVERITY",
    "GITLAB_SAST_SCHEMA_VERSION",
    "GITLAB_SAST_SEVERITY",
    "MAX_COSIGN_BUNDLE_BYTES",
    "SARIF_SUPPORTED_VERSION",
    "SEVERITY_RANK",
    "SUMMARY_MAX_ROWS",
    "AttestationVerification",
    "CosignBundleVerification",
    "CoverageSummary",
    "MutationSummary",
    "NormalizedFinding",
    "ParsedSarif",
    "SarifValidationError",
    "TestSummary",
    "build_ci_gate_result",
    "build_cosign_hub_headers",
    "compute_fallback_attestation_sha",
    "format_cosign_bundle_status",
    "load_openvex_not_affected",
    "load_strict_json",
    "main",
    "merge_sarif_documents",
    "parse_coverage_file",
    "parse_junit_xml",
    "parse_mutation_summary",
    "parse_sarif_document",
    "redact_secrets",
    "render_metrics_markdown",
    "render_output",
    "sanitize_artifact_uri",
    "to_azure_annotations",
    "to_bitbucket_insights",
    "to_forgejo_annotations",
    "to_gitlab_codequality",
    "to_gitlab_sast",
    "to_summary_markdown",
    "validate_cli_path",
    "verify_cosign_bundle_sidecar",
    "verify_pr_verdict_attestation",
]


def _write_or_stdout(rendered: str, out_arg: str | None) -> None:
    if out_arg:
        output_path = validate_cli_path(out_arg, must_exist=False)
        output_path.parent.mkdir(parents=True, exist_ok=True)
        output_path.write_text(rendered, encoding="utf-8")
    else:
        sys.stdout.write(rendered)


def _load_optional_junit(raw_path: str | None) -> TestSummary | None:
    if not raw_path:
        return None
    junit_path = validate_cli_path(raw_path, must_exist=True)
    return parse_junit_xml(read_bounded_report_text(junit_path), source=junit_path.name)


def _load_optional_mutation(raw_path: str | None) -> MutationSummary | None:
    if not raw_path:
        return None
    return parse_mutation_summary(validate_cli_path(raw_path, must_exist=True))


def _load_optional_metrics(
    args: argparse.Namespace,
) -> tuple[CoverageSummary | None, TestSummary | None, MutationSummary | None]:
    cov = (
        parse_coverage_file(validate_cli_path(args.coverage, must_exist=True))
        if args.coverage
        else None
    )
    return cov, _load_optional_junit(args.junit), _load_optional_mutation(args.mutation_summary)


def _format_cosign_output(res: CosignBundleVerification, args: argparse.Namespace) -> str:
    if args.emit_cosign_header:
        return f"{res.header_b64}\n"
    if args.json:
        return json.dumps(res.to_metadata_dict(), sort_keys=True, separators=(",", ":")) + "\n"
    return f"{res.short_sha}\n"


def _run_sign_mode(args: argparse.Namespace) -> bool:
    if not args.sign_attestation:
        return False
    att_path = validate_cli_path(args.sign_attestation, must_exist=True)
    key_raw = args.sign_key or os.environ.get("QA11X_COSIGN_KEY", "")
    key_path = validate_cli_path(key_raw, must_exist=True) if key_raw else None
    sign_attestation_trusted(
        att_path,
        key_path=key_path,
        hmac_key=os.environ.get("QA11X_ATTESTATION_KEY", ""),
    )
    return True


def _run_cosign_mode(args: argparse.Namespace) -> bool:
    if _run_sign_mode(args):
        return True
    if not args.verify_cosign_bundle:
        return False
    bundle_path = validate_cli_path(args.verify_cosign_bundle, must_exist=True)
    artifact_path = (
        validate_cli_path(args.cosign_artifact, must_exist=True) if args.cosign_artifact else None
    )
    res = verify_cosign_bundle_sidecar(bundle_path, artifact_path=artifact_path)
    _write_or_stdout(_format_cosign_output(res, args), args.output)
    return True


def _run_attestation_mode(args: argparse.Namespace) -> bool:
    if args.verify_attestation:
        att_path = validate_cli_path(args.verify_attestation, must_exist=True)
        key = os.environ.get("QA11X_ATTESTATION_KEY")
        res = verify_pr_verdict_attestation(att_path, hmac_key=key)
        _write_or_stdout(f"{res.short_sha}\n", args.output)
        return True
    if args.fallback_attestation:
        digest = compute_fallback_attestation_sha([Path(p) for p in args.fallback_attestation])
        _write_or_stdout(f"{digest[:12]}\n", args.output)
        return True
    return _run_cosign_mode(args)


def _run_auxiliary_mode(
    args: argparse.Namespace,
    metrics: tuple[CoverageSummary | None, TestSummary | None, MutationSummary | None],
) -> bool:
    cov, tests, mutation = metrics
    if _run_attestation_mode(args):
        return True
    if args.emit_ci_result:
        payload = build_ci_gate_result(os.environ, coverage=cov, tests=tests, mutation=mutation)
        _write_or_stdout(json.dumps(payload, indent=2) + "\n", args.emit_ci_result)
        return True
    if args.metrics_md and not args.inputs:
        _write_or_stdout(render_metrics_markdown(cov, tests, mutation), args.metrics_md)
        return True
    return False


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Validate SARIF v2.1.0 (R6), merge multi-SARIF, and convert to CI formats."
    )
    parser.add_argument(
        "--input", dest="inputs", action="append", help="Path to SARIF v2.1.0 file (repeatable)."
    )
    parser.add_argument(
        "--format",
        choices=(
            "gitlab-sast",
            "gitlab-codequality",
            "bitbucket-insights",
            "summary-md",
            "forgejo-annotations",
            "azure-annotations",
        ),
        help="Target CI output format.",
    )
    parser.add_argument("--output", help="Optional destination path (stdout if omitted).")
    parser.add_argument("--timestamp", help="Deterministic ISO-8601 UTC timestamp for GitLab SAST.")
    parser.add_argument("--openvex", help="Optional OpenVEX .openvex.json file for not_affected.")
    parser.add_argument("--coverage", help="Optional Cobertura XML or LCOV .info coverage report.")
    parser.add_argument("--junit", help="Optional JUnit XML test report.")
    parser.add_argument(
        "--mutation-summary",
        help="Optional .agents/.cache/mutation_summary.json (schema_version 1.0).",
    )
    parser.add_argument("--metrics-md", help="Write standalone Markdown metrics summary to path.")
    parser.add_argument(
        "--verify-attestation",
        help="Verify pr_verdict_attestation.json read-only.",
    )
    parser.add_argument(
        "--verify-cosign-bundle",
        help="Verify detached .cosign.bundle sidecar read-only (C-02 / I1).",
    )
    parser.add_argument(
        "--cosign-artifact",
        help="Optional target artifact path to verify against --verify-cosign-bundle digest.",
    )
    parser.add_argument(
        "--emit-cosign-header",
        action="store_true",
        help="Emit base64 X-QA11X-Cosign-Bundle header value with --verify-cosign-bundle.",
    )
    parser.add_argument(
        "--json",
        action="store_true",
        help="Emit compact ANSI-free JSON metadata with --verify-cosign-bundle.",
    )
    parser.add_argument(
        "--fallback-attestation",
        nargs="+",
        help="Compute deterministic read-only fallback SHA-256 over artifact files.",
    )
    parser.add_argument(
        "--sign-attestation",
        help="Seal HMAC and/or sign detached .cosign.bundle via trusted adapter code (C-02).",
    )
    parser.add_argument(
        "--sign-key",
        help="Optional external Cosign private key path for --sign-attestation.",
    )
    parser.add_argument("--emit-ci-result", help="Write ci_gate_result.json (1.0.0) from env vars.")
    return parser


def _run_sarif_mode(
    args: argparse.Namespace, cov: CoverageSummary | None, tests: TestSummary | None
) -> None:
    if not args.inputs or not args.format:
        raise SarifValidationError("Both --input and --format are required for SARIF conversion.")
    docs = [
        load_strict_json(validate_cli_path(raw, must_exist=True).read_text(encoding="utf-8"))
        for raw in args.inputs
    ]
    vex_ids = (
        load_openvex_not_affected(validate_cli_path(args.openvex, must_exist=True))
        if args.openvex
        else frozenset()
    )
    parsed = merge_sarif_documents(docs, vex_not_affected=vex_ids)
    rendered = render_output(parsed, args.format, timestamp=args.timestamp, metrics=(cov, tests))
    _write_or_stdout(rendered, args.output)


def main(argv: Sequence[str] | None = None) -> int:
    """CLI entrypoint returning 0 on success or 1 on validation failure."""
    args = _build_parser().parse_args(argv)
    try:
        cov, tests, mutation = _load_optional_metrics(args)
        if not _run_auxiliary_mode(args, (cov, tests, mutation)):
            _run_sarif_mode(args, cov, tests)
    except (SarifValidationError, OSError) as exc:
        sys.stderr.write(f"ERROR: {redact_secrets(str(exc))}\n")
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
