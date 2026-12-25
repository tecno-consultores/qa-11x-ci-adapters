<!-- SPDX-License-Identifier: MIT -->
<!-- Copyright (C) 2026 Jesus Palencia <sinfallas@gmail.com> (Creado en Tecno Consultores) -->

# Changelog

> **Language / Idioma:** **English** | [Español](CHANGELOG.es.md)

All notable changes to `qa-11x-ci-adapters` will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Changed
- **Shared Graphify AST Builder Sync (`scripts/actualizar-grafos-graphify.sh`):** Synced canonical AST builder with `qa-testing-blueprints` (`*.astro`/`*.razor`/`*.cshtml` freshness tracking and `.astro`/`.react-router`/`.tanstack` cache exclusions).

## [1.2.0] - 2026-12-24

### Added
- **GitLab SAST `15.2.5` & Verification-Only Jenkins, CircleCI and Buildkite Adapters (`SPEC-CI-V120-EXTRA-PROVIDERS`, `core/`, `schemas/`, `jenkins/`, `circleci/`, `buildkite/`, `tests/`):**
  - Updated default GitLab SAST emission to `15.2.5` (`core/_sarif_renderers.py`, optional `$schema` in `schemas/gitlab-sast.v15.schema.json`).
  - Added auto-detection and safe diff resolution for `jenkins`, `circleci`, and `buildkite` in `core/qa-11x-ci-runner.sh` and `schemas/ci-gate-result.v1.schema.json`.
  - Added Verification-Only templates (`jenkins/Jenkinsfile.qa-11x`, `circleci/qa-11x-gate.yml`, `buildkite/qa-11x-gate.yml`) with pinned `@sha256:` digests, explicit timeouts, zero `/var/run/docker.sock`, and static audit coverage (including Groovy Jenkinsfile support) in `core/validate_adapters.py`.

## [1.1.3] - 2026-12-24

### Fixed
- **BATS `kcov` Line Coverage (`core/qa-11x-ci-runner.sh`, `ROADMAP.{md,es.md}`):** Collapsed `DOCKER_HARDEN_FLAGS` array initialization onto a single line so Bash `xtrace` / `kcov` no longer counts 8 non-traced array element lines as uncovered (`96.15%` coverage, `150/156 >= 95.0%`), and synchronized `ROADMAP.{md,es.md}` delivered history.

## [1.1.2] - 2026-12-22

### Security, Mutation & Laboratory (2026-12-22 Audit Remediation)
- **Trusted Cosign Isolation & Anti-XXE (`CON-02`, `CON-24`):** Isolated untrusted PR `generate_pr_verdict.py` execution inside `--network none` `/app:ro` containers with zero signing keys in `core/qa-11x-ci-runner.sh` (removing `|| true`), added trusted `sign_attestation_trusted`/`--sign-attestation`, Anti-XXE + `16 MiB` XML cap in `core/_coverage_reports.py`, and sensitive-root containment guards in `core/_sarif_security.py`.
- **L08, Governance & `QA-LAB-11X-STD`:** Expanded `[tool.mutmut]` to all 7 security-critical core modules, added `.agents/boundaries.json`, `scripts/actualizar-grafos-graphify.sh`, EARS spec `docs/specs/features/v111-ola0-cosign-and-lab.spec.md`, and 5-scenario `QA-LAB-11X-STD` runner (`tests/lab/run-lab.py --json`).

### Changed
- **Runner Sync (`@sinfallas/mcp-qa-11x@3.24.0`):** Updated `core/qa-11x-ci-runner.sh` (`MCP_QA_11X_PKG`), unit/lab/BATS assertions, spec `v020-runner-and-provider-docs.spec.md`, and bilingual docs (`README`, `TESTING`, `SECURITY`) to `@sinfallas/mcp-qa-11x@3.24.0` (`QA-11X v3.24`, `46` static rules incl. `QA-IGNORE-FORBIDDEN`).

## [1.1.1] - 2026-12-18

### Added & Changed
- **Runner Sync (`@sinfallas/mcp-qa-11x@3.23.2`):** Pinned `core/qa-11x-ci-runner.sh` to `@sinfallas/mcp-qa-11x@3.23.2` alongside Wave 5.5 hardening.
- **Wave 5.5 Stabilization (`v1.2.1`, `C-02`, `H-06`, `M-06`, `M-07`, `L-02`):**
  - Added Producer-First detached `.cosign.bundle` propagation (`core/_cosign_bundle.py`, `--cosign-bundle`, `--hub-ingest-script`, pinned `@sinfallas/mcp-qa-11x@3.23.1`) (`C-02`), aligned SARIF `SEC-06`/`SEC-PATH-01`/`I4`/64-hex redaction (`core/_sec06_redactor.py`) (`H-06`), and aligned `mutation-summary` schema removing `"skipped"` (`M-06`).
  - Added `--json` (`QA_OUTPUT_JSON=1`) compact ANSI-free output to `core/qa-11x-ci-runner.sh` (`L-02`), upgraded `architecture/qa-11x-ci-adapters.calm.json` to `QA-11X v3.23`, and updated spec traceability (`85/85` Pytest `99.77%`, `13/13` BATS `97.80%` kcov, `qa-lab` `0.06s`, Graphify AST `1,005` nodes / `0` violations).
- **Mandate #5 — Strict AI Token Economy (`QA-AI-TOKEN-ECON-01`, `core/validate_adapters.py`, `tests/lab/verify_lab.py`):**
  - Switched `validate_adapters.py` JSON stdout (`--format json` / `--json`) to compact minified, ANSI-free output (`PASS <= 2 KB`) with bounded `findings` truncation (`--limit` default `20`, `--full` opt-in, `truncated: true`, `remaining: N`, `FAIL <= 8 KB`).
  - Added automated offline `QA-AI-TOKEN-ECON-01` assertions (`PASS <= 2 KB`, massive `FAIL <= 8 KB`, `0` ANSI, `llms.txt <= 4 KB`, `AGENTS.md <= 8 KB`) to `tests/lab/verify_lab.py`.

## [1.1.0] - 2026-12-16

### Added
- **Consumer-First (`I1`) Additive Mutation Summary Emission (Step 20B):**
  - Extended `schemas/ci-gate-result.v1.schema.json` (`schema_version: "1.0.0"`) with strictly optional properties `mutation_msi_pct` (`number | null`, `0..100`) and `mutation_mode` (`"full" | "incremental" | null`).
  - Added pure Python 3.15 stdlib `MutationSummary` and `parse_mutation_summary()` in `core/_coverage_reports.py` (with `--mutation-summary` flag in `core/sarif_to_ci.py` and `core/qa-11x-ci-runner.sh` auto-discovering `.agents/.cache/mutation_summary.json` per `I8`), emitting `mutation_msi_pct` & `mutation_mode` ONLY when present and valid (preserving `100%` `v1.0.0` parity when absent or skipped).
  - Verified transparent multi-SARIF ingestion of Wave 5 zero-snippet `squawk-migrations.sarif` and `opengrep.sarif` reports alongside `qa-11x-audit.sarif`.
  - Rotated pinned `sinfallas/base-python-uv:3.15` digests across all adapters, templates, runner, and fixtures to `@sha256:b7b2fe03...` (`squawk`/`cosign`/`zizmor`), bumped version to `1.1.0`, and certified (`55/55` Pytest `99.64%` branch cov, `8/8` BATS `97.22%` kcov, `3/3` provider lab, `tests/lab/verify_lab.py` `0.03s` Zero-Footprint).

## [1.0.0] - 2026-12-15

### Added
- Frozen Draft 2020-12 JSON Schemas under `schemas/`: `ci-gate-result.v1.schema.json` (`1.0.0`), `gitlab-sast.v15.schema.json` (`15.0.7`), `gitlab-codequality.v1.schema.json`, and `bitbucket-code-insights.v1.schema.json`.
- Pure Python 3.15 stdlib offline JSON Schema validator & v1.0.0 contract freeze suite (`tests/test_v100_contract_freeze.unit.py`) asserting backward-compatible native report schemas, read-only snippet-stripped (`SEC-06`) compatibility with `qa-11x-hub` and `qa-11x-compliance-bundle`, fail-closed breaking-change detection, and Verification-Only compliance across all `4` platform templates.

### Changed
- Graduated Milestone 3 (`v1.0.0`) across `pyproject.toml`, `core/_version.py` (`ADAPTERS_VERSION = "1.0.0"`), `architecture/qa-11x-ci-adapters.calm.json`, and finalized GitLab CI/CD Component Catalog & Forgejo/Gitea verification guides in `docs/consumption.{md,es.md}` (`54/54` Pytest `99.74%` cov, `7/7` BATS `97.17%` `kcov`, `make qa-lab` Zero-Footprint).

## [0.3.0] - 2026-12-14

### Added
- **Zero-New-OCI-Image Runner Distribution (Milestone 1 · `v0.2.0`):**
  - Updated `azure-pipelines/qa-11x-gate.yml` with explicit `checkout: qa11xAdapters` (`fetchDepth: 1`, `persistCredentials: false`, `path: _qa11x_adapters`), native `CodeAnalysisLogs` SARIF build artifact publishing, parameterized `pool` (removing floating `ubuntu-latest`), and `PublishTestResults@2` / `PublishCodeCoverageResults@2`.
  - Updated `templates/qa-11x-gate/template.yml` and `bitbucket/qa-11x-gate.yml` to resolve `core/qa-11x-ci-runner.sh` via vendored `runner_path` (+ optional 64-hex `runner_sha256`) or fail-closed SHA-40 `git checkout --detach` inside digest-pinned `sinfallas/base-bash-qa@sha256:...`, plus GitLab `artifacts: reports:` (`coverage_report` Cobertura + `junit`).
  - Preserved Forgejo/Gitea `${{ github.action_path }}/../../core/qa-11x-ci-runner.sh` distribution with `offline` and `emit-annotations` inputs.
- **Hardened Verification Core & `ci_gate_result.json` `1.0.0` (Milestones 1–2 · `v0.2.0–v0.3.0`):**
  - Hardened `core/qa-11x-ci-runner.sh` (`100755` `QA-GIT-MODE-01`): strict runtime `@sha256:<64-hex>` image digest guard, default `@sinfallas/mcp-qa-11x@3.20.1` with strict `QA_OFFLINE=1` mode (`0` online `pnpm dlx`), execution of `select_tests_by_blast_radius.py` targeted test suites, and Python 3.15 stdlib `json.dumps` serialization of `.agents/artifacts/ci_gate_result.json` (`schema_version: "1.0.0"`, zero raw `printf` JSON).
  - Modularized `core/sarif_to_ci.py` (`core/_version.py`, `core/_sarif_security.py`, `core/_sarif_parser.py`, `core/_coverage_reports.py`, `core/_sarif_renderers.py`; pure Python 3.15 stdlib, `dependencies = []`, Radon CC & MI Grade A, `mypy --strict`) implementing unified 4-level SARIF `R6` precedence (`INFO -> LOW`, guarded finite floats, ignoring `status: "rejected"`), `partialFingerprints` preservation, dynamic `ADAPTERS_VERSION` (eliminating `"0.1.0"`), multi-SARIF deduplication + OpenVEX `not_affected` filtering, `SEC-06` forbidden source-region rejection, `R1` read-only `pr_verdict_attestation.json` verification (`manifest_sha256: string | null`) + fallback SHA-256, escaped native CI annotations (`::error`/`::warning`, `##vso[task.logissue]`), and anti-XXE Cobertura/LCOV/JUnit parsers.
  - Extended `core/validate_adapters.py` (`core/_yaml_flow.py`, `core/_adapter_rules.py`, `core/_docker_rules.py`, `core/_fleet_parity.py`) with `zizmor`-inspired static CI rules (`SEC-CI-ACTION-REF`, `SEC-CI-PR-TARGET-01`, `SEC-CI-ARTIPACKED-01`, `QA-CI-ESCAPE-01`, `QA-DOCKER-LOOP-01`), inline YAML flow-mapping duplicate-key detection, and offline `fleet.lock.json` (`schema_version: "1.0"`) digest parity checks.
- **Embedded Offline Lab, Mutation Gate & Enterprise Governance:**
  - Built embedded offline laboratory under `tests/lab/{fixtures/{virgin,nominal,degraded},mutants,verify_lab.py,verify_providers.bats}` wired via `make qa-lab` (`< 60s`, `--network none`, Zero-Footprint).
  - Added offline `make qa-mutation` (`mutmut >= 80%` MSI on `core/`) and strict Radon CC/MI Grade A checks in `Makefile`.
  - Authored `APPROVED` EARS specification ([`docs/specs/features/v020-runner-and-provider-docs.spec.md`](docs/specs/features/v020-runner-and-provider-docs.spec.md)), upgraded `.qa-11x.json` to `tier: "enterprise"` (`enabled` enum + `ROADMAP.md: "enabled"`), published FINOS CALM `1.2` model ([`architecture/qa-11x-ci-adapters.calm.json`](architecture/qa-11x-ci-adapters.calm.json)), added [`SECURITY.es.md`](SECURITY.es.md) and bilingual per-provider consumption guides ([`docs/consumption.md`](docs/consumption.md) / [`docs/consumption.es.md`](docs/consumption.es.md)), fixed `4` stale `sinfallas/qa-11x-*` links → `tecno-consultores/*`, and synchronized the unified `10`-repo Ecosystem block.
  - Graduated Milestones 1 (`v0.2.0`) and 2 (`v0.3.0`) out of Pattern A Living `ROADMAP.{md,es.md}`.
- Bilingual community governance files ([`CONTRIBUTING.md`](CONTRIBUTING.md) / [`CONTRIBUTING.es.md`](CONTRIBUTING.es.md) and [`CODE_OF_CONDUCT.md`](CODE_OF_CONDUCT.md) / [`CODE_OF_CONDUCT.es.md`](CODE_OF_CONDUCT.es.md)).
- Bilingual Living Roadmap ([`ROADMAP.md`](ROADMAP.md) / [`ROADMAP.es.md`](ROADMAP.es.md)) tracking Milestone 3 (`v1.0.0`).

## [0.1.0] - 2026-12-13

### Added
- **Shared Verification-Only Core (`core/`):**
  - `core/qa-11x-ci-runner.sh` (`100755`, strict Bash `set -euo pipefail`, `LC_ALL=C`): provider auto-detection (`gitlab`, `azure`, `bitbucket`, `forgejo`, `github`, `local`), safe per-provider Git diff calculation, proportional AST blast-radius execution (`docs-only`, `pr-targeted`, `nightly-full`, `full-regression`), `trap write_gate_verdict EXIT` (`PASS` / `FAIL` / `SKIPPED` without masking errors, differentiating `exit 20`), and structured verdict emission (`.agents/artifacts/ci_gate_result.json`, `PR_VERDICT.md`, `pr_verdict_attestation.json`).
  - `core/sarif_to_ci.py` (Python 3.15 pure stdlib, `CC <= 5`, `mypy --strict`): strict SARIF v2.1.0 validator (`SEC-PATH-01`, duplicate-key JSON rejection, suppression handling) and deterministic converter to GitLab SAST v15 (`gl-sast-report.json`), GitLab Code Quality (`gl-code-quality-report.json`), Bitbucket Code Insights (`bb-code-insights.json`, capped at 1000 annotations), and Markdown job summaries.
  - `core/validate_adapters.py` (Python 3.15 pure stdlib, `CC <= 5`, `mypy --strict`): static CI template auditor enforcing zero duplicate YAML keys, explicit job/step timeouts, `@sha256:` pinned container digests, `pnpm`-only enforcement (banning `npm`/`npx`), anti-injection (`SEC-CI-INJECT-01`), and strict Verification-Only compliance (blocking deploy, push, publish, and write permissions).
- **Thin Declarative Platform Adapters:**
  - GitLab CI/CD Component (`templates/qa-11x-gate/template.yml`) with `spec: inputs:` catalog contract and native SAST + Code Quality report publishing.
  - Azure DevOps Pipeline template (`azure-pipelines/qa-11x-gate.yml`) with typed `parameters:`, `timeoutInMinutes`, and pipeline artifact publishing.
  - Bitbucket Pipelines reusable step (`bitbucket/qa-11x-gate.yml`) with `max-time: 30` and Bitbucket Code Insights export.
  - Forgejo / Gitea composite action (`forgejo/qa-11x-gate/action.yml`) with 1:1 input/output parity with `qa-11x-pr-check`.
- **QA-11X Standard Infrastructure & Test Suites:**
  - Ephemeral non-root Rule Zero `docker-compose.qa.yml` (`qa-python`, `qa-bash`, `qa-actionlint`), `Makefile`, `pyproject.toml`, `lefthook.yml`, `.github/workflows/ci.yml`, `.qa-11x.json` (v3, `standard`), and `AGENTS.md`.
  - Trimodal Python unit suites (`tests/test_sarif_to_ci.unit.py`, `tests/test_validate_adapters.unit.py`) enforcing `>= 95%` line & branch coverage.
  - Multi-provider BATS + rootless `kcov` test suite (`tests/bats/test_ci_adapters.bats`) simulating GitLab, Azure, Bitbucket, and Forgejo against real temporary Git repositories with `>= 95%` coverage and `QA-GIT-MODE-01` verification.
  - Bilingual documentation (`README.{md,es.md}`, `CHANGELOG.{md,es.md}`, `TESTING.{md,es.md}`) and `SECURITY.md`.
