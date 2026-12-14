<!-- SPDX-License-Identifier: MIT -->
<!-- Copyright (C) 2026 Jesus Palencia <sinfallas@gmail.com> (Creado en Tecno Consultores) -->

# Changelog

> **Language / Idioma:** **English** | [Español](CHANGELOG.es.md)

All notable changes to `qa-11x-ci-adapters` will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Added
- Bilingual community governance files ([`CONTRIBUTING.md`](CONTRIBUTING.md) / [`CONTRIBUTING.es.md`](CONTRIBUTING.es.md) and [`CODE_OF_CONDUCT.md`](CODE_OF_CONDUCT.md) / [`CODE_OF_CONDUCT.es.md`](CODE_OF_CONDUCT.es.md)).
- Bilingual Living Roadmap ([`ROADMAP.md`](ROADMAP.md) / [`ROADMAP.es.md`](ROADMAP.es.md)) defining planned Verification-Only milestones (`v0.2.0` through `v1.0.0`).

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
