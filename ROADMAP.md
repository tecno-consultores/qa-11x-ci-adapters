<!-- SPDX-License-Identifier: MIT -->
<!-- Copyright (C) 2026 Jesus Palencia <sinfallas@gmail.com> (Creado en Tecno Consultores) -->

# Living Roadmap — `qa-11x-ci-adapters`

> **Language / Idioma:** **English (Canonical)** | [Español](ROADMAP.es.md)

**Project:** `qa-11x-ci-adapters` (`tecno-consultores/qa-11x-ci-adapters`)  
**Policy:** Strict **Verification-Only** CI/CD adapters (zero deploy, zero `git push`, zero package publishing, zero write-back bots) backed by a single DRY Rule Zero Docker core (`core/`).

> **LIVING ROADMAP POLICY (Pattern A):**
> 1. This file tracks **only active (`🚧 In Progress`) and planned (`⏳ Pending`) milestones** so maintainers and AI agents see upcoming priorities without historical token bloat.
> 2. When a milestone reaches `100%`, summarize user-facing deliverables under `## [Unreleased]` in [`CHANGELOG.md`](CHANGELOG.md) (and [`CHANGELOG.es.md`](CHANGELOG.es.md)) and graduate it out of `ROADMAP.{md,es.md}`.
> 3. **Delivered History (`v0.1.0`):** Preserved permanently in [`CHANGELOG.md`](CHANGELOG.md) and Git history.

---

## Active & Planned Milestones

| Milestone | Target | Name | Status | Progress |
| :--- | :---: | :--- | :---: | :---: |
| **M1** | `v0.2.0` | Native Coverage/Test Reports & Verdict Attestation Parity | ⏳ Pending | 0% |
| **M2** | `v0.3.0` | Additional Self-Hosted & Enterprise Verification Adapters | ⏳ Pending | 0% |
| **M3** | `v0.4.0` | Multi-SARIF Merge, OpenVEX/SBOM Ingestion & Mutation Gate | ⏳ Pending | 0% |
| **M4** | `v0.5.0` | Offline Schema Validation & `qa-11x-lab` Polyglot Smoke Harness | ⏳ Pending | 0% |
| **M5** | `v1.0.0` | Stable v1 Contract, `qa-11x-hub` Bridge & Catalog Readiness | ⏳ Pending | 0% |

---

## Milestone Details

### M1 (`v0.2.0`) — Native Coverage/Test Reports & Verdict Attestation Parity
- [ ] Extend `core/qa-11x-ci-runner.sh` and `core/sarif_to_ci.py` to summarize Cobertura XML / LCOV / JUnit coverage deltas into `PR_VERDICT.md` and `ci_gate_result.json`.
- [ ] Wire native read-only test/coverage report publishing in `templates/qa-11x-gate/template.yml` (`artifacts: reports: coverage_report:` + `junit:`) and `azure-pipelines/qa-11x-gate.yml` (`PublishTestResults@2`, `PublishCodeCoverageResults@2`).
- [ ] Add built-in SHA-256 attestation generation and offline verification (`pr_verdict_attestation.json`) directly in `core/` when workspace scripts are absent.
- [ ] Add trimodal unit and BATS tests maintaining `>= 95%` Python line/branch coverage and `>= 95%` rootless `kcov` Bash coverage.

### M2 (`v0.3.0`) — Additional Self-Hosted & Enterprise Verification Adapters
- [ ] Add thin declarative Verification-Only adapters reusing `core/qa-11x-ci-runner.sh` (zero duplicated execution logic):
  - Jenkins Shared Library / declarative stage (`jenkins/qa-11x-gate.groovy`)
  - CircleCI reusable job (`circleci/qa-11x-gate.yml`)
  - Woodpecker CI step (`woodpecker/qa-11x-gate.yml`)
  - Buildkite verification pipeline (`buildkite/qa-11x-gate.yml`)
- [ ] Add provider auto-detection and safe Git diff range resolution in `core/qa-11x-ci-runner.sh` for `JENKINS_URL`, `CIRCLECI`, `CI_PIPELINE_EVENT` (Woodpecker), and `BUILDKITE`.
- [ ] Extend `core/validate_adapters.py` and `tests/bats/test_ci_adapters.bats` to audit and simulate every new provider offline.

### M3 (`v0.4.0`) — Multi-SARIF Merge, OpenVEX/SBOM Ingestion & Mutation Gate
- [ ] Support merging multiple SARIF v2.1.0 inputs (e.g., QA-11X static audit + Trivy + Semgrep) in `core/sarif_to_ci.py` with deterministic deduplication by fingerprint and OpenVEX (`.openvex.json`) `not_affected` filtering.
- [ ] Add CycloneDX SBOM verification hook (read-only) in `core/qa-11x-ci-runner.sh` for `enterprise` tier runs.
- [ ] Add Python mutation testing target (`make qa-mutation`, `mutmut`, `MSI >= 80%`) on `core/` inside `qa-python`.
- [ ] Add contract check verifying all `@sha256:` image digests stay aligned with `qa-11x-fleet-sync` manifests.

### M4 (`v0.5.0`) — Offline Schema Validation & `qa-11x-lab` Polyglot Smoke Harness
- [ ] Vendor minimal offline JSON Schema validators (pure stdlib) for GitLab SAST v15, GitLab Code Quality, and Bitbucket Code Insights in `tests/` to guarantee strict schema compliance.
- [ ] Add containerized smoke suite validating `core/qa-11x-ci-runner.sh` against realistic multi-stack fixtures mirroring `qa-11x-lab` (Python, Node/`pnpm`-only, Bash, Go, Rust) under `QA_MAX_CONCURRENT_CONTAINERS=1`.
- [ ] Add `QA-CI-ESCAPE-01` (`$$` detection) and `QA-DOCKER-LOOP-01` (`restart: "no"` / resource limits) checks into `core/validate_adapters.py`.

### M5 (`v1.0.0`) — Stable v1 Contract, `qa-11x-hub` Bridge & Catalog Readiness
- [ ] Freeze versioned `ci_gate_result.json` (`schema_version: "1.0"`) and CLI/env interfaces across all platform adapters with backward-compatibility tests.
- [ ] Add read-only attestation export format compatible with `sinfallas/qa-11x-hub` multi-repo governance ingestion.
- [ ] Finalize GitLab CI/CD Component Catalog metadata (`README` input tables, versioned usage examples) and Forgejo/Gitea Action catalog verification guides under strict `QA-GIT-GATE-01` manual-release sovereignty.
