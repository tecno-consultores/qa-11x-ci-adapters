<!-- SPDX-License-Identifier: MIT -->
<!-- Copyright (C) 2026 Jesus Palencia <sinfallas@gmail.com> (Creado en Tecno Consultores) -->

# 🗺️ Master Living Roadmap (`ROADMAP.md`) — `qa-11x-ci-adapters`

> 🌐 **Language:** **English (Canonical)** · [🇪🇸 Leer en Español](ROADMAP.es.md)

**Project:** `qa-11x-ci-adapters` (`tecno-consultores/qa-11x-ci-adapters`)  
**Ecosystem Control Plane:** [`tecno-consultores/qa-11x-ecosystem`](https://github.com/tecno-consultores/qa-11x-ecosystem)  
**Policy:** Strict **Verification-Only** CI/CD adapters (`QA-GIT-GATE-01`: zero deploy, zero `git push`, zero package publishing, zero write-back bots) backed by one pure Python 3.15 stdlib + Rule Zero Docker core (`core/`).

> **LIVING ROADMAP POLICY (Pattern A — Standard QA-11X):**
> 1. This file tracks **only active (`🚧 In Progress`) and planned (`⏳ Pending`) milestones** so maintainers and AI agents see current priorities without historical token bloat.
> 2. Once a milestone reaches `100%`, summarize deliverables under `## [Unreleased]` in [`CHANGELOG.md`](CHANGELOG.md) (and mirror in `CHANGELOG.es.md`) and graduate it out of `ROADMAP.{md,es.md}`.
> 3. **Delivered History (`v0.1.0`, Milestones 1–2 / `v0.2.0–v0.3.0`):** Permanently preserved in [`CHANGELOG.md`](CHANGELOG.md), [`TESTING.md`](TESTING.md), [`SECURITY.md`](SECURITY.md), [`docs/consumption.md`](docs/consumption.md), and `git log`.

---

## 📊 Active & Planned Milestones

| Milestone | Scope, Target Release, Wave & Dependencies | Priority & Verifiable Exit Criteria | Status | Progress |
| :--- | :--- | :--- | :---: | :---: |
| **Milestone 3** | `v1.0.0` (**Wave 3**, deps: Wave 2 `qa-11x-hub` + `qa-11x-lab` E2E) — Frozen `v1` Contracts, Offline Native Schema Checks & Ecosystem Certification | **Medium** · `ci_gate_result.json` `1.0.0` frozen, certified in `qa-11x-lab` `E2E-01`/`E2E-02`, `>= 95%` Python & `kcov` Bash coverage | ⏳ Pending | `0%` |

---

## ⏳ Milestone 3: `v1.0.0` — Frozen `v1` Contracts, Offline Native Schema Checks & Ecosystem Certification

- [ ] Freeze `ci_gate_result.json` (`schema_version: "1.0.0"`) and CLI/environment interfaces across GitLab, Azure DevOps, Bitbucket, and Forgejo/Gitea with backward-compatibility tests.
- [ ] Vendor pure-stdlib offline JSON Schema validators in `tests/` for GitLab SAST v15.x (`gl-sast-report.json`), GitLab Code Quality (`gl-code-quality-report.json`), and Bitbucket Code Insights (`bb-code-insights.json`).
- [ ] Add a read-only, snippet-stripped (`SEC-06`) export contract compatible with `qa-11x-hub` ingestion and `qa-11x-compliance-bundle` evidence aggregation.
- [ ] Certify `v1.0.0` end-to-end inside `qa-11x-lab` `E2E-01`/`E2E-02` and finalize GitLab CI/CD Component Catalog & Forgejo/Gitea verification guides under strict `QA-GIT-GATE-01` local release sovereignty.

---

## 🧪 Laboratory Design

### Embedded Offline Laboratory (`tests/lab/`)
- **Location & Zero-Repo Policy:** Embedded directly in `tests/lab/{fixtures/{virgin,nominal,degraded},mutants,verify_lab.py,verify_providers.bats}` (zero separate `-lab` repository).
- **Offline Execution Command & Budget:** `make qa-lab` runs `qa-python python3 tests/lab/verify_lab.py` and `qa-bash bats tests/lab/verify_providers.bats` (`--rm --restart=no --network none --cap-drop=ALL --read-only`, `QA_MAX_CONCURRENT_CONTAINERS=1`), asserting Zero-Footprint and completing in `< 60s`.

### Cross-Repo E2E Participation (`qa-11x-lab`)
- **`E2E-01` (`golden-chain-offline`, `< 90s`):** Step 3 executes `core/sarif_to_ci.py` and `core/validate_adapters.py` over the Step 1 SARIF report to produce `gl-sast-report.json`, `bb-code-insights.json`, and `ci_gate_result.json` (`1.0.0`) onto the shared `/tmp` bus for downstream `compliance-bundle`, `hub`, and `ui` consumption.
- **`E2E-02` (`adversarial-chain-fail-closed`):** Feeds SARIF with `status: "rejected"` suppressions (`R6`), path traversal URIs (`SEC-PATH-01`), and Verification-Only violations into `core/` to assert fail-closed non-zero exits and Zero-Footprint on `qa-11x-ci-adapters` mounted `:ro`.

---

## 🔗 Integration Contracts & Non-Regression

| Artifact / Schema | Role | Counterparties | `schema_version` | Compatibility & Non-Regression Policy |
| :--- | :---: | :--- | :---: | :--- |
| `.qa-11x.json` | Consumer | `qa-testing-blueprints` (owner) | `3` (int) | Additive; strict enum `enabled\|declined\|legacy_preserved`. |
| `.agents/artifacts/*.sarif` | Consumer | `qa-testing-blueprints` (owner) | `"2.1.0"` | Unified 4-level profile (`R6`), ignore `rejected`, `SEC-PATH-01` URI validation, `partialFingerprints`. |
| `.agents/artifacts/pr_verdict_attestation.json` | Consumer | `qa-testing-blueprints` (owner) | `1` (int) | Frozen v1; read-only SHA-256 verification accepting `manifest_sha256: string \| null` (`R1`). |
| `.agents/artifacts/ci_gate_result.json` | **Owner** | `qa-11x-compliance-bundle`, `qa-11x-hub`, `qa-11x-ui` | `"1.0.0"` | Emitted via Python JSON escaping (zero raw `printf`); additive in `1.x`. |
| `gl-sast-report.json`, `gl-code-quality-report.json`, `bb-code-insights.json` | **Owner** | GitLab CI, Bitbucket Pipelines | SAST `15.x` / CQ / Insights | Deterministic ordering, Bitbucket 1000-annotation cap, zero `SEC-06` snippet leakage. |
| `dist/fleet.lock.json` | Consumer | `qa-11x-fleet-sync` (owner) | `"1.0"` | Offline digest parity alignment for pinned adapter defaults (`sinfallas/*`). |

- **Non-Regression Invariants:** Strict Verification-Only policy (`QA-GIT-GATE-01`: zero deploy/push/publish/write permissions); single DRY `core/` engine (`pure Python 3.15 stdlib`, `CC <= 5`, Radon CC/MI Grade A, `mypy --strict`, `>= 95%` Python & rootless `kcov` Bash coverage, `mutmut >= 80%` MSI); `core/qa-11x-ci-runner.sh` stays `100755` (`QA-GIT-MODE-01`); `pnpm`-only inside Node containers; `QA_MAX_CONCURRENT_CONTAINERS=1` and zero `docker.sock`.

---

## 🚫 Out of Scope / Non-Goals

- **Dedicated new OCI image for `qa-11x-ci-adapters`:** Vetoed by Zero-New-Image policy and `QA-GIT-GATE-01` (no image-publishing CI); reuse pinned `sinfallas/base-bash-qa`, `base-python-uv:3.15`, `base-node-ionic:26`, and `remote-graphify` with SHA-40/vendored runner resolution.
- **`reviewdog` RDJSON output format (deferred post-`v1.0.0`):** Fifth report format without an active ecosystem consumer; native CI annotations plus GitLab/Azure/Bitbucket/Forgejo outputs cover all target platforms.
- **Additional CI platforms — Jenkins, CircleCI, Woodpecker, Buildkite (deferred post-`v1.0.0`):** Cut from `v0.2.0–v1.0.0` to focus engineering budget on rock-solid runner distribution, `zizmor`-style hardening, and offline schema verification for the 4 core platforms.
- **Deploy, publish, release-tagging, or PR comment write-back bots:** Permanently vetoed by `QA-GIT-GATE-01` and enforced statically by `core/validate_adapters.py`.
- **External Python runtime dependencies or separate `qa-11x-ci-adapters-lab` repository:** Permanently rejected (`dependencies = []`, embedded lab in `tests/lab/`).
