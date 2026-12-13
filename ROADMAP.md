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
> 3. **Delivered History (`v0.1.0`):** Permanently preserved in [`CHANGELOG.md`](CHANGELOG.md), [`TESTING.md`](TESTING.md), [`SECURITY.md`](SECURITY.md), and `git log`.

---

## 📊 Active & Planned Milestones

| Milestone | Scope, Target Release, Wave & Dependencies | Priority & Verifiable Exit Criteria | Status | Progress |
| :--- | :--- | :--- | :---: | :---: |
| **Milestone 1** | `v0.2.0` (**Wave 2**, deps: `qa-testing-blueprints` M43 + `qa-11x-fleet-sync` `v0.2.0`) — Zero-New-Image Runner Distribution, `ci_gate_result.json` `1.0.0`, Unified SARIF & Embedded Lab | **High** · `make qa-all`, `make qa-lab` (`< 60s` offline), `@sha256:` runtime guard, Azure `CodeAnalysisLogs`, `R6` SARIF parity | ⏳ Pending | `0%` |
| **Milestone 2** | `v0.3.0` (**Wave 2–3**, deps: Milestone 1 + `qa-11x-fleet-sync` `v0.2.0`) — Native Annotations/Coverage, `zizmor`-Style CI Audits, Multi-SARIF & Mutation Gate | **High** · `validate_adapters.py` covers `SEC-CI-*`/`QA-CI-ESCAPE-01`/`QA-DOCKER-LOOP-01`, `make qa-mutation` (`>= 80%` MSI), `fleet.lock.json` parity | ⏳ Pending | `0%` |
| **Milestone 3** | `v1.0.0` (**Wave 3**, deps: Milestone 2 + `qa-11x-hub` + `qa-11x-lab` E2E) — Frozen `v1` Contracts, Offline Native Schema Checks & Ecosystem Certification | **Medium** · `ci_gate_result.json` `1.0.0` frozen, certified in `qa-11x-lab` `E2E-01`/`E2E-02`, `>= 95%` Python & `kcov` Bash coverage | ⏳ Pending | `0%` |

---

## ⏳ Milestone 1: `v0.2.0` — Zero-New-Image Runner Distribution, `ci_gate_result.json` `1.0.0`, Unified SARIF & Embedded Lab

- [ ] Resolve shared runner distribution across all 4 CI platforms with **zero new OCI images**: keep Forgejo `${{ github.action_path }}/../../core/qa-11x-ci-runner.sh`, add explicit `checkout: qa11xAdapters` (`fetchDepth: 1`, `persistCredentials: false`, `path: _qa11x_adapters`) in `azure-pipelines/qa-11x-gate.yml`, and support vendored `runner_path` (with optional `runner_sha256`) or fail-closed SHA-40 `git checkout --detach` inside pinned `sinfallas/base-bash-qa@sha256:...` for GitLab CI Components and Bitbucket Pipelines.
- [ ] Fix Azure DevOps native SARIF discovery by publishing `*.sarif` into the `CodeAnalysisLogs` build artifact alongside `PR_VERDICT.md` and parameterizing the agent pool (removing floating `ubuntu-latest` default).
- [ ] Harden `core/qa-11x-ci-runner.sh`: enforce strict `@sha256:<64-hex>` validation at runtime for `--python-image`/`--node-image`/`--graphify-image`, bump pinned package default to `@sinfallas/mcp-qa-11x@3.20.1` with strict `QA_OFFLINE=1` mode (zero online `pnpm dlx`), execute test targets emitted by `select_tests_by_blast_radius.py`, and serialize `.agents/artifacts/ci_gate_result.json` (`schema_version: "1.0.0"`) via Python stdlib JSON (zero raw `printf`).
- [ ] Align `core/sarif_to_ci.py` to the unified ecosystem SARIF v2.1.0 profile (`R6`): precedence `result.properties.severity > security-severity > rule.properties > level`, 4 levels `CRITICAL|HIGH|MEDIUM|LOW`, ignore `status: "rejected"` suppressions, preserve `partialFingerprints` emitted by core `sarifFormatter.ts`, and eliminate hardcoded `"0.1.0"` analyzer version strings.
- [ ] Author `APPROVED` EARS feature specification (`docs/specs/features/v020-runner-and-provider-docs.spec.md`), upgrade `.qa-11x.json` to `tier: "enterprise"` (`governanceDocs` values `"present"` → `"enabled"` + `"ROADMAP.md": "enabled"`), create `SECURITY.es.md` mirroring `SECURITY.md`, fix `4` stale `github.com/sinfallas/qa-11x-*` links → `tecno-consultores/*`, synchronize the unified `10`-repo Ecosystem block, document real per-provider consumption & mirroring rules (`README.{md,es.md}` + `docs/consumption.{md,es.md}`: direct GitHub for Forgejo and Azure `type: github`, mandatory GitLab mirror for GitLab CI Components, Bitbucket snippet + SHA-40/vendored runner), and verify `QA-GIT-MODE-01` (`100755`) on `core/qa-11x-ci-runner.sh`.
- [ ] Build the embedded offline laboratory under `tests/lab/` (`fixtures/{virgin,nominal,degraded}`, adversarial CI/SARIF mutants, `verify_lab.py` + `verify_providers.bats`) and wire `make qa-lab` (`< 60s`, `--network none`, Zero-Footprint, covering `R6`).

---

## ⏳ Milestone 2: `v0.3.0` — Native Annotations/Coverage, `zizmor`-Style CI Audits, Multi-SARIF & Mutation Gate

- [ ] Emit native CI inline annotations (`::error` for Forgejo/GitHub, `##vso[task.logissue]` for Azure DevOps) and summarize Cobertura XML / LCOV / JUnit coverage & test deltas into `PR_VERDICT.md`, `ci_gate_result.json`, GitLab `artifacts: reports:` (`coverage_report` + `junit`), and Azure (`PublishTestResults@2`, `PublishCodeCoverageResults@2`).
- [ ] Extend `core/validate_adapters.py` with `zizmor`-inspired static CI rules (`SEC-CI-ACTION-REF` SHA-40 pinning on `uses:`, `SEC-CI-PR-TARGET-01` untrusted `pull_request_target`, `SEC-CI-ARTIPACKED-01` `persist-credentials: false`, `QA-CI-ESCAPE-01` `$$` shell expansion, `QA-DOCKER-LOOP-01` `restart: "no"` + resource limits, and duplicate-key checks for inline YAML flow mappings) while keeping pure Python 3.15 stdlib.
- [ ] Support deterministic multi-SARIF v2.1.0 merging (QA-11X + Trivy + Semgrep) in `core/sarif_to_ci.py` with `partialFingerprints`/SHA-256 deduplication and OpenVEX (`.openvex.json`) `not_affected` filtering, plus read-only SHA-256 attestation fallback when workspace scripts are absent.
- [ ] Add an offline contract check keeping adapter `@sha256:` image defaults synchronized with `qa-11x-fleet-sync` `dist/fleet.lock.json` (`schema_version: "1.0"`) and add `make qa-mutation` (`mutmut >= 80%` MSI) on `core/` inside `qa-python`.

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
- **Trimodal Fixtures:**
  - *Virgin:* Minimal Git repository without `.qa-11x.json` (validates safe fallback to `standard` tier and clean `docs-only` / `SKIPPED` verdict accounting).
  - *Nominal:* Five simulated provider environments (`GITLAB_CI`, `TF_BUILD`, `BITBUCKET_BUILD_NUMBER`, `FORGEJO_ACTIONS`, `GITHUB_ACTIONS`) with real PR diffs and SARIF v2.1.0 inputs containing `partialFingerprints` and accepted/rejected suppressions (`R6`).
  - *Degraded:* Malformed SARIF JSON, duplicate keys, invalid `--tier`, escaping `--working-directory`, and unpinned `--python-image` tag without `@sha256:`.
- **Adversarial Negative Mutants:** CI templates containing `git push`/`npm publish`, `permissions: write-all`, unpinned `uses:` actions (`SEC-CI-ACTION-REF`), `pull_request_target` (`SEC-CI-PR-TARGET-01`), missing `persist-credentials: false` (`SEC-CI-ARTIPACKED-01`), template injection (`SEC-CI-INJECT-01`), unpinned container images, `npm`/`npx` calls, missing timeouts, and duplicate YAML keys (including flow mappings).
- **Offline Execution Command & Budget:** `make qa-lab` runs `qa-python python3 tests/lab/verify_lab.py` and `qa-bash bats tests/lab/verify_providers.bats` (`--rm --restart=no --network none --cap-drop=ALL --read-only`, `QA_MAX_CONCURRENT_CONTAINERS=1`), mounting fixtures `:ro` into `/tmp`, asserting Zero-Footprint and completing in `< 60s`.

### Cross-Repo E2E Participation (`qa-11x-lab`)
- **`E2E-01` (`golden-chain-offline`, `< 90s`):** Step 3 executes `core/sarif_to_ci.py` and `core/validate_adapters.py` over the Step 1 SARIF report to produce `gl-sast-report.json`, `bb-code-insights.json`, and `ci_gate_result.json` (`1.0.0`) onto the shared `/tmp` bus for downstream `compliance-bundle`, `hub`, and `ui` consumption.
- **`E2E-02` (`adversarial-chain-fail-closed`):** Feeds SARIF with `status: "rejected"` suppressions (`R6`), path traversal URIs (`SEC-PATH-01`), and Verification-Only violations into `core/` to assert fail-closed non-zero exits and Zero-Footprint on `qa-11x-ci-adapters` mounted `:ro`.

---

## 🔗 Integration Contracts & Non-Regression

| Artifact / Schema | Role | Counterparties | `schema_version` | Compatibility & Non-Regression Policy |
| :--- | :---: | :--- | :---: | :--- |
| `.qa-11x.json` | Consumer | `qa-testing-blueprints` (owner) | `3` (int) | Additive; strict enum `enabled\|declined\|legacy_preserved`. |
| `.agents/artifacts/*.sarif` | Consumer | `qa-testing-blueprints` (owner) | `"2.1.0"` | Unified 4-level profile (`R6`), ignore `rejected`, `SEC-PATH-01` URI validation, `partialFingerprints`. |
| `.agents/artifacts/pr_verdict_attestation.json` | Consumer | `qa-testing-blueprints` (owner) | `1` (int) | Frozen v1; read-only SHA-256 verification. |
| `.agents/artifacts/ci_gate_result.json` | **Owner** | `qa-11x-compliance-bundle`, `qa-11x-hub`, `qa-11x-ui` | `"1.0.0"` | Emitted via Python JSON escaping (zero raw `printf`); additive in `1.x`. |
| `gl-sast-report.json`, `gl-code-quality-report.json`, `bb-code-insights.json` | **Owner** | GitLab CI, Bitbucket Pipelines | SAST `15.x` / CQ / Insights | Deterministic ordering, Bitbucket 1000-annotation cap, zero `SEC-06` snippet leakage. |
| `dist/fleet.lock.json` | Consumer | `qa-11x-fleet-sync` (owner) | `"1.0"` | Digest parity alignment for pinned adapter defaults (`sinfallas/*`). |

- **Non-Regression Invariants:** Strict Verification-Only policy (`QA-GIT-GATE-01`: zero deploy/push/publish/write permissions); single DRY `core/` engine (`pure Python 3.15 stdlib`, `CC <= 5`, `mypy --strict`, `>= 95%` Python & rootless `kcov` Bash coverage); `core/qa-11x-ci-runner.sh` stays `100755` (`QA-GIT-MODE-01`); `pnpm`-only inside Node containers; `QA_MAX_CONCURRENT_CONTAINERS=1` and zero `docker.sock`.

---

## 🚫 Out of Scope / Non-Goals

- **Dedicated new OCI image for `qa-11x-ci-adapters`:** Vetoed by Zero-New-Image policy and `QA-GIT-GATE-01` (no image-publishing CI); reuse pinned `sinfallas/base-bash-qa`, `base-python-uv:3.15`, `base-node-ionic:26`, and `remote-graphify` with SHA-40/vendored runner resolution.
- **`reviewdog` RDJSON output format (deferred post-`v1.0.0`):** Fifth report format without an active ecosystem consumer; native CI annotations plus GitLab/Azure/Bitbucket/Forgejo outputs cover all target platforms.
- **Additional CI platforms — Jenkins, CircleCI, Woodpecker, Buildkite (deferred post-`v1.0.0`):** Cut from `v0.2.0–v1.0.0` to focus engineering budget on rock-solid runner distribution, `zizmor`-style hardening, and offline schema verification for the 4 core platforms.
- **Deploy, publish, release-tagging, or PR comment write-back bots:** Permanently vetoed by `QA-GIT-GATE-01` and enforced statically by `core/validate_adapters.py`.
- **External Python runtime dependencies or separate `qa-11x-ci-adapters-lab` repository:** Permanently rejected (`dependencies = []`, embedded lab in `tests/lab/`).
