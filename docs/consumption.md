<!-- SPDX-License-Identifier: MIT -->
<!-- Copyright (C) 2026 Jesus Palencia <sinfallas@gmail.com> (Creado en Tecno Consultores) -->

# Per-Provider Consumption & Mirroring Guide

> **Language / Idioma:** **English** | [Español](consumption.es.md)

`qa-11x-ci-adapters` distributes its shared Rule Zero verification core (`core/qa-11x-ci-runner.sh` + `core/sarif_to_ci.py`) across all `4` supported CI/CD platforms with **zero new OCI images**. Every platform reuses digest-pinned `sinfallas/base-bash-qa`, `sinfallas/base-python-uv:3.15`, `sinfallas/base-node-ionic:26`, and `sinfallas/remote-graphify` containers under strict Verification-Only isolation (`QA-GIT-GATE-01`).

---

## 1. Platform Support & Mirroring Matrix

| Platform | Direct GitHub Consumption | Mirror Requirement | Runner Distribution Strategy (Zero New OCI Images) |
| :--- | :---: | :--- | :--- |
| **Forgejo / Gitea Actions** | **Yes** (direct HTTPS GitHub or local mirror) | Optional | Automatic via `${{ github.action_path }}/../../core/qa-11x-ci-runner.sh` |
| **Azure DevOps Pipelines** | **Yes** (`type: github` repository resource) | Optional | Explicit `checkout: qa11xAdapters` (`fetchDepth: 1`, `persistCredentials: false`, `path: _qa11x_adapters`) |
| **GitLab CI/CD Components** | **No** (GitLab native limitation) | **Mandatory GitLab mirror** | Vendored `runner_path` (+ optional 64-hex `runner_sha256`) OR fail-closed SHA-40 `git checkout --detach` inside pinned `sinfallas/base-bash-qa@sha256:...` |
| **Bitbucket Pipelines** | Snippet + SHA-40 / vendored | Optional | Vendored `QA_RUNNER_PATH` (+ optional 64-hex `QA_RUNNER_SHA256`) OR fail-closed SHA-40 `git checkout --detach` inside pinned `sinfallas/base-bash-qa@sha256:...` |

---

## 2. Forgejo / Gitea Actions (Direct GitHub or Self-Hosted Mirror)

Forgejo and Gitea Actions resolve composite actions directly from GitHub (`https://github.com/tecno-consultores/qa-11x-ci-adapters`) or an internal mirror, pinning by 40-hex commit SHA (`SEC-CI-ACTION-REF`).

```yaml
name: QA-11X Verification
on: [pull_request]
permissions:
  contents: read

jobs:
  qa-11x:
    runs-on: ubuntu-24.04
    timeout-minutes: 30
    steps:
      - uses: actions/checkout@fbc6f3992d24b796d5a048ff273f7fcc4a7b6c09
        with:
          fetch-depth: 0
          persist-credentials: false
      - uses: https://github.com/tecno-consultores/qa-11x-ci-adapters/forgejo/qa-11x-gate@<40-char-commit-sha>
        with:
          tier: auto
          lang: auto
          offline: "1"
          emit-annotations: "true"
```

- **Native Outputs:** Escaped `::error`/`::warning` inline annotations, `GITHUB_STEP_SUMMARY` (`PR_VERDICT.md` + coverage/JUnit table), `GITHUB_OUTPUT`, and `.agents/artifacts/ci_gate_result.json` (`schema_version: "1.0.0"`).

---

## 3. Azure DevOps Pipelines (Direct GitHub `type: github`)

Azure DevOps consumes `tecno-consultores/qa-11x-ci-adapters` directly from GitHub via a `type: github` repository resource (`qa11xAdapters`). The template checks out `qa11xAdapters` read-only (`fetchDepth: 1`, `persistCredentials: false`, `path: _qa11x_adapters`), stages `*.sarif` into the native **`CodeAnalysisLogs`** artifact (discovered by Azure DevOps SARIF SAST Scans Tab), emits escaped `##vso[task.logissue ...]` inline annotations, and publishes JUnit (`PublishTestResults@2`) and Cobertura (`PublishCodeCoverageResults@2`) reports.

```yaml
resources:
  repositories:
    - repository: qa11xAdapters
      type: github
      endpoint: your-github-service-connection
      name: tecno-consultores/qa-11x-ci-adapters
      ref: refs/tags/v1.0.0

stages:
  - template: azure-pipelines/qa-11x-gate.yml@qa11xAdapters
    parameters:
      tier: auto
      lang: auto
      baseRef: main
      offline: "1"
      pool:
        vmImage: "ubuntu-24.04"
```

> **Note:** Replace `pool` with `{ name: "your-self-hosted-docker-pool" }` for air-gapped runners. Floating `ubuntu-latest` defaults are intentionally avoided.

---

## 4. GitLab CI/CD Components (**Mandatory GitLab Mirror Rule**)

GitLab `include: component:` only resolves components hosted inside a GitLab instance (`gitlab.com` or self-hosted GitLab). **You must maintain a read-only GitLab mirror of `tecno-consultores/qa-11x-ci-adapters`** in your GitLab namespace before referencing it as a CI/CD Component.

### Option A — Fail-Closed SHA-40 Checkout (Zero Vendoring in Target Repo)

```yaml
include:
  - component: $CI_SERVER_FQDN/your-org/qa-11x-ci-adapters/qa-11x-gate@1.0.0
    inputs:
      tier: auto
      lang: auto
      base_ref: main
      offline: "1"
      adapters_repo_url: "https://gitlab.example.org/your-org/qa-11x-ci-adapters.git"
      adapters_ref_sha: "<40-char-lowercase-commit-sha>"
```

### Option B — Vendored Runner with Optional SHA-256 Pinning (Air-Gapped)

```yaml
include:
  - component: $CI_SERVER_FQDN/your-org/qa-11x-ci-adapters/qa-11x-gate@1.0.0
    inputs:
      tier: enterprise
      offline: "1"
      runner_path: "./ci/qa-11x-ci-runner.sh"
      runner_sha256: "<64-char-lowercase-sha256>"
```

- **Native Outputs:** `gl-sast-report.json` (SAST v15), `gl-code-quality-report.json`, `artifacts: reports: junit`, `artifacts: reports: coverage_report` (Cobertura), `PR_VERDICT.md`, and `ci_gate_result.json` (`1.0.0`).

---

## 5. Bitbucket Pipelines

Copy the reusable YAML anchor from [`bitbucket/qa-11x-gate.yml`](../bitbucket/qa-11x-gate.yml) into your `bitbucket-pipelines.yml`. Choose either:

1. **Vendored runner (`QA_RUNNER_PATH` + optional `QA_RUNNER_SHA256`):** Commit `core/qa-11x-ci-runner.sh` and `core/*.py` inside your repo and pin `QA_RUNNER_SHA256` to a 64-hex digest.
2. **Fail-closed SHA-40 fetch (`QA_ADAPTERS_REPO_URL` + `QA_ADAPTERS_REF_SHA`):** Set `QA_ADAPTERS_REPO_URL=https://github.com/tecno-consultores/qa-11x-ci-adapters.git` and a 40-hex `QA_ADAPTERS_REF_SHA`; the step runs inside digest-pinned `sinfallas/base-bash-qa@sha256:...` and performs `git checkout --detach FETCH_HEAD`.

- **Native Outputs:** `bb-code-insights.json` (capped at 1000 annotations preserving highest severities), `PR_VERDICT.md`, `ci_gate_result.json` (`1.0.0`), and `qa-11x-audit.sarif`.

---

## 6. Offline Digest Parity & Air-Gapped Enforcement

- Set `QA_OFFLINE=1` to forbid online `pnpm dlx` resolution (`--network none` on every container).
- Verify all pinned `sinfallas/*@sha256:` image defaults against `qa-11x-fleet-sync`'s `dist/fleet.lock.json` (`schema_version: "1.0"`) offline:
  ```bash
  python3 core/validate_adapters.py --root . --fleet-lock path/to/fleet.lock.json
  ```

---

## 7. Frozen `v1.0.0` Contracts & Local Release Sovereignty (`QA-GIT-GATE-01`)

- **Frozen JSON Schemas (`schemas/`):** `ci-gate-result.v1.schema.json` (`schema_version: "1.0.0"`), `gitlab-sast.v15.schema.json` (`15.0.7`), `gitlab-codequality.v1.schema.json`, and `bitbucket-code-insights.v1.schema.json` are verified offline by pure-stdlib validators (`tests/test_v100_contract_freeze.unit.py`).
- **GitLab CI/CD Component Catalog Verification:** After pushing the `v1.0.0` tag to your read-only GitLab mirror, verify the catalog entry exposes `templates/qa-11x-gate/template.yml` with read-only permissions (`0` deploy/push steps).
- **Forgejo / Gitea Verification:** Pin `forgejo/qa-11x-gate@<40-char-commit-sha>` in consumer workflows and verify `permissions: contents: read` + `persist-credentials: false` (`SEC-CI-ACTION-REF`, `SEC-CI-ARTIPACKED-01`).
- **Snippet-Free Downstream Bridge (`SEC-06`):** `ci_gate_result.json` (`1.0.0`) carries metadata counts and SHA-256 digests only (`0` source snippets) for direct consumption by `qa-11x-compliance-bundle` and `qa-11x-hub`.
