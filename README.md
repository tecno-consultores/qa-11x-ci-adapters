<!-- SPDX-License-Identifier: MIT -->
<!-- Copyright (C) 2026 Jesus Palencia <sinfallas@gmail.com> (Creado en Tecno Consultores) -->

# `qa-11x-ci-adapters`

> **Language / Idioma:** **English** | [Español](README.es.md) · 📚 **[Full Documentation (`docs-11x`)](https://docs-11x.tecnoconsultores.net/qa-11x/repos/qa-11x-ci-adapters/)**

[![License: MIT](https://img.shields.io/badge/License-MIT-46b074.svg)](LICENSE)
[![Tier: Enterprise](https://img.shields.io/badge/QA--11X-Enterprise-22d3ee.svg)](.qa-11x.json)
[![Verification-Only CI](https://img.shields.io/badge/Scope-Verification_Only_CI-22d3ee.svg)](#verification-only-policy)
[![Rule Zero Docker](https://img.shields.io/badge/Execution-Rule_Zero_Docker-0ea5e9.svg)](#rule-zero--hardened-images)
[![QA-11X Ecosystem](https://img.shields.io/badge/Ecosystem-QA--11X-46b074.svg)](https://github.com/tecno-consultores/qa-11x-ecosystem)

**Verification-only CI/CD adapters bringing the [QA-11X](https://github.com/tecno-consultores/qa-11x) proportional AST quality gate to GitLab CI/CD Components, Azure DevOps Pipelines, Bitbucket Pipelines, and self-hosted Forgejo/Gitea Actions — with zero new OCI images.**

`qa-11x-ci-adapters` mirrors the exact proportional execution semantics of `.github/actions/qa-11x-pr-check` (`docs-only` / `pr-targeted` / `nightly-full` / `full-regression`) through a **single shared core** (`core/qa-11x-ci-runner.sh`, `core/sarif_to_ci.py`, `core/validate_adapters.py`) and thin declarative templates per CI platform.

---

## Verification-Only Policy

- **Tests & Audits Only — Zero Deployments:** Every adapter executes strictly read-only/verification workloads (linting, type-checking, AST blast-radius test execution, unified 4-level SARIF `R6` + OpenVEX security auditing, FINOS CALM validation, Cobertura/LCOV/JUnit summarization, and read-only `R1` PR verdict attestation). **No deployment steps, no release publishing, no automated `git push`, and no write-back bots.**
- **Local Sovereignty (`QA-GIT-GATE-01`):** Releases, fleet rotations, and deployments always stay local under explicit human operator approval.

---

## Rule Zero & Hardened Images

- Runs all QA gates inside `@sha256:<64-hex>`-pinned non-root ephemeral Docker containers (`sinfallas/base-python-uv:3.15`, `sinfallas/base-node-ionic:26`, `sinfallas/base-bash-qa`, `sinfallas/remote-graphify`) validated at runtime and checked offline against `fleet.lock.json` (`schema_version: "1.0"`), serialized `1` container at a time (`QA_MAX_CONCURRENT_CONTAINERS=1`, `--rm --restart=no --cap-drop=ALL --security-opt=no-new-privileges:true`, zero `/var/run/docker.sock`).
- Uses `pnpm` / `pnpm dlx` (`@sinfallas/mcp-qa-11x@3.23.1`) exclusively inside `sinfallas/base-node-ionic:26`, with strict `QA_OFFLINE=1` mode (`0` online calls).
- Enforces `zizmor`-inspired static CI audits (`SEC-CI-ACTION-REF`, `SEC-CI-PR-TARGET-01`, `SEC-CI-ARTIPACKED-01`, `SEC-CI-INJECT-01`, `QA-CI-ESCAPE-01`, `QA-DOCKER-LOOP-01`, block & inline flow-mapping duplicate YAML keys).

---

## Supported CI Platforms

| Platform | Adapter Path | Distribution & Native Security / Quality Output |
| :--- | :--- | :--- |
| **GitLab CI/CD Components** | `templates/qa-11x-gate/template.yml` | Mandatory GitLab mirror + vendored `runner_sha256` / SHA-40 fetch · `gl-sast-report.json` (SAST v15), `gl-code-quality-report.json`, `junit`, Cobertura `coverage_report`, `ci_gate_result.json` `1.0.0` |
| **Azure DevOps Pipelines** | `azure-pipelines/qa-11x-gate.yml` | Direct GitHub (`type: github`) + `checkout: qa11xAdapters` · `CodeAnalysisLogs` SARIF, `##vso[task.logissue]`, `PublishTestResults@2`, `PublishCodeCoverageResults@2`, `PR_VERDICT.md` |
| **Bitbucket Pipelines** | `bitbucket/qa-11x-gate.yml` | Snippet + vendored `QA_RUNNER_SHA256` / SHA-40 fetch inside `base-bash-qa` · `bb-code-insights.json` (1000 cap), `ci_gate_result.json` `1.0.0`, `PR_VERDICT.md` |
| **Forgejo / Gitea Actions** | `forgejo/qa-11x-gate/action.yml` | Direct GitHub / mirror via `github.action_path` · Escaped `::error`/`::warning` annotations, SARIF v2.1.0, Job Summary (`PR_VERDICT.md`), `ci_gate_result.json` `1.0.0` |

See the complete **[Per-Provider Consumption & Mirroring Guide](docs/consumption.md)** for production copy-paste configurations, GitLab mirror instructions, Azure `type: github` setup, and air-gapped `QA_OFFLINE=1` parameters.

---

## Architecture: One Core, Thin Platform Adapters

Modeled formally in FINOS CALM `1.2` ([`architecture/qa-11x-ci-adapters.calm.json`](architecture/qa-11x-ci-adapters.calm.json)):

```text
GitLab CI Component  ─┐
Azure Pipelines YML  ─┼──► core/qa-11x-ci-runner.sh (100755 Bash, Rule Zero, @sha256 guard)
Bitbucket Pipelines  ─┤       ├── Provider auto-detection & safe git diff (SEC-PATH-01)
Forgejo/Gitea Action ─┘       ├── AST blast-radius plan & targeted suite execution
                              ├── Ephemeral non-root Docker QA gates (QA_OFFLINE=1)
                              ├── core/sarif_to_ci.py (R6 SARIF, Multi-SARIF + OpenVEX, R1 SHA-256,
                              │   ::error / ##vso annotations, Cobertura/LCOV/JUnit, ci_gate_result 1.0.0)
                              └── core/validate_adapters.py (zizmor rules, flow-map YAML, fleet.lock parity)
```

---

## Local Verification (100% Ephemeral Docker, Zero Cloud Account)

All adapters, SARIF/OpenVEX/coverage/attestation engines, `zizmor` rules, and multi-provider simulations (`GITLAB_CI`, `TF_BUILD`, `BITBUCKET_BUILD_NUMBER`, `FORGEJO_ACTIONS`, `GITHUB_ACTIONS`) run locally offline inside non-root Docker:

```bash
make qa-lint      # ruff (CC<=5), mypy --strict, bandit, radon CC/MI Grade A, validate_adapters + fleet.lock parity, shellcheck, shfmt, actionlint
make qa-unit      # pytest (>=95% line & branch coverage) on pure stdlib core/
make qa-bats      # BATS + rootless kcov (>=95% coverage) across all simulated CI providers
make qa-lab       # Embedded offline laboratory (trimodal + R1/R6/zizmor mutants, <60s, Zero-Footprint)
make qa-mutation  # Offline mutmut mutation gate (>=80% MSI on core/)
make qa-all       # Full serialized Rule Zero suite
```

See [`TESTING.md`](TESTING.md), [`docs/consumption.md`](docs/consumption.md), [`ROADMAP.md`](ROADMAP.md), [`CHANGELOG.md`](CHANGELOG.md), and [`SECURITY.md`](SECURITY.md).

---

## Ecosystem (`10` Official QA-11X Repositories)

- **[`tecno-consultores/qa-11x-ecosystem`](https://github.com/tecno-consultores/qa-11x-ecosystem)** — Global coordination control plane, acyclic wave roadmap, shared contracts registry (`R1–R6`), and cross-repo EARS specs.
- **[`tecno-consultores/qa-11x`](https://github.com/tecno-consultores/qa-11x)** — Standard QA-11X core blueprints (`15` stacks), `13` modular skills, `20` canonical MCP tools, and `@sinfallas/mcp-qa-11x`.
- **[`tecno-consultores/qa-11x-website`](https://github.com/tecno-consultores/qa-11x-website)** — Official bilingual end-user portal (`https://qa-11x.tecnoconsultores.net/`).
- **[`tecno-consultores/qa-11x-lab`](https://github.com/tecno-consultores/qa-11x-lab)** — Multi-stack polyrepo Ground-Truth Testbed, opt-in A/B runner, and chained cross-repo E2E (`E2E-01`/`E2E-02`).
- **[`tecno-consultores/qa-11x-fleet-sync`](https://github.com/tecno-consultores/qa-11x-fleet-sync)** — Local OCI digest verifier, runtime contract certifier, atomic `@sha256:` rotator, and `dist/fleet.lock.json` exporter.
- **[`tecno-consultores/qa-11x-ci-adapters`](https://github.com/tecno-consultores/qa-11x-ci-adapters)** — Verification-only CI/CD adapters for GitLab, Azure DevOps, Bitbucket, and Forgejo/Gitea *(this repository)*.
- **[`tecno-consultores/qa-11x-compliance-bundle`](https://github.com/tecno-consultores/qa-11x-compliance-bundle)** — Deterministic zero-source NIST OSCAL 1.1.3, traceability matrix, and in-toto/SLSA Release Evidence Bundler.
- **[`tecno-consultores/qa-11x-hub`](https://github.com/tecno-consultores/qa-11x-hub)** — Self-hosted multi-tenant FastAPI + PG17 RLS + WORM + KeyDB + Vue 3 governance & attestation portal.
- **[`tecno-consultores/qa-11x-ui`](https://github.com/tecno-consultores/qa-11x-ui)** — Strictly read-only `SEP-1865` single-file MCP App (`< 2 MiB`, `1` model tool).
- **[`tecno-consultores/qa-11x-bench`](https://github.com/tecno-consultores/qa-11x-bench)** — `$0` offline statistical benchmark validator (`pass^k`, bootstrap CI) and leaderboard builder.

---

## Contributing & Community

- Read [`CONTRIBUTING.md`](CONTRIBUTING.md) before proposing changes or running local validations.
- All participants must abide by [`CODE_OF_CONDUCT.md`](CODE_OF_CONDUCT.md) and report vulnerabilities privately via [`SECURITY.md`](SECURITY.md).

---

## License

MIT License — Copyright (C) 2026 [Jesus Palencia](https://github.com/sinfallas) (Creado en [Tecno Consultores](https://www.tecnoconsultores.net/)). See [`LICENSE`](LICENSE) for details.
