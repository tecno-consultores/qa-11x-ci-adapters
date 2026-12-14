<!-- SPDX-License-Identifier: MIT -->
<!-- Copyright (C) 2026 Jesus Palencia <sinfallas@gmail.com> (Creado en Tecno Consultores) -->

# `qa-11x-ci-adapters`

> **Language / Idioma:** **English** | [Español](README.es.md)

[![License: MIT](https://img.shields.io/badge/License-MIT-46b074.svg)](LICENSE)
[![Verification-Only CI](https://img.shields.io/badge/Scope-Verification_Only_CI-22d3ee.svg)](#verification-only-policy)
[![Rule Zero Docker](https://img.shields.io/badge/Execution-Rule_Zero_Docker-0ea5e9.svg)](#rule-zero--local-sovereignty)
[![QA-11X Ecosystem](https://img.shields.io/badge/Ecosystem-QA--11X-46b074.svg)](https://github.com/tecno-consultores/qa-11x)

**Verification-only CI/CD adapters bringing the [QA-11X](https://github.com/tecno-consultores/qa-11x) proportional AST quality gate to GitLab CI/CD Components, Azure DevOps Pipelines, Bitbucket Pipelines, and self-hosted Forgejo/Gitea Actions.**

`qa-11x-ci-adapters` mirrors the exact proportional execution semantics of `.github/actions/qa-11x-pr-check` (`docs-only` / `pr-targeted` / `nightly-full` / `full-regression`) through a **single shared runner core** (`core/qa-11x-ci-runner.sh` + `core/sarif_to_ci.py`) and thin declarative templates per CI platform — eliminating copy-paste drift across providers.

---

## Verification-Only Policy

- **Tests & Audits Only — Zero Deployments:** Every adapter in this repository executes strictly read-only/verification workloads (linting, type-checking, unit/integration tests, AST blast-radius selection, SARIF security auditing, FINOS CALM validation, and PR verdict attestation). **No deployment steps, no release publishing, no automated `git push`, and no write-back bots.**
- **Local Sovereignty (`QA-GIT-GATE-01`):** Releases, fleet rotations, and deployments always stay local under explicit operator approval.

---

## Rule Zero & Hardened Images

- Runs all QA gates inside pinned, non-root ephemeral Docker containers (`sinfallas/base-python-uv:3.15`, `sinfallas/base-node-ionic:26`, `sinfallas/remote-graphify`) serialized `1` container at a time (`QA_MAX_CONCURRENT_CONTAINERS=1`, `--rm --restart=no --cap-drop=ALL --security-opt=no-new-privileges:true`).
- Uses `pnpm` / `pnpm dlx` exclusively inside `sinfallas/base-node-ionic:26` (where `npm` is architecturally blocked and `npx` is removed).
- Enforces CI hardening invariants: `persist-credentials: false` / read-only tokens, explicit `timeout` on every job, zero template injection (`SEC-CI-INJECT-01`), and SHA-pinned references.

---

## Supported CI Platforms

| Platform | Adapter Path | Native Security / Quality Output |
| :--- | :--- | :--- |
| **GitLab CI/CD Components** | `templates/qa-11x-gate/template.yml` | `gl-sast-report.json` (SAST v15) + `gl-code-quality-report.json` + `PR_VERDICT.md` |
| **Azure DevOps Pipelines** | `azure-pipelines/qa-11x-gate.yml` | SARIF v2.1.0 artifact + JUnit/Cobertura publishing + `PR_VERDICT.md` |
| **Bitbucket Pipelines** | `bitbucket/qa-11x-gate.yml` | Bitbucket Code Insights JSON (`bb-code-insights.json`) + `PR_VERDICT.md` |
| **Forgejo / Gitea Actions** | `forgejo/qa-11x-gate/action.yml` | SARIF v2.1.0 + Job Summary (`PR_VERDICT.md`) + `pr_verdict_attestation.json` |

---

## Architecture: One Core, Thin Platform Adapters

```text
GitLab CI Component  ─┐
Azure Pipelines YML  ─┼──► core/qa-11x-ci-runner.sh (POSIX/Bash, Rule Zero)
Bitbucket Pipelines  ─┤       ├── Provider auto-detection & safe git diff (SEC-PATH-01)
Forgejo/Gitea Action ─┘       ├── AST blast-radius plan (docs-only | pr-targeted | full)
                              ├── Ephemeral non-root Docker QA gates (pnpm / Python / CALM)
                              ├── Signed PR_VERDICT.md + pr_verdict_attestation.json
                              └── core/sarif_to_ci.py (SARIF v2.1.0 → GitLab / Bitbucket)
```

---

## Usage Snippets

### GitLab CI/CD Component
```yaml
include:
  - component: gitlab.com/your-org/qa-11x-ci-adapters/qa-11x-gate@0.1.0
    inputs:
      tier: auto
      lang: auto
      base_ref: main
```

### Azure DevOps Pipelines
```yaml
resources:
  repositories:
    - repository: qa11xAdapters
      type: git
      name: qa-11x-ci-adapters
      ref: refs/tags/v0.1.0

stages:
  - template: azure-pipelines/qa-11x-gate.yml@qa11xAdapters
    parameters:
      tier: auto
      lang: auto
      baseRef: main
```

### Forgejo / Gitea Actions (Self-Hosted)
```yaml
steps:
  - uses: actions/checkout@<pinned-40-char-sha>
    with:
      fetch-depth: 0
      persist-credentials: false
  - uses: https://your-forgejo.local/org/qa-11x-ci-adapters/forgejo/qa-11x-gate@<pinned-sha>
    with:
      tier: auto
      lang: auto
```

---

## Local Verification (100% Docker, Zero Cloud Account Required)

All adapters, SARIF converters, and multi-provider environment simulations (`GITLAB_CI`, `TF_BUILD`, `BITBUCKET_BUILD_NUMBER`, `FORGEJO_ACTIONS`) are verified locally offline inside ephemeral Docker:

```bash
make qa-lint   # ruff (CC<=5), mypy --strict, shellcheck -x, shfmt, YAML duplicate-key & CI security linter
make qa-unit   # pytest (>=95% line & branch coverage) on sarif_to_ci.py & template contract validator
make qa-bats   # BATS + kcov across all 4 simulated CI providers (docs-only, pr-targeted, FAIL, SKIPPED, PASS)
make qa-all    # Full serialized Rule Zero suite
```

See [`TESTING.md`](TESTING.md), [`ROADMAP.md`](ROADMAP.md), [`CHANGELOG.md`](CHANGELOG.md), and [`SECURITY.md`](SECURITY.md) for testing, milestones, and security policy.

---

## Ecosystem

- **[`tecno-consultores/qa-11x`](https://github.com/tecno-consultores/qa-11x)** — Standard QA-11X blueprints, modular skills, and `@sinfallas/mcp-qa-11x`.
- **[`sinfallas/qa-11x-fleet-sync`](https://github.com/sinfallas/qa-11x-fleet-sync)** — Local OCI digest verifier, runtime contract certifier, and atomic `@sha256:` rotator.
- **[`sinfallas/qa-11x-hub`](https://github.com/sinfallas/qa-11x-hub)** — Self-hosted multi-repo governance & cryptographic attestation portal.
- **[`tecno-consultores/qa-11x-lab`](https://github.com/tecno-consultores/qa-11x-lab)** — Multi-stack polyrepo Ground-Truth Testbed.

---

## Contributing & Community

- Read [`CONTRIBUTING.md`](CONTRIBUTING.md) before proposing changes or running local validations.
- All participants must abide by our [`CODE_OF_CONDUCT.md`](CODE_OF_CONDUCT.md) and report vulnerabilities privately via [`SECURITY.md`](SECURITY.md).

---

## License

MIT License — Copyright (C) 2026 [Jesus Palencia](https://github.com/sinfallas) (Creado en [Tecno Consultores](https://www.tecnoconsultores.net/)). See [`LICENSE`](LICENSE) for details.
