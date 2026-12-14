<!-- SPDX-License-Identifier: MIT -->
<!-- Copyright (C) 2026 Jesus Palencia <sinfallas@gmail.com> (Creado en Tecno Consultores) -->

# 🤝 Contributing to `qa-11x-ci-adapters`

> 🌐 **Language:** **English (Canonical)** · [🇪🇸 Leer en Español](CONTRIBUTING.es.md)

Thank you for contributing to **`qa-11x-ci-adapters`** (`tecno-consultores/qa-11x-ci-adapters`), the verification-only CI/CD adapters bringing the QA-11X proportional AST quality gate to GitLab CI/CD, Azure DevOps, Bitbucket Pipelines, and Forgejo/Gitea Actions.

---

## 1. Repository Invariants & AI Agent Directives

- **Strict Verification-Only Policy:** Never add deploy, `git push`, `npm`/`pnpm` publish, tag creation, or write permissions to any adapter (`templates/`, `azure-pipelines/`, `bitbucket/`, `forgejo/`) or `.github/workflows/`.
- **Single Shared DRY Core & Zero External Python Dependencies:** Keep execution logic in `core/` (`qa-11x-ci-runner.sh`, `sarif_to_ci.py`, `validate_adapters.py`) using Python 3.15 pure stdlib (`CC <= 5`, `mypy --strict`, `>= 95%` line & branch coverage) and keep platform templates thin and declarative.
- **Executable Script Mode (`QA-GIT-MODE-01`):** Every script with a shebang under `core/` or `scripts/` must stay `+x` on disk and `100755` in Git.
- **AI Coding Agents:** Autonomous agents must follow [AGENTS.md](AGENTS.md) and coordinate shared CI verdict/SARIF contracts with `tecno-consultores/qa-11x-ecosystem`.

## 2. How to Propose Changes

1. **Spec Before Code (SDD / EARS):** Non-trivial features require an approved EARS specification (`docs/specs/features/<slug>.spec.md`, `Status: APPROVED`) before implementation; cross-repo changes coordinate with `qa-11x-ecosystem/docs/specs/ecosystem/`.
2. **Co-Evolve Tests (`QA-TEST-SYNC-01`):** Update Python unit tests (`>= 95%` line & branch coverage), adapter schema/security checks (`validate_adapters.py`), and BATS + `kcov` suites alongside every code or template change.
3. **Bilingual Documentation Parity:** Keep [README.md](README.md), [CHANGELOG.md](CHANGELOG.md), [ROADMAP.md](ROADMAP.md), and [TESTING.md](TESTING.md) synchronized with their 1:1 Spanish mirrors (`*.es.md`), with zero broken links and zero hardcoded host paths (`SEC-06`).
4. **Local Sovereignty (`QA-GIT-GATE-01`):** Use Conventional Commits in English (`feat(core): ...`, `fix(gitlab): ...`, `docs(adapters): ...`). CI must remain strictly verification-only; never add auto-push or publish workflows.

## 3. Mandatory Offline Validation (Rule Zero)

Run all linters, Python unit tests, adapter validations, and BATS suites inside non-root ephemeral Docker (`--rm --restart=no --network none --cap-drop=ALL`, serialized `QA_MAX_CONCURRENT_CONTAINERS=1`), as documented in [TESTING.md](TESTING.md):

```bash
make qa-all
make clean
```

## 4. Code of Conduct & Security

- All participants must abide by our [Code of Conduct](CODE_OF_CONDUCT.md).
- Report security issues privately following [SECURITY.md](SECURITY.md) rather than opening public issues.
