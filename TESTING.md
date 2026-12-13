<!-- SPDX-License-Identifier: MIT -->
<!-- Copyright (C) 2026 Jesus Palencia <sinfallas@gmail.com> (Creado en Tecno Consultores) -->

# Testing & Quality Certification Guide (`QA-11X Standard`)

> **Language / Idioma:** **English** | [Español](TESTING.es.md)

All verification workloads in `qa-11x-ci-adapters` strictly follow **Rule Zero**: zero host installs or execution of Python, linters, BATS, or `actionlint`. Every gate runs offline (`network_mode: none`) inside digest-pinned, non-root, ephemeral Docker containers serialized **one container at a time** (`QA_MAX_CONCURRENT_CONTAINERS=1`, `COMPOSE_PARALLEL_LIMIT=1`).

---

## 1. Quick Commands

| Target | Container Service(s) | Quality Gate & Threshold |
| :--- | :--- | :--- |
| `make qa-lint` | `qa-python`, `qa-bash`, `qa-actionlint` | `ruff check` (`CC <= 5`, `max-args <= 4`), `ruff format --check`, `mypy --strict`, `bandit`, `radon`, `validate_adapters.py` (`0` findings), `shellcheck -s bash -x`, `shfmt -i 2 -ci -d`, `actionlint` (`0` errors) |
| `make qa-unit` | `qa-python` | `pytest --cov=core --cov-branch --cov-fail-under=95` (`>= 95.0%` line & branch coverage, Cobertura XML in `.agents/.cache/coverage/python.xml`) |
| `make qa-bats` | `qa-bash` | `bats` + rootless `kcov` (`cap_drop: [ALL]`, zero `SYS_PTRACE`) across GitLab, Azure, Bitbucket, and Forgejo simulations (`>= 95.0%` coverage, Cobertura XML in `.agents/.cache/coverage/bash.xml`) |
| `make qa-all` | All serialized | Executes `qa-lint` → `qa-unit` → `qa-bats` sequentially |
| `make qa-clean` | Local cleanup | Tears down any orphan Compose containers and removes Level-1 technical caches (preserving human reports and Docker images) |

---

## 2. Test Architecture & Trimodal Matrix

### Python Pure-Stdlib Suites (`tests/`)
- **`tests/test_sarif_to_ci.unit.py`:**
  - **Virgin:** Empty SARIF v2.1.0 (`0` findings) produces valid empty GitLab SAST v15, GitLab Code Quality `[]`, Bitbucket `PASSED` insights, and compact Markdown summary.
  - **Nominal:** Mixed `CRITICAL`, `HIGH`, `MEDIUM`, `LOW` findings with CWE tags and SARIF `suppressions` (`accepted` filtered, `rejected` retained), deterministic SHA-256 IDs/fingerprints, and severity ordering.
  - **Degraded:** Malformed JSON, duplicate JSON keys, unsupported SARIF versions, `../` / absolute / backslash / NUL URI traversal (`SEC-PATH-01`), symlinks, and Bitbucket `> 1000` annotations truncation (`truncated: true`, preserving highest-severity items).
- **`tests/test_validate_adapters.unit.py`:**
  - Audits all 4 real platform templates (`templates/`, `azure-pipelines/`, `bitbucket/`, `forgejo/`) and `.github/workflows/ci.yml` (`0` findings).
  - Negative security tests proving detection and blocking (`exit 1`) of `git push`, `pnpm publish`, `kubectl apply`, `contents: write`, `npm run lint`, missing timeout, unpinned Docker images, duplicate YAML keys, and `SEC-CI-INJECT-01` template injection across GitLab/Azure/Forgejo/GitHub syntax.

### Multi-Provider Bash & BATS Suite (`tests/bats/test_ci_adapters.bats`)
Executes `core/qa-11x-ci-runner.sh` against real temporary Git repositories while simulating all 4 CI environments (`GITLAB_CI=true`, `TF_BUILD=True`, `BITBUCKET_BUILD_NUMBER=42`, `FORGEJO_ACTIONS=true`) plus GitHub/local fallbacks:
- `docs-only` fast-path (`~85%` savings) → `verdict=PASS` with governance/docs hooks.
- `pr-targeted` with failing lint → propagates `exit 1` and emits `verdict=FAIL` without masking.
- `pr-targeted` without `node_modules` (`exit 20`) → emits `verdict=SKIPPED` without failing.
- Strict input validation rejecting invalid `--tier`, `--lang`, `--export-format`, traversal in `--base-ref`, escaping `--working-directory`, and malformed Docker image references.
- End-to-end emission and JSON validation of real `gl-sast-report.json`, `gl-code-quality-report.json`, `bb-code-insights.json`, `PR_VERDICT.md`, and `ci_gate_result.json`.
- Enterprise tier CALM + certification gates and `pr_verdict_attestation.json` SHA-256 extraction.
- `QA-GIT-MODE-01` invariant check confirming `+x` bit on disk and `100755` executable mode in Git.

---

## 3. Pinned Rule Zero Base Images

- **Python QA:** `sinfallas/base-python-uv:3.15@sha256:af07117bff4fe45e86f38e474ad16b45c8fd7e20b07952d1ec6d9d8a85b78653`
- **Bash QA:** `sinfallas/base-bash-qa@sha256:9aa9aff39303b33268917378585f1706cfec079a02aaabc6bf29c8df2cd5059d`
- **Node QA (pnpm-only):** `sinfallas/base-node-ionic:26@sha256:3349056a95914ff0d8ea2373ef21f9519d2350c5fbf14cbc99b5b87b1904ccf9`
- **Graphify AST:** `sinfallas/remote-graphify@sha256:25519c837d7a772de97928565ea9765ad3b87230a7c2d5160dc3f87e6065692c`
- **Actionlint:** `rhysd/actionlint:1.7.7@sha256:887a259a5a534f3c4f36cb02dca341673c6089431057242cdc931e9f133147e9`
