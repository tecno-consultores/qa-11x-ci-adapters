<!-- SPDX-License-Identifier: MIT -->
<!-- Copyright (C) 2026 Jesus Palencia <sinfallas@gmail.com> (Creado en Tecno Consultores) -->

# Testing & Quality Certification Guide (`QA-11X Standard`)

> **Language / Idioma:** **English** | [Español](TESTING.es.md)

All verification workloads in `qa-11x-ci-adapters` strictly follow **Rule Zero**: zero host installs or execution of Python, linters, BATS, `mutmut`, or `actionlint`. Every gate runs offline (`network_mode: none`) inside digest-pinned, non-root, ephemeral Docker containers serialized **one container at a time** (`QA_MAX_CONCURRENT_CONTAINERS=1`, `COMPOSE_PARALLEL_LIMIT=1`).

---

## 1. Quick Commands

| Target | Container Service(s) | Quality Gate & Threshold |
| :--- | :--- | :--- |
| `make qa-lint` | `qa-python`, `qa-bash`, `qa-actionlint` | `ruff check` (`CC <= 5`, `max-args <= 4`, `max-returns <= 4`), `ruff format --check`, `mypy --strict`, `bandit` (`0`), `radon cc/mi` Grade A (`CC <= 5`, `MI >= 20.0`), `validate_adapters.py` + `fleet.lock.json` parity (`0` findings), `QA-GIT-MODE-01` (`+x`), `shellcheck -s bash -x`, `shfmt -i 2 -ci -d`, `actionlint` (`0` errors) |
| `make qa-unit` | `qa-python` | `pytest --cov=core --cov-branch --cov-fail-under=95 --ignore=tests/lab tests/` (`>= 95.0%` line & branch coverage, Cobertura XML in `.agents/.cache/coverage/python.xml`) |
| `make qa-bats` | `qa-bash` | `bats` + rootless `kcov` (`cap_drop: [ALL]`, zero `SYS_PTRACE`) across GitLab, Azure, Bitbucket, Forgejo, GitHub, and local simulations (`>= 95.0%` coverage, Cobertura XML in `.agents/.cache/coverage/bash.xml`) |
| `make qa-lab` | `qa-python`, `qa-bash` | Embedded offline laboratory (`tests/lab/verify_lab.py` + `tests/lab/verify_providers.bats`, `< 60s`, `--network none`, Zero-Footprint, trimodal fixtures + `R1`/`R6`/`zizmor`/XXE/Verification-Only mutants) |
| `make qa-mutation` | `qa-python` | Offline `mutmut` mutation gate against `core/` (`PYTEST_DISABLE_PLUGIN_AUTOLOAD=1`, MSI `>= 80.0%`) |
| `make qa-all` | All serialized | Executes `qa-lint` → `qa-unit` → `qa-bats` sequentially |
| `make qa-ci` | All serialized | Executes `qa-lint` → `qa-unit` → `qa-bats` → `qa-lab` sequentially |
| `make qa-clean` | Local cleanup | Tears down orphan Compose containers and removes Level-1 technical caches (preserving reports & images) |

---

## 2. Test Architecture & Trimodal Matrix

### Python Pure-Stdlib Suites (`tests/`)
- **`tests/test_sarif_to_ci.unit.py` (`REQ-002`, `REQ-003`, `REQ-004`, `REQ-007`):**
  - **Virgin:** Empty SARIF v2.1.0 (`0` findings) produces valid GitLab SAST v15 (dynamic `ADAPTERS_VERSION`, zero `"0.1.0"`), GitLab Code Quality `[]`, Bitbucket `PASSED`, empty annotations, and compact Markdown summary.
  - **Nominal:** Unified 4-level SARIF `R6` precedence (`result.properties.severity > security-severity > rule.properties > level`, `INFO -> LOW`, guarded finite float boundaries `9.0`/`7.0`/`4.0`/`3.9`), ignoring `status: "rejected"` suppressions, preserving `partialFingerprints.primaryLocationLineHash`, multi-SARIF deduplication + CWE merge, OpenVEX `not_affected` filtering, `R1` `pr_verdict_attestation.json` verification (`manifest_sha256: null | 64-hex`, canonical SHA-256 + HMAC-SHA256) + read-only fallback SHA, escaped Forgejo (`::error`/`::warning`) and Azure (`##vso[task.logissue]`) inline annotations, Cobertura/LCOV/JUnit summarization, and Python-serialized `ci_gate_result.json` (`1.0.0`).
  - **Degraded:** Malformed JSON, duplicate JSON keys, unsupported SARIF versions, `SEC-PATH-01` URI/symlink traversal, `SEC-06` forbidden source regions (`snippet`/`contextRegion`/`contents`/`rendered`), anti-XXE XML rejection (`<!ENTITY` / internal `<!DOCTYPE`), tampered `R1` attestations, and Bitbucket `> 1000` annotations truncation.
- **`tests/test_validate_adapters.unit.py` (`REQ-001`, `REQ-005`, `REQ-007`, `REQ-008`):**
  - Audits all `4` platform templates, `.github/workflows/ci.yml`, and `docker-compose.qa.yml` (`0` findings) plus offline `fleet.lock.json` (`schema_version: "1.0"`) digest parity.
  - Negative security tests proving blocking (`exit 1`) of `ADAPTER-VERIFY-ONLY`, `ADAPTER-NPM-FORBIDDEN`, `ADAPTER-TIMEOUT-MISSING`, `ADAPTER-IMAGE-UNPINNED`, `ADAPTER-YAML-DUP-KEY` (both block and nested inline flow mappings), `SEC-CI-INJECT-01`, `SEC-CI-ACTION-REF`, `SEC-CI-PR-TARGET-01`, `SEC-CI-ARTIPACKED-01`, `QA-CI-ESCAPE-01`, `QA-DOCKER-LOOP-01`, and `ADAPTER-FLEET-DRIFT`.
  - Validates `.qa-11x.json` enterprise v3 schema and FINOS CALM `1.2` (`architecture/qa-11x-ci-adapters.calm.json`).
- **`tests/test_cosign_bundle.unit.py` (`C-02`, `REQ-002`, `REQ-003`):**
  - Verifies pure-stdlib offline detached `.cosign.bundle` sidecars (`messageSignature` SHA-256/384/512 digest binding & `dsseEnvelope` JSON payload binding), deterministic `X-QA11X-Cosign-Bundle` base64 encoding, `cosign_bundle_present` metadata, and fail-closed rejection of missing, symlinked, private-key, duplicate-key, empty-envelope, or digest-mismatched bundles.
- **`tests/test_mutation_boundaries.unit.py` (`REQ-003`..`REQ-007`):**
  - High-precision boundary, escaping, YAML flow-mapping, OpenVEX, `R1` attestation, Cobertura/LCOV/JUnit, GitLab/Bitbucket/Forgejo/Azure exact-contract, and `QA-DOCKER-LOOP-01` tests enforcing offline `mutmut` MSI `>= 80.0%`.

### Multi-Provider Bash & BATS Suite (`tests/bats/test_ci_adapters.bats`)
Executes `core/qa-11x-ci-runner.sh` against real temporary Git repositories simulating all `5` CI environments (`GITLAB_CI`, `TF_BUILD`, `BITBUCKET_BUILD_NUMBER`, `FORGEJO_ACTIONS`, `GITHUB_ACTIONS`) plus local fallback:
- Strict runtime `@sha256:<64-hex>` image digest validation (rejecting unpinned tags).
- `docs-only` fast-path (`~85%` savings) and AST `select_tests_by_blast_radius.py` targeted suite execution (passing, `exit 20` `SKIPPED`, and `exit 1` `FAIL` propagation without masking).
- Strict `QA_OFFLINE=1` mode, `@sinfallas/mcp-qa-11x@3.24.0` pin, Python stdlib `ci_gate_result.json` (`1.0.0`), `R1` attestation & detached `.cosign.bundle` sidecar propagation (`--cosign-bundle`, `QA11X_COSIGN_BUNDLE`, `--hub-ingest-script`), Forgejo `::error` & Azure `##vso[task.logissue]` + `code-analysis-logs/*.sarif`, Cobertura/JUnit metrics in `PR_VERDICT.md`, and `QA-GIT-MODE-01` (`+x` / `100755`).

### Embedded Offline Laboratory (`tests/lab/`)
Runs via `make qa-lab` (`< 60s`, `--network none`, Zero-Footprint SHA-256 verification) over `tests/lab/fixtures/{virgin,nominal,degraded}` and `tests/lab/mutants/` (with intentional duplicate-key fixtures named `*.badjson`).

---

## 3. Pinned Rule Zero Base Images

- **Python QA:** `sinfallas/base-python-uv:3.15@sha256:b7b2fe03853e3e26229d3f61bb0a92ccfae3251b450eb402cd5f9c57e0e530f7`
- **Bash QA:** `sinfallas/base-bash-qa@sha256:9aa9aff39303b33268917378585f1706cfec079a02aaabc6bf29c8df2cd5059d`
- **Node QA (pnpm-only):** `sinfallas/base-node-ionic:26@sha256:3349056a95914ff0d8ea2373ef21f9519d2350c5fbf14cbc99b5b87b1904ccf9`
- **Graphify AST:** `sinfallas/remote-graphify@sha256:25519c837d7a772de97928565ea9765ad3b87230a7c2d5160dc3f87e6065692c`
- **Actionlint:** `rhysd/actionlint:1.7.7@sha256:887a259a5a534f3c4f36cb02dca341673c6089431057242cdc931e9f133147e9`

---

## 4. Latest Certified Baseline (`v1.0.0`)

- **Python Unit & Coverage (`make qa-unit`):** `54/54` passed (incl. `4` frozen JSON Schema v1.0.0 contract tests in `tests/test_v100_contract_freeze.unit.py`), `99.74%` line+branch coverage (`>= 95%`).
- **Bash & Multi-Provider BATS (`make qa-bats`):** `7/7` passed, `97.17%` rootless `kcov` coverage (`>= 95%`).
- **Embedded Offline Lab (`make qa-lab`):** Python `verify_lab.py` (`0.03s`, Zero-Footprint) + BATS `verify_providers.bats` (`3/3` passed).
- **Offline Mutation Gate (`make qa-mutation`):** `mutmut` MSI `86.25%` (`2773` killed / `442` survived / `0` timeouts, `>= 80%`).
- **Static & Governance Gates:** `ruff`, `mypy --strict`, `bandit` (`0`), `radon cc/mi` Grade A, `validate_adapters.py` + `fleet.lock.json` (`0`), `shellcheck`/`shfmt`, `actionlint`, FINOS CALM `1.2` (`1.0.0`, `6` nodes / `5` relationships / `5` controls), `0` STIG/OWASP findings.
