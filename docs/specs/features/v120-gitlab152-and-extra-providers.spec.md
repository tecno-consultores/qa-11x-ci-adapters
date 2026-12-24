<!-- SPDX-License-Identifier: MIT -->
<!-- Copyright (C) 2026 Jesus Palencia <sinfallas@gmail.com> (Creado en Tecno Consultores) -->

# Feature Spec: v1.2.0 — GitLab SAST `15.2.5` & Verification-Only Jenkins, CircleCI and Buildkite Adapters

- **Spec-ID:** SPEC-CI-V120-EXTRA-PROVIDERS
- **Status:** APPROVED
- **Origin:** FORWARD
- **Scope:** `schemas/gitlab-sast.v15.schema.json`, `schemas/ci-gate-result.v1.schema.json`, `core/_sarif_renderers.py`, `core/validate_adapters.py`, `core/qa-11x-ci-runner.sh`, `jenkins/Jenkinsfile.qa-11x`, `circleci/qa-11x-gate.yml`, `buildkite/qa-11x-gate.yml`, `Makefile`, `tests/`
- **Updated:** 2026-12-24

---

## 1. Requirements (EARS)

- **REQ-001** `[MUST]` (`Ubiquitous` + `Unwanted`): THE SYSTEM SHALL emit GitLab SAST reports using version `"15.2.5"` (current GitLab 16/17 `15.x` schema line) validated offline against `schemas/gitlab-sast.v15.schema.json` (`^15\.[0-9]+\.[0-9]+$`, optional `$schema`, `start_line >= 1`); IF a report violates the schema or embeds forbidden source snippets (`SEC-06`) THEN offline validation SHALL fail closed.
- **REQ-002** `[MUST]` (`Event-driven` + `Unwanted`): WHEN `core/qa-11x-ci-runner.sh` executes under `JENKINS_URL`, `CIRCLECI=true`, or `BUILDKITE=true`, THE SYSTEM SHALL auto-detect the provider (`jenkins` | `circleci` | `buildkite`), resolve safe Git diff ranges without shell injection (`SEC-CI-INJECT-01`), and emit `ci_gate_result.json` (`1.0.0`) + `PR_VERDICT.md`; IF invalid flags or unsafe paths are supplied THEN the runner SHALL fail closed (`rc = 1`).
- **REQ-003** `[MUST]` (`Ubiquitous` + `Unwanted`): THE SYSTEM SHALL provide Verification-Only templates (`jenkins/Jenkinsfile.qa-11x`, `circleci/qa-11x-gate.yml`, `buildkite/qa-11x-gate.yml`) with explicit timeouts, `@sha256:` pinned images (zero new OCI image), zero `/var/run/docker.sock`, and zero deploy/push/publish (`QA-GIT-GATE-01`), statically audited by `core/validate_adapters.py`; IF any template contains `git push`, `npm`, `docker.sock`, unpinned images, or omits a timeout THEN `validate_adapters.py` SHALL report blocking findings.
- **REQ-004** `[MUST]` (`Ubiquitous` + `Unwanted`): THE SYSTEM SHALL remain pure Python 3.15 stdlib (`dependencies = []`), `CC <= 5`, Radon CC/MI Grade A, `mypy --strict`, `>= 95%` Pytest and `kcov` BATS coverage, and Zero-Footprint `qa-lab`; IF any gate regresses THEN verification SHALL fail closed.

---

## 2. Out of Scope (Anti-YAGNI)

- Fabricating a non-existent GitLab SAST `16.0.0` schema, adding new OCI images, or adding write-back PR bots.

---

## 3. Conformance Matrix

| REQ-ID | Priority | Status | Implementation | Verification Test | Notes |
| :--- | :---: | :---: | :--- | :--- | :--- |
| REQ-001 | MUST | PASS | `core/_sarif_renderers.py:L18`, `schemas/gitlab-sast.v15.schema.json:L8` | `tests/test_sarif_to_ci.unit.py:L211`, `tests/test_v100_contract_freeze.unit.py:L1` | GitLab SAST `15.2.5` default emission verified against Draft 2020-12 schema |
| REQ-002 | MUST | PASS | `core/qa-11x-ci-runner.sh:L245`, `schemas/ci-gate-result.v1.schema.json:L24` | `tests/bats/test_ci_adapters.bats:L938` | Jenkins, CircleCI & Buildkite provider/event/diff auto-detection with >=95% kcov |
| REQ-003 | MUST | PASS | `jenkins/Jenkinsfile.qa-11x:L1`, `circleci/qa-11x-gate.yml:L1`, `buildkite/qa-11x-gate.yml:L1`, `core/validate_adapters.py:L36` | `tests/test_validate_adapters.unit.py:L451` | Verification-Only templates audited by `validate_adapters.py` (incl. Groovy Jenkinsfile) |
| REQ-004 | MUST | PASS | `Makefile:L48` | `tests/lab/run-lab.py:L1` | Pure stdlib, `CC <= 5`, Radon Grade A, `mypy --strict`, >=95% cov, Zero-Footprint lab |
