<!-- SPDX-License-Identifier: MIT -->
<!-- Copyright (C) 2026 Jesus Palencia <sinfallas@gmail.com> (Creado en Tecno Consultores) -->

# Feature Spec: `qa-11x-ci-adapters` — Trusted Cosign Isolation, Anti-XXE & `QA-LAB-11X-STD`

- **Spec-ID:** SPEC-CIADAPTERS-V111-COSIGN-LAB
- **Status:** APPROVED
- **Origin:** FORWARD
- **Scope:** `core/`, `tests/`, `tests/lab/`, `pyproject.toml`, `Makefile`, `.agents/boundaries.json`
- **Updated:** 2026-12-22

## 1. Requirements (EARS)

- **REQ-001** `[MUST]` (`Event-driven` + `Unwanted`): WHEN `core/qa-11x-ci-runner.sh` generates `pr_verdict_attestation.json` on untrusted PR branches, THE SYSTEM SHALL execute `generate_pr_verdict.py` inside a `--network none` read-only (`/app:ro`) container with zero signing keys mounted, and sign attestations strictly via trusted `core/sarif_to_ci.py --sign-attestation` (`core/_cosign_bundle.py`); IF verdict generation fails THEN the runner SHALL propagate non-zero exit status without `|| true` suppression.
- **REQ-002** `[MUST]` (`Event-driven` + `Unwanted`): WHEN `core/_coverage_reports.py` or `core/_sarif_security.py` ingests coverage/SARIF artifacts, THE SYSTEM SHALL enforce Anti-XXE (`<!DOCTYPE`/`<!ENTITY` rejection), a `16 MiB` bounded read cap, and sensitive root path rejection (`SEC-PATH-01`); IF an XML contains `<!DOCTYPE`, exceeds `16 MiB`, or resolves inside a sensitive root (`/etc`, `.ssh`) THEN parsing SHALL fail closed with `SarifValidationError`.
- **REQ-003** `[MUST]` (`Ubiquitous` + `Unwanted`): WHEN `make qa-lab` runs offline (`--network none`, `:ro`), THE SYSTEM SHALL pass all `5` `QA-LAB-11X-STD` scenarios (`tests/lab/run-lab.py --json`, Zero-Footprint SHA-256) and `bats tests/lab/verify_providers.bats`; IF any scenario fails or modifies the repository tree THEN the lab runner SHALL exit non-zero.

## 2. Out of Scope (Anti-YAGNI)

- Changing `ci_gate_result.json` `schema_version` (`"1.0.0"`).
- Automated `git push` (`QA-GIT-GATE-01`).

## 3. Contracts & Behavioral Invariants

- Preserves frozen `ci_gate_result.json` (`"1.0.0"`) and `QA-LAB-11X-STD` (`"1.0.0"`) JSON output (`<= 2 KB` PASS).

## 4. Conformance Matrix

| REQ-ID | Priority | Status | Implementation | Verification Test | Notes |
| :--- | :---: | :---: | :--- | :--- | :--- |
| REQ-001 | MUST | PASS | `core/qa-11x-ci-runner.sh:L1`, `core/_cosign_bundle.py:L1`, `core/sarif_to_ci.py:L1` | `tests/bats/test_ci_adapters.bats:L1`, `tests/lab/run-lab.py:L90` | Untrusted PR verdict isolated in `/app:ro --network none`; signing keys strictly trusted-side |
| REQ-002 | MUST | PASS | `core/_coverage_reports.py:L119`, `core/_sarif_security.py:L127` | `tests/test_mutation_boundaries.unit.py:L290`, `tests/lab/run-lab.py:L75` | Anti-XXE, 16 MiB XML cap, and sensitive-root `SEC-PATH-01` containment |
| REQ-003 | MUST | PASS | `tests/lab/run-lab.py:L1`, `Makefile:L38`, `pyproject.toml:L75` | `tests/lab/run-lab.py:L1`, `tests/lab/verify_providers.bats:L1` | `5/5` QA-LAB-11X-STD offline scenarios + `4/4` provider BATS + `87/87` unit (`99.61%` cov) |
