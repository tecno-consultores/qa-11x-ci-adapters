<!-- SPDX-License-Identifier: MIT -->
<!-- Copyright (C) 2026 Jesus Palencia <sinfallas@gmail.com> (Creado en Tecno Consultores) -->

# Feature Spec: `qa-11x-ci-adapters` — Trusted Cosign Isolation, Anti-XXE & `QA-LAB-11X-STD`

- **Spec-ID:** SPEC-CIADAPTERS-V111-COSIGN-LAB
- **Status:** APPROVED
- **Origin:** FORWARD
- **Scope:** `core/`, `tests/`, `tests/lab/`, `pyproject.toml`, `Makefile`, `.agents/boundaries.json`
- **Updated:** 2026-12-22

## 1. Requirements (EARS)

- **REQ-001** `[MUST]`: WHEN `core/qa-11x-ci-runner.sh` generates `pr_verdict_attestation.json` on untrusted PR branches, THE SYSTEM SHALL execute `generate_pr_verdict.py` inside a `--network none` read-only (`/app:ro`) container with zero signing keys mounted, and sign attestations strictly via trusted `core/sarif_to_ci.py --sign-attestation` (`core/_cosign_bundle.py`).
- **REQ-002** `[MUST]`: WHEN `core/_coverage_reports.py` or `core/_sarif_security.py` ingests coverage/SARIF artifacts, THE SYSTEM SHALL enforce Anti-XXE (`<!DOCTYPE`/`<!ENTITY` rejection), a `16 MiB` bounded read cap, and sensitive root path rejection (`SEC-PATH-01`).
- **REQ-003** `[MUST]`: WHEN `make qa-lab` runs offline (`--network none`, `:ro`), THE SYSTEM SHALL pass all `5` `QA-LAB-11X-STD` scenarios (`tests/lab/run-lab.py --json`, Zero-Footprint SHA-256) and `bats tests/lab/verify_providers.bats`.

## 2. Out of Scope (Anti-YAGNI)

- Changing `ci_gate_result.json` `schema_version` (`"1.0.0"`).
- Automated `git push` (`QA-GIT-GATE-01`).
