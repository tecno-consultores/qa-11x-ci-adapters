<!-- SPDX-License-Identifier: MIT -->
<!-- Copyright (C) 2026 Jesus Palencia <sinfallas@gmail.com> (Creado en Tecno Consultores) -->

# Registro de Cambios (Changelog)

> **Idioma / Language:** [English](CHANGELOG.md) | **Español**

Todos los cambios notables en `qa-11x-ci-adapters` se documentan en este archivo.

El formato sigue [Keep a Changelog](https://keepachangelog.com/es-ES/1.1.0/) y el proyecto adhiere a [Versionado Semántico](https://semver.org/lang/es/).

## [Unreleased]

### Cambiado
- **Sincronización del Constructor AST Graphify (`scripts/actualizar-grafos-graphify.sh`):** Sincronizado el constructor AST canónico con `qa-testing-blueprints` (detección de cambios en `*.astro`/`*.razor`/`*.cshtml` y exclusión de cachés `.astro`/`.react-router`/`.tanstack`).

## [1.2.0] - 2026-12-24

### Añadido
- **GitLab SAST `15.2.5` y Adaptadores Verification-Only de Jenkins, CircleCI y Buildkite (`SPEC-CI-V120-EXTRA-PROVIDERS`, `core/`, `schemas/`, `jenkins/`, `circleci/`, `buildkite/`, `tests/`):**
  - Actualizada la emisión GitLab SAST por defecto a `15.2.5` (`core/_sarif_renderers.py`, `$schema` opcional en `schemas/gitlab-sast.v15.schema.json`).
  - Añadida autodetección y cálculo seguro de diff para `jenkins`, `circleci` y `buildkite` en `core/qa-11x-ci-runner.sh` y `schemas/ci-gate-result.v1.schema.json`.
  - Añadidas plantillas Verification-Only (`jenkins/Jenkinsfile.qa-11x`, `circleci/qa-11x-gate.yml`, `buildkite/qa-11x-gate.yml`) con digests `@sha256:` fijados, timeouts explícitos, cero `/var/run/docker.sock` y auditoría estática (incluyendo Groovy Jenkinsfile) en `core/validate_adapters.py`.

## [1.1.3] - 2026-12-24

### Corregido
- **Cobertura `kcov` BATS (`core/qa-11x-ci-runner.sh`, `ROADMAP.{md,es.md}`):** Colapsada la inicialización del arreglo `DOCKER_HARDEN_FLAGS` en una sola línea para evitar que `xtrace`/`kcov` contabilice 8 líneas de elementos como no cubiertas (`96.15%` de cobertura, `150/156 >= 95.0%`), y sincronizado el historial entregado en `ROADMAP.{md,es.md}`.

## [1.1.2] - 2026-12-22

### Seguridad, Mutación y Laboratorio (Remediación Auditoría 2026-12-22)
- **Aislamiento Cosign Confiable y Anti-XXE (`CON-02`, `CON-24`):** Aislada la ejecución PR de `generate_pr_verdict.py` en contenedor `--network none` `/app:ro` sin claves de firma en `core/qa-11x-ci-runner.sh` (eliminando `|| true`), añadido firmado confiable `sign_attestation_trusted`/`--sign-attestation`, Anti-XXE + límite `16 MiB` en `core/_coverage_reports.py` y guardias de raíz sensible en `core/_sarif_security.py`.
- **L08, Gobernanza y `QA-LAB-11X-STD`:** Ampliado `[tool.mutmut]` a los 7 módulos críticos de seguridad, añadidos `.agents/boundaries.json`, `scripts/actualizar-grafos-graphify.sh`, spec EARS `docs/specs/features/v111-ola0-cosign-and-lab.spec.md` y laboratorio `QA-LAB-11X-STD` de 5 escenarios (`tests/lab/run-lab.py --json`).

### Cambiado
- **Sincronización del Runner (`@sinfallas/mcp-qa-11x@3.24.0`):** Actualizados `core/qa-11x-ci-runner.sh` (`MCP_QA_11X_PKG`), aserciones unitarias/lab/BATS, spec `v020-runner-and-provider-docs.spec.md` y documentación bilingüe (`README`, `TESTING`, `SECURITY`) a `@sinfallas/mcp-qa-11x@3.24.0` (`QA-11X v3.24`, `46` reglas estáticas incl. `QA-IGNORE-FORBIDDEN`).

## [1.1.1] - 2026-12-18

### Añadido y Cambiado
- **Sincronización del Runner (`@sinfallas/mcp-qa-11x@3.23.2`):** Fijado `core/qa-11x-ci-runner.sh` a `@sinfallas/mcp-qa-11x@3.23.2` junto con el endurecimiento de Ola 5.5.
- **Estabilización Ola 5.5 (`v1.2.1`, `C-02`, `H-06`, `M-06`, `M-07`, `L-02`):**
  - Añadida propagación Producer-First de sidecars `.cosign.bundle` (`core/_cosign_bundle.py`, `--cosign-bundle`, `--hub-ingest-script`, `@sinfallas/mcp-qa-11x@3.23.1` fijado) (`C-02`), alineada redacción SARIF `SEC-06`/`SEC-PATH-01`/`I4`/64-hex (`core/_sec06_redactor.py`) (`H-06`) y alineado el esquema `mutation-summary` eliminando `"skipped"` (`M-06`).
  - Añadida salida `--json` (`QA_OUTPUT_JSON=1`) compacta libre de ANSI a `core/qa-11x-ci-runner.sh` (`L-02`), actualizado `architecture/qa-11x-ci-adapters.calm.json` a `QA-11X v3.23` y actualizada la matriz de specs (`85/85` Pytest `99.77%`, `13/13` BATS `97.80%` kcov, `qa-lab` `0.06s`, Graphify AST `1,005` nodos / `0` violaciones).
- **Mandato #5 — Economía Estricta de Tokens para Agentes IA (`QA-AI-TOKEN-ECON-01`, `core/validate_adapters.py`, `tests/lab/verify_lab.py`):**
  - Migrada la salida JSON stdout de `validate_adapters.py` (`--format json` / `--json`) a JSON compacto minificado libre de ANSI (`PASS <= 2 KB`) con truncamiento acotado de `findings` (`--limit` por defecto `20`, opt-in `--full`, `truncated: true`, `remaining: N`, `FAIL <= 8 KB`).
  - Añadidas aserciones offline `QA-AI-TOKEN-ECON-01` (`PASS <= 2 KB`, `FAIL` masivo `<= 8 KB`, `0` ANSI, `llms.txt <= 4 KB`, `AGENTS.md <= 8 KB`) en `tests/lab/verify_lab.py`.

## [1.1.0] - 2026-12-16

### Añadido
- **Emisión Aditiva de Resumen de Mutación Consumer-First (`I1`, Paso 20B):**
  - Extendido `schemas/ci-gate-result.v1.schema.json` (`schema_version: "1.0.0"`) con las propiedades estrictamente opcionales `mutation_msi_pct` (`number | null`, `0..100`) y `mutation_mode` (`"full" | "incremental" | null`).
  - Añadidos `MutationSummary` y `parse_mutation_summary()` en stdlib puro Python 3.15 (`core/_coverage_reports.py`, con flag `--mutation-summary` en `core/sarif_to_ci.py` y autodescubrimiento de `.agents/.cache/mutation_summary.json` según `I8` en `core/qa-11x-ci-runner.sh`), emitiendo `mutation_msi_pct` y `mutation_mode` SOLO cuando están presentes y son válidos (preservando `100%` de paridad `v1.0.0` cuando están ausentes u omitidos).
  - Verificada la ingesta multi-SARIF transparente de los reportes cero-snippet de la Ola 5 `squawk-migrations.sarif` y `opengrep.sarif` junto a `qa-11x-audit.sarif`.
  - Rotados los digests fijados de `sinfallas/base-python-uv:3.15` en todos los adaptadores, plantillas, runner y fixtures a `@sha256:b7b2fe03...` (`squawk`/`cosign`/`zizmor`), versión actualizada a `1.1.0` y certificada (`55/55` Pytest `99.64%` ramas, `8/8` BATS `97.22%` kcov, `3/3` lab proveedores, `tests/lab/verify_lab.py` `0.03s` Zero-Footprint).

## [1.0.0] - 2026-12-15

### Añadido
- Esquemas JSON Draft 2020-12 congelados bajo `schemas/`: `ci-gate-result.v1.schema.json` (`1.0.0`), `gitlab-sast.v15.schema.json` (`15.0.7`), `gitlab-codequality.v1.schema.json` y `bitbucket-code-insights.v1.schema.json`.
- Validador JSON Schema offline en stdlib puro Python 3.15 y suite de congelación `v1.0.0` (`tests/test_v100_contract_freeze.unit.py`) verificando retrocompatibilidad de reportes nativos, puente solo-lectura sin snippets (`SEC-06`) hacia `qa-11x-hub` y `qa-11x-compliance-bundle`, rechazo fail-closed de mutaciones con ruptura y política Solo-Verificación en las `4` plantillas de plataforma.

### Cambiado
- Graduado el Hito 3 (`v1.0.0`) en `pyproject.toml`, `core/_version.py` (`ADAPTERS_VERSION = "1.0.0"`), `architecture/qa-11x-ci-adapters.calm.json` y finalizadas las guías de verificación de GitLab CI/CD Component Catalog y Forgejo/Gitea en `docs/consumption.{md,es.md}` (`54/54` Pytest `99.74%` cob., `7/7` BATS `97.17%` `kcov`, `make qa-lab` Zero-Footprint).

## [0.3.0] - 2026-12-14

### Añadido
- **Distribución del Runner con Cero Imágenes OCI Nuevas (Hito 1 · `v0.2.0`):**
  - Actualizado `azure-pipelines/qa-11x-gate.yml` con `checkout: qa11xAdapters` explícito (`fetchDepth: 1`, `persistCredentials: false`, `path: _qa11x_adapters`), publicación nativa de SARIF en `CodeAnalysisLogs`, parámetro `pool` configurable (eliminando `ubuntu-latest` flotante) y `PublishTestResults@2` / `PublishCodeCoverageResults@2`.
  - Actualizados `templates/qa-11x-gate/template.yml` y `bitbucket/qa-11x-gate.yml` para resolver `core/qa-11x-ci-runner.sh` vía `runner_path` vendored (+ `runner_sha256` 64-hex opcional) o `git checkout --detach` fijado por SHA-40 (fail-closed) dentro de `sinfallas/base-bash-qa@sha256:...`, más `artifacts: reports:` en GitLab (`coverage_report` Cobertura + `junit`).
  - Preservada la distribución de Forgejo/Gitea mediante `${{ github.action_path }}/../../core/qa-11x-ci-runner.sh` añadiendo entradas `offline` y `emit-annotations`.
- **Núcleo de Verificación Endurecido y `ci_gate_result.json` `1.0.0` (Hitos 1–2 · `v0.2.0–v0.3.0`):**
  - Endurecido `core/qa-11x-ci-runner.sh` (`100755` `QA-GIT-MODE-01`): validación estricta `@sha256:<64-hex>` en runtime para imágenes Docker, paquete por defecto `@sinfallas/mcp-qa-11x@3.20.1` con modo estricto `QA_OFFLINE=1` (`0` llamadas online `pnpm dlx`), ejecución de suites objetivo emitidas por `select_tests_by_blast_radius.py` y serialización de `.agents/artifacts/ci_gate_result.json` (`schema_version: "1.0.0"`) mediante Python 3.15 stdlib `json.dumps` (cero `printf` JSON crudo).
  - Modularizado `core/sarif_to_ci.py` (`core/_version.py`, `core/_sarif_security.py`, `core/_sarif_parser.py`, `core/_coverage_reports.py`, `core/_sarif_renderers.py`; stdlib puro Python 3.15, `dependencies = []`, Radon CC y MI Grado A, `mypy --strict`) implementando la precedencia unificada SARIF `R6` de 4 niveles (`INFO -> LOW`, flotantes finitos protegidos, ignorar `status: "rejected"`), preservación de `partialFingerprints`, `ADAPTERS_VERSION` dinámica (eliminando `"0.1.0"`), fusión multi-SARIF con deduplicación + filtrado OpenVEX `not_affected`, bloqueo `SEC-06` de snippets, verificación solo-lectura `R1` de `pr_verdict_attestation.json` (`manifest_sha256: string | null`) + respaldo SHA-256, anotaciones nativas escapadas (`::error`/`::warning`, `##vso[task.logissue]`) y parsers Cobertura/LCOV/JUnit con defensa anti-XXE.
  - Extendido `core/validate_adapters.py` (`core/_yaml_flow.py`, `core/_adapter_rules.py`, `core/_docker_rules.py`, `core/_fleet_parity.py`) con reglas estáticas inspiradas en `zizmor` (`SEC-CI-ACTION-REF`, `SEC-CI-PR-TARGET-01`, `SEC-CI-ARTIPACKED-01`, `QA-CI-ESCAPE-01`, `QA-DOCKER-LOOP-01`), detección de claves duplicadas en flow mappings YAML en línea y auditoría offline de paridad de digests contra `fleet.lock.json` (`schema_version: "1.0"`).
- **Laboratorio Embebido Offline, Compuerta de Mutación y Gobernanza Enterprise:**
  - Construido el laboratorio embebido offline bajo `tests/lab/{fixtures/{virgin,nominal,degraded},mutants,verify_lab.py,verify_providers.bats}` conectado vía `make qa-lab` (`< 60s`, `--network none`, Zero-Footprint).
  - Añadido `make qa-mutation` offline (`mutmut >= 80%` MSI sobre `core/`) y compuertas estrictas Radon CC/MI Grado A en `Makefile`.
  - Redactada especificación EARS `APPROVED` ([`docs/specs/features/v020-runner-and-provider-docs.spec.md`](docs/specs/features/v020-runner-and-provider-docs.spec.md)), actualizado `.qa-11x.json` a `tier: "enterprise"` (enum `enabled` + `ROADMAP.md: "enabled"`), publicado el modelo FINOS CALM `1.2` ([`architecture/qa-11x-ci-adapters.calm.json`](architecture/qa-11x-ci-adapters.calm.json)), añadidos [`SECURITY.es.md`](SECURITY.es.md) y guías bilingües de consumo por plataforma ([`docs/consumption.md`](docs/consumption.md) / [`docs/consumption.es.md`](docs/consumption.es.md)), corregidos `4` enlaces obsoletos `sinfallas/qa-11x-*` → `tecno-consultores/*` y sincronizado el bloque unificado de `10` repositorios del ecosistema.
  - Graduados los Hitos 1 (`v0.2.0`) y 2 (`v0.3.0`) fuera de `ROADMAP.{md,es.md}` (Patrón A).
- Documentos bilingües de gobernanza comunitaria ([`CONTRIBUTING.md`](CONTRIBUTING.md) / [`CONTRIBUTING.es.md`](CONTRIBUTING.es.md) y [`CODE_OF_CONDUCT.md`](CODE_OF_CONDUCT.md) / [`CODE_OF_CONDUCT.es.md`](CODE_OF_CONDUCT.es.md)).
- Hoja de ruta viva bilingüe ([`ROADMAP.md`](ROADMAP.md) / [`ROADMAP.es.md`](ROADMAP.es.md)) con seguimiento del Hito 3 (`v1.0.0`).

## [0.1.0] - 2026-12-13

### Añadido
- **Núcleo Compartido Solo-Verificación (`core/`):**
  - `core/qa-11x-ci-runner.sh` (`100755`, Bash estricto `set -euo pipefail`, `LC_ALL=C`): autodetección de proveedor (`gitlab`, `azure`, `bitbucket`, `forgejo`, `github`, `local`), cálculo seguro de diff Git por proveedor, ejecución proporcional por radio de explosión AST (`docs-only`, `pr-targeted`, `nightly-full`, `full-regression`), `trap write_gate_verdict EXIT` (`PASS` / `FAIL` / `SKIPPED` sin enmascarar errores, diferenciando `exit 20`) y emisión estructurada de veredicto (`.agents/artifacts/ci_gate_result.json`, `PR_VERDICT.md`, `pr_verdict_attestation.json`).
  - `core/sarif_to_ci.py` (Python 3.15 stdlib puro, `CC <= 5`, `mypy --strict`): validador estricto SARIF v2.1.0 (`SEC-PATH-01`, rechazo de JSON con claves duplicadas, manejo de supresiones) y conversor determinista a GitLab SAST v15 (`gl-sast-report.json`), GitLab Code Quality (`gl-code-quality-report.json`), Bitbucket Code Insights (`bb-code-insights.json`, acotado a 1000 anotaciones) y resúmenes Markdown.
  - `core/validate_adapters.py` (Python 3.15 stdlib puro, `CC <= 5`, `mypy --strict`): auditor estático de plantillas CI que exige cero claves YAML duplicadas, timeouts explícitos, imágenes Docker fijadas por `@sha256:`, uso exclusivo de `pnpm` (prohibiendo `npm`/`npx`), protección anti-inyección (`SEC-CI-INJECT-01`) y política estricta Solo-Pruebas (bloqueando despliegues, push, publish y permisos de escritura).
- **Adaptadores Declarativos Delgados por Plataforma:**
  - Componente GitLab CI/CD (`templates/qa-11x-gate/template.yml`) con contrato `spec: inputs:` y publicación nativa de reportes SAST y Code Quality.
  - Plantilla Azure DevOps Pipelines (`azure-pipelines/qa-11x-gate.yml`) con `parameters:` tipados, `timeoutInMinutes` y publicación de artefactos.
  - Paso reutilizable Bitbucket Pipelines (`bitbucket/qa-11x-gate.yml`) con `max-time: 30` y exportación de Bitbucket Code Insights.
  - Acción compuesta Forgejo / Gitea (`forgejo/qa-11x-gate/action.yml`) con paridad 1:1 de inputs/outputs respecto a `qa-11x-pr-check`.
- **Infraestructura Estándar QA-11X y Suites de Pruebas:**
  - `docker-compose.qa.yml` efímero no-root Rule Zero (`qa-python`, `qa-bash`, `qa-actionlint`), `Makefile`, `pyproject.toml`, `lefthook.yml`, `.github/workflows/ci.yml`, `.qa-11x.json` (v3, `standard`) y `AGENTS.md`.
  - Suites unitarias trimodales Python (`tests/test_sarif_to_ci.unit.py`, `tests/test_validate_adapters.unit.py`) con umbral `>= 95%` en líneas y ramas.
  - Suite BATS multi-proveedor + `kcov` rootless (`tests/bats/test_ci_adapters.bats`) simulando GitLab, Azure, Bitbucket y Forgejo contra repositorios Git reales temporales con cobertura `>= 95%` y verificación `QA-GIT-MODE-01`.
  - Documentación bilingüe (`README.{md,es.md}`, `CHANGELOG.{md,es.md}`, `TESTING.{md,es.md}`) y `SECURITY.md`.
