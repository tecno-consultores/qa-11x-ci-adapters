<!-- SPDX-License-Identifier: MIT -->
<!-- Copyright (C) 2026 Jesus Palencia <sinfallas@gmail.com> (Creado en Tecno Consultores) -->

# Registro de Cambios (Changelog)

> **Idioma / Language:** [English](CHANGELOG.md) | **Español**

Todos los cambios notables en `qa-11x-ci-adapters` se documentan en este archivo.

El formato sigue [Keep a Changelog](https://keepachangelog.com/es-ES/1.1.0/) y el proyecto adhiere a [Versionado Semántico](https://semver.org/lang/es/).

## [Unreleased]

### Añadido
- Documentos bilingües de gobernanza comunitaria ([`CONTRIBUTING.md`](CONTRIBUTING.md) / [`CONTRIBUTING.es.md`](CONTRIBUTING.es.md) y [`CODE_OF_CONDUCT.md`](CODE_OF_CONDUCT.md) / [`CODE_OF_CONDUCT.es.md`](CODE_OF_CONDUCT.es.md)).
- Hoja de ruta viva bilingüe ([`ROADMAP.md`](ROADMAP.md) / [`ROADMAP.es.md`](ROADMAP.es.md)) con los hitos planificados Solo-Verificación (`v0.2.0` a `v1.0.0`).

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
