<!-- SPDX-License-Identifier: MIT -->
<!-- Copyright (C) 2026 Jesus Palencia <sinfallas@gmail.com> (Creado en Tecno Consultores) -->

# Hoja de Ruta Viva (`ROADMAP`) — `qa-11x-ci-adapters`

> **Idioma / Language:** [English (Canonical)](ROADMAP.md) | **Español**

**Proyecto:** `qa-11x-ci-adapters` (`tecno-consultores/qa-11x-ci-adapters`)  
**Política:** Adaptadores CI/CD estrictamente **Solo-Verificación (`Verification-Only`)** (cero despliegues, cero `git push`, cero publicación de paquetes y cero bots con escritura) respaldados por un único núcleo DRY en Docker Rule Zero (`core/`).

> **POLÍTICA DE LIVING ROADMAP (Patrón A):**
> 1. Este archivo registra **únicamente hitos activos (`🚧 En Progreso`) y planificados (`⏳ Pendiente`)** para mantener el contexto limpio y sin inflación histórica de tokens.
> 2. Cuando un hito alcanza el `100%`, sus entregables visibles se resumen en `## [Unreleased]` dentro de [`CHANGELOG.md`](CHANGELOG.md) y [`CHANGELOG.es.md`](CHANGELOG.es.md), y el hito se gradúa fuera de `ROADMAP.{md,es.md}`.
> 3. **Historial Entregado (`v0.1.0`):** Conservado permanentemente en [`CHANGELOG.es.md`](CHANGELOG.es.md) y el historial Git.

---

## Hitos Activos y Planificados

| Hito | Versión Objetivo | Nombre | Estado | Avance |
| :--- | :---: | :--- | :---: | :---: |
| **M1** | `v0.2.0` | Reportes Nativos de Cobertura/Pruebas y Paridad de Atestación | ⏳ Pendiente | 0% |
| **M2** | `v0.3.0` | Adaptadores Adicionales Autohospedados y Empresariales | ⏳ Pendiente | 0% |
| **M3** | `v0.4.0` | Fusión Multi-SARIF, Ingesta OpenVEX/SBOM y Compuerta de Mutación | ⏳ Pendiente | 0% |
| **M4** | `v0.5.0` | Validación Offline de Esquemas y Banco Smoke Políglota (`qa-11x-lab`) | ⏳ Pendiente | 0% |
| **M5** | `v1.0.0` | Contrato Estable v1, Puente `qa-11x-hub` y Listo para Catálogos | ⏳ Pendiente | 0% |

---

## Detalle de los Hitos

### M1 (`v0.2.0`) — Reportes Nativos de Cobertura/Pruebas y Paridad de Atestación
- [ ] Extender `core/qa-11x-ci-runner.sh` y `core/sarif_to_ci.py` para consolidar métricas de cobertura Cobertura XML / LCOV / JUnit dentro de `PR_VERDICT.md` y `ci_gate_result.json`.
- [ ] Conectar publicación nativa de solo lectura de pruebas/cobertura en `templates/qa-11x-gate/template.yml` (`artifacts: reports: coverage_report:` + `junit:`) y `azure-pipelines/qa-11x-gate.yml` (`PublishTestResults@2`, `PublishCodeCoverageResults@2`).
- [ ] Incorporar generación y verificación offline de atestación SHA-256 (`pr_verdict_attestation.json`) directamente en `core/` cuando no existan scripts locales del workspace.
- [ ] Añadir pruebas unitarias trimodales y BATS manteniendo `>= 95%` de cobertura en líneas/ramas Python y `>= 95%` en `kcov` rootless Bash.

### M2 (`v0.3.0`) — Adaptadores Adicionales Autohospedados y Empresariales
- [ ] Incorporar adaptadores declarativos delgados Solo-Verificación reutilizando `core/qa-11x-ci-runner.sh` (cero lógica duplicada):
  - Jenkins Shared Library / stage declarativo (`jenkins/qa-11x-gate.groovy`)
  - Job reutilizable CircleCI (`circleci/qa-11x-gate.yml`)
  - Paso Woodpecker CI (`woodpecker/qa-11x-gate.yml`)
  - Pipeline de verificación Buildkite (`buildkite/qa-11x-gate.yml`)
- [ ] Añadir autodetección de proveedor y resolución segura de diff Git en `core/qa-11x-ci-runner.sh` para `JENKINS_URL`, `CIRCLECI`, `CI_PIPELINE_EVENT` (Woodpecker) y `BUILDKITE`.
- [ ] Extender `core/validate_adapters.py` y `tests/bats/test_ci_adapters.bats` para auditar y simular offline todos los nuevos proveedores.

### M3 (`v0.4.0`) — Fusión Multi-SARIF, Ingesta OpenVEX/SBOM y Compuerta de Mutación
- [ ] Soportar fusión determinista de múltiples archivos SARIF v2.1.0 (auditoría estática QA-11X + Trivy + Semgrep) en `core/sarif_to_ci.py` con deduplicación por huella SHA-256 y filtrado OpenVEX (`.openvex.json`, `not_affected`).
- [ ] Añadir gancho de verificación CycloneDX SBOM (solo lectura) en `core/qa-11x-ci-runner.sh` para ejecuciones en tier `enterprise`.
- [ ] Incorporar target de pruebas de mutación Python (`make qa-mutation`, `mutmut`, `MSI >= 80%`) sobre `core/` dentro de `qa-python`.
- [ ] Añadir verificación de contrato asegurando que todos los digests `@sha256:` coincidan con los manifiestos de `qa-11x-fleet-sync`.

### M4 (`v0.5.0`) — Validación Offline de Esquemas y Banco Smoke Políglota (`qa-11x-lab`)
- [ ] Incluir validadores offline de esquemas JSON (stdlib puro) para GitLab SAST v15, GitLab Code Quality y Bitbucket Code Insights en `tests/` para garantizar conformidad estricta.
- [ ] Crear suite smoke en contenedores que valide `core/qa-11x-ci-runner.sh` contra repositorios políglotas de referencia alineados con `qa-11x-lab` (Python, Node solo-`pnpm`, Bash, Go, Rust) bajo `QA_MAX_CONCURRENT_CONTAINERS=1`.
- [ ] Integrar reglas `QA-CI-ESCAPE-01` (detección de `$$`) y `QA-DOCKER-LOOP-01` (`restart: "no"` y límites de recursos) dentro de `core/validate_adapters.py`.

### M5 (`v1.0.0`) — Contrato Estable v1, Puente `qa-11x-hub` y Listo para Catálogos
- [ ] Congelar el contrato versionado `ci_gate_result.json` (`schema_version: "1.0"`) y las interfaces CLI/env de todos los adaptadores con pruebas de retrocompatibilidad.
- [ ] Añadir exportación de atestación de solo lectura compatible con la ingesta multi-repo del portal de gobernanza `sinfallas/qa-11x-hub`.
- [ ] Completar metadatos de publicación para GitLab CI/CD Component Catalog y guías verificadas para Forgejo/Gitea Actions manteniendo soberanía local manual de liberaciones (`QA-GIT-GATE-01`).
