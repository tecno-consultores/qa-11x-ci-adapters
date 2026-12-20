<!-- SPDX-License-Identifier: MIT -->
<!-- Copyright (C) 2026 Jesus Palencia <sinfallas@gmail.com> (Creado en Tecno Consultores) -->

# `qa-11x-ci-adapters`

> **Idioma / Language:** [English](README.md) | **Español** · 📚 **[Documentación Completa (`docs-11x`)](https://docs-11x.tecnoconsultores.net/es/qa-11x/repos/qa-11x-ci-adapters/)**

[![Licencia: MIT](https://img.shields.io/badge/License-MIT-46b074.svg)](LICENSE)
[![Tier: Enterprise](https://img.shields.io/badge/QA--11X-Enterprise-22d3ee.svg)](.qa-11x.json)
[![Solo Verificación CI](https://img.shields.io/badge/Alcance-Solo_Verificacion_CI-22d3ee.svg)](#política-estricta-solo-pruebas)
[![Rule Zero Docker](https://img.shields.io/badge/Ejecucion-Rule_Zero_Docker-0ea5e9.svg)](#rule-zero-e-imágenes-endurecidas)
[![Ecosistema QA-11X](https://img.shields.io/badge/Ecosistema-QA--11X-46b074.svg)](https://github.com/tecno-consultores/qa-11x-ecosystem)

**Adaptadores CI/CD de solo verificación que llevan la compuerta proporcional AST de [QA-11X](https://github.com/tecno-consultores/qa-11x) a GitLab CI/CD Components, Azure DevOps Pipelines, Bitbucket Pipelines y Forgejo/Gitea Actions autohospedados — con cero imágenes OCI nuevas.**

`qa-11x-ci-adapters` replica la semántica proporcional exacta de `.github/actions/qa-11x-pr-check` (`docs-only` / `pr-targeted` / `nightly-full` / `full-regression`) mediante un **único núcleo compartido** (`core/qa-11x-ci-runner.sh`, `core/sarif_to_ci.py`, `core/validate_adapters.py`) y plantillas declarativas delgadas por plataforma.

---

## Política Estricta Solo-Pruebas

- **Solo Pruebas y Auditorías — Cero Despliegues:** Cada adaptador ejecuta exclusivamente cargas de verificación y solo lectura (linting, verificación de tipos, ejecución selectiva de pruebas por radio de explosión AST, auditoría unificada SARIF `R6` de 4 niveles + OpenVEX, validación FINOS CALM, resúmenes Cobertura/LCOV/JUnit y atestación `R1` de solo lectura). **Sin pasos de despliegue (`deploy`), sin publicación de paquetes (`publish`), sin `git push` automatizado y sin bots con permisos de escritura.**
- **Soberanía Local (`QA-GIT-GATE-01`):** Las liberaciones, rotaciones de digests y despliegues permanecen siempre en local bajo aprobación explícita del operador humano.

---

## Rule Zero e Imágenes Endurecidas

- Ejecuta todas las compuertas QA dentro de contenedores Docker efímeros no-root fijados por `@sha256:<64-hex>` (`sinfallas/base-python-uv:3.15`, `sinfallas/base-node-ionic:26`, `sinfallas/base-bash-qa`, `sinfallas/remote-graphify`) validados en runtime y auditados offline contra `fleet.lock.json` (`schema_version: "1.0"`), serializados `1` contenedor a la vez (`QA_MAX_CONCURRENT_CONTAINERS=1`, `--rm --restart=no --cap-drop=ALL --security-opt=no-new-privileges:true`, cero `/var/run/docker.sock`).
- Usa `pnpm` / `pnpm dlx` (`@sinfallas/mcp-qa-11x@3.24.0`) exclusivamente dentro de `sinfallas/base-node-ionic:26`, con modo estricto `QA_OFFLINE=1` (`0` llamadas online).
- Aplica auditorías estáticas CI inspiradas en `zizmor` (`SEC-CI-ACTION-REF`, `SEC-CI-PR-TARGET-01`, `SEC-CI-ARTIPACKED-01`, `SEC-CI-INJECT-01`, `QA-CI-ESCAPE-01`, `QA-DOCKER-LOOP-01`, claves YAML duplicadas en bloques y flow mappings en línea).

---

## Plataformas CI Soportadas

| Plataforma | Ruta del Adaptador | Distribución y Salida Nativa de Seguridad / Calidad |
| :--- | :--- | :--- |
| **GitLab CI/CD Components** | `templates/qa-11x-gate/template.yml` | Mirror obligatorio en GitLab + `runner_sha256` vendored / checkout SHA-40 · `gl-sast-report.json` (SAST v15), `gl-code-quality-report.json`, `junit`, `coverage_report` Cobertura, `ci_gate_result.json` `1.0.0` |
| **Azure DevOps Pipelines** | `azure-pipelines/qa-11x-gate.yml` | GitHub directo (`type: github`) + `checkout: qa11xAdapters` · SARIF `CodeAnalysisLogs`, `##vso[task.logissue]`, `PublishTestResults@2`, `PublishCodeCoverageResults@2`, `PR_VERDICT.md` |
| **Bitbucket Pipelines** | `bitbucket/qa-11x-gate.yml` | Bloque reutilizable + `QA_RUNNER_SHA256` vendored / checkout SHA-40 en `base-bash-qa` · `bb-code-insights.json` (tope 1000), `ci_gate_result.json` `1.0.0`, `PR_VERDICT.md` |
| **Forgejo / Gitea Actions** | `forgejo/qa-11x-gate/action.yml` | GitHub directo / mirror vía `github.action_path` · Anotaciones escapadas `::error`/`::warning`, SARIF v2.1.0, Job Summary (`PR_VERDICT.md`), `ci_gate_result.json` `1.0.0` |

Consulta la **[Guía de Consumo y Mirroring por Plataforma CI](docs/consumption.es.md)** para configuraciones completas listas para producción, instrucciones de mirror en GitLab, consumo directo `type: github` en Azure DevOps y parámetros `QA_OFFLINE=1`.

---

## Arquitectura: Un Núcleo, Adaptadores Delgados

Modelada formalmente en FINOS CALM `1.2` ([`architecture/qa-11x-ci-adapters.calm.json`](architecture/qa-11x-ci-adapters.calm.json)):

```text
GitLab CI Component  ─┐
Azure Pipelines YML  ─┼──► core/qa-11x-ci-runner.sh (100755 Bash, Rule Zero, guardia @sha256)
Bitbucket Pipelines  ─┤       ├── Autodetección de proveedor y diff Git seguro (SEC-PATH-01)
Forgejo/Gitea Action ─┘       ├── Plan AST y ejecución selectiva de suites
                              ├── Compuertas Docker efímeras no-root (QA_OFFLINE=1)
                              ├── core/sarif_to_ci.py (SARIF R6, Multi-SARIF + OpenVEX, SHA-256 R1,
                              │   anotaciones ::error / ##vso, Cobertura/LCOV/JUnit, ci_gate_result 1.0.0)
                              └── core/validate_adapters.py (reglas zizmor, YAML flow-map, paridad fleet.lock)
```

---

## Verificación Local (100% Docker Efímero, Sin Cuenta en la Nube)

Todos los adaptadores, motores SARIF/OpenVEX/cobertura/atestación, reglas `zizmor` y simulaciones multi-proveedor (`GITLAB_CI`, `TF_BUILD`, `BITBUCKET_BUILD_NUMBER`, `FORGEJO_ACTIONS`, `GITHUB_ACTIONS`) se verifican localmente offline dentro de Docker no-root:

```bash
make qa-lint      # ruff (CC<=5), mypy --strict, bandit, radon CC/MI Grado A, validate_adapters + paridad fleet.lock, shellcheck, shfmt, actionlint
make qa-unit      # pytest (>=95% cobertura en líneas y ramas) sobre core/ stdlib puro
make qa-bats      # BATS + kcov rootless (>=95% cobertura) en todos los proveedores simulados
make qa-lab       # Laboratorio embebido offline (trimodal + mutantes R1/R6/zizmor, <60s, Zero-Footprint)
make qa-mutation  # Compuerta offline de mutación mutmut (>=80% MSI sobre core/)
make qa-all       # Suite completa Rule Zero serializada
```

Consulta [`TESTING.es.md`](TESTING.es.md), [`docs/consumption.es.md`](docs/consumption.es.md), [`ROADMAP.es.md`](ROADMAP.es.md), [`CHANGELOG.es.md`](CHANGELOG.es.md) y [`SECURITY.es.md`](SECURITY.es.md).

---

## Ecosistema (`10` Repositorios Oficiales QA-11X)

- **[`tecno-consultores/qa-11x-ecosystem`](https://github.com/tecno-consultores/qa-11x-ecosystem)** — Plano de control global, hoja de ruta acíclica por olas, registro de contratos (`R1–R6`) y specs EARS cross-repo.
- **[`tecno-consultores/qa-11x`](https://github.com/tecno-consultores/qa-11x)** — Blueprints núcleo Standard QA-11X (`15` stacks), `13` skills modulares, `20` herramientas MCP canónicas y `@sinfallas/mcp-qa-11x`.
- **[`tecno-consultores/qa-11x-website`](https://github.com/tecno-consultores/qa-11x-website)** — Portal oficial bilingüe para usuarios finales (`https://qa-11x.tecnoconsultores.net/`).
- **[`tecno-consultores/qa-11x-lab`](https://github.com/tecno-consultores/qa-11x-lab)** — Banco de pruebas Ground-Truth multi-stack, corredor A/B opt-in y E2E encadenado (`E2E-01`/`E2E-02`).
- **[`tecno-consultores/qa-11x-fleet-sync`](https://github.com/tecno-consultores/qa-11x-fleet-sync)** — Verificador local de digests OCI, certificador de contratos runtime, rotador atómico `@sha256:` y exportador `dist/fleet.lock.json`.
- **[`tecno-consultores/qa-11x-ci-adapters`](https://github.com/tecno-consultores/qa-11x-ci-adapters)** — Adaptadores CI/CD Solo-Verificación para GitLab, Azure DevOps, Bitbucket y Forgejo/Gitea *(este repositorio)*.
- **[`tecno-consultores/qa-11x-compliance-bundle`](https://github.com/tecno-consultores/qa-11x-compliance-bundle)** — Empaquetador determinista sin código fuente NIST OSCAL 1.1.3, matriz de trazabilidad y procedencia in-toto/SLSA.
- **[`tecno-consultores/qa-11x-hub`](https://github.com/tecno-consultores/qa-11x-hub)** — Portal autohospedado multi-tenant FastAPI + PG17 RLS + WORM + KeyDB + Vue 3 de gobernanza y atestación.
- **[`tecno-consultores/qa-11x-ui`](https://github.com/tecno-consultores/qa-11x-ui)** — MCP App `SEP-1865` de solo lectura en archivo único (`< 2 MiB`, `1` herramienta visible al modelo).
- **[`tecno-consultores/qa-11x-bench`](https://github.com/tecno-consultores/qa-11x-bench)** — Validador estadístico offline a `$0` (`pass^k`, IC bootstrap) y generador de leaderboard.

---

## Contribución y Comunidad

- Lee [`CONTRIBUTING.es.md`](CONTRIBUTING.es.md) antes de proponer cambios o ejecutar validaciones locales.
- Todas las personas participantes deben cumplir [`CODE_OF_CONDUCT.es.md`](CODE_OF_CONDUCT.es.md) y reportar vulnerabilidades de forma privada mediante [`SECURITY.es.md`](SECURITY.es.md).

---

## Licencia

Licencia MIT — Copyright (C) 2026 [Jesus Palencia](https://github.com/sinfallas) (Creado en [Tecno Consultores](https://www.tecnoconsultores.net/)). Ver [`LICENSE`](LICENSE) para más detalles.
