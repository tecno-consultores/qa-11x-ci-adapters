<!-- SPDX-License-Identifier: MIT -->
<!-- Copyright (C) 2026 Jesus Palencia <sinfallas@gmail.com> (Creado en Tecno Consultores) -->

# `qa-11x-ci-adapters`

> **Idioma / Language:** [English](README.md) | **Español**

[![License: MIT](https://img.shields.io/badge/License-MIT-46b074.svg)](LICENSE)
[![Solo Verificación CI](https://img.shields.io/badge/Alcance-Solo_Verificacion_CI-22d3ee.svg)](#política-estricta-solo-pruebas)
[![Rule Zero Docker](https://img.shields.io/badge/Ejecucion-Rule_Zero_Docker-0ea5e9.svg)](#rule-zero-e-imágenes-endurecidas)
[![Ecosistema QA-11X](https://img.shields.io/badge/Ecosistema-QA--11X-46b074.svg)](https://github.com/tecno-consultores/qa-11x)

**Adaptadores CI/CD de solo verificación que llevan la compuerta proporcional AST de [QA-11X](https://github.com/tecno-consultores/qa-11x) a GitLab CI/CD Components, Azure DevOps Pipelines, Bitbucket Pipelines y Forgejo/Gitea Actions autohospedados.**

`qa-11x-ci-adapters` replica la semántica proporcional exacta de `.github/actions/qa-11x-pr-check` (`docs-only` / `pr-targeted` / `nightly-full` / `full-regression`) mediante un **único núcleo compartido** (`core/qa-11x-ci-runner.sh` + `core/sarif_to_ci.py` + `core/validate_adapters.py`) y plantillas declarativas delgadas por plataforma — eliminando la deriva por copiar y pegar entre proveedores.

---

## Política Estricta Solo-Pruebas

- **Solo Pruebas y Auditorías — Cero Despliegues:** Cada adaptador en este repositorio ejecuta exclusivamente cargas de verificación y solo lectura (linting, verificación de tipos, pruebas unitarias/integración, selección por radio de explosión AST, auditoría de seguridad SARIF, validación FINOS CALM y atestación de veredicto PR). **Sin pasos de despliegue (`deploy`), sin publicación de paquetes (`publish`), sin `git push` automatizado y sin bots con permisos de escritura.**
- **Soberanía Local (`QA-GIT-GATE-01`):** Las liberaciones, rotaciones de digests y despliegues permanecen siempre en local bajo aprobación explícita del operador.

---

## Rule Zero e Imágenes Endurecidas

- Ejecuta todas las compuertas QA dentro de contenedores Docker efímeros no-root fijados por `@sha256:` (`sinfallas/base-python-uv:3.15`, `sinfallas/base-node-ionic:26`, `sinfallas/base-bash-qa`, `sinfallas/remote-graphify`) serializados `1` contenedor a la vez (`QA_MAX_CONCURRENT_CONTAINERS=1`, `--rm --restart=no --cap-drop=ALL --security-opt=no-new-privileges:true`).
- Usa `pnpm` / `pnpm dlx` exclusivamente dentro de `sinfallas/base-node-ionic:26` (donde `npm` está bloqueado arquitectónicamente y `npx` fue eliminado).
- Aplica invariantes de endurecimiento CI: `persist-credentials: false` / tokens de solo lectura, `timeout` explícito en cada job, cero inyección de plantillas (`SEC-CI-INJECT-01`) y referencias fijadas por SHA.

---

## Plataformas CI Soportadas

| Plataforma | Ruta del Adaptador | Salida Nativa de Seguridad / Calidad |
| :--- | :--- | :--- |
| **GitLab CI/CD Components** | `templates/qa-11x-gate/template.yml` | `gl-sast-report.json` (SAST v15) + `gl-code-quality-report.json` + `PR_VERDICT.md` |
| **Azure DevOps Pipelines** | `azure-pipelines/qa-11x-gate.yml` | Artefacto SARIF v2.1.0 + `ci_gate_result.json` + `PR_VERDICT.md` |
| **Bitbucket Pipelines** | `bitbucket/qa-11x-gate.yml` | Bitbucket Code Insights JSON (`bb-code-insights.json`, tope 1000 anotaciones) + `PR_VERDICT.md` |
| **Forgejo / Gitea Actions** | `forgejo/qa-11x-gate/action.yml` | SARIF v2.1.0 + Job Summary (`PR_VERDICT.md`) + `pr_verdict_attestation.json` |

---

## Arquitectura: Un Núcleo, Adaptadores Delgados

```text
GitLab CI Component  ─┐
Azure Pipelines YML  ─┼──► core/qa-11x-ci-runner.sh (Bash estricto, Rule Zero)
Bitbucket Pipelines  ─┤       ├── Autodetección de proveedor y diff Git seguro (SEC-PATH-01)
Forgejo/Gitea Action ─┘       ├── Plan de radio de explosión AST (docs-only | pr-targeted | full)
                              ├── Compuertas Docker efímeras no-root (pnpm / Python / CALM)
                              ├── PR_VERDICT.md + ci_gate_result.json + pr_verdict_attestation.json
                              └── core/sarif_to_ci.py (SARIF v2.1.0 → GitLab / Bitbucket / Markdown)
```

---

## Ejemplos de Uso

### GitLab CI/CD Component
```yaml
include:
  - component: gitlab.com/your-org/qa-11x-ci-adapters/qa-11x-gate@0.1.0
    inputs:
      tier: auto
      lang: auto
      base_ref: main
```

### Azure DevOps Pipelines
```yaml
resources:
  repositories:
    - repository: qa11xAdapters
      type: git
      name: qa-11x-ci-adapters
      ref: refs/tags/v0.1.0

stages:
  - template: azure-pipelines/qa-11x-gate.yml@qa11xAdapters
    parameters:
      tier: auto
      lang: auto
      baseRef: main
```

### Forgejo / Gitea Actions (Autohospedado)
```yaml
steps:
  - uses: actions/checkout@fbc6f3992d24b796d5a048ff273f7fcc4a7b6c09 # v5.1.0
    with:
      fetch-depth: 0
      persist-credentials: false
  - uses: https://your-forgejo.local/org/qa-11x-ci-adapters/forgejo/qa-11x-gate@<pinned-sha>
    with:
      tier: auto
      lang: auto
```

---

## Verificación Local (100% Docker, Sin Cuenta en la Nube)

Todos los adaptadores, conversores SARIF y simulaciones multi-proveedor (`GITLAB_CI`, `TF_BUILD`, `BITBUCKET_BUILD_NUMBER`, `FORGEJO_ACTIONS`) se verifican localmente offline dentro de Docker efímero:

```bash
make qa-lint   # ruff (CC<=5), mypy --strict, bandit, radon, validate_adapters.py, shellcheck -x, shfmt, actionlint
make qa-unit   # pytest (>=95% cobertura líneas y ramas) sobre sarif_to_ci.py y validate_adapters.py
make qa-bats   # BATS + kcov rootless en los 4 proveedores simulados (docs-only, pr-targeted, FAIL, SKIPPED, PASS)
make qa-all    # Suite completa Rule Zero serializada
```

Consulta [`TESTING.es.md`](TESTING.es.md), [`ROADMAP.es.md`](ROADMAP.es.md), [`CHANGELOG.es.md`](CHANGELOG.es.md) y [`SECURITY.md`](SECURITY.md) para el detalle operativo, hitos y seguridad.

---

## Ecosistema

- **[`tecno-consultores/qa-11x`](https://github.com/tecno-consultores/qa-11x)** — Blueprints Standard QA-11X, skills modulares y `@sinfallas/mcp-qa-11x`.
- **[`sinfallas/qa-11x-fleet-sync`](https://github.com/sinfallas/qa-11x-fleet-sync)** — Verificador local de digests OCI, certificador de contratos runtime y rotador atómico `@sha256:`.
- **[`sinfallas/qa-11x-hub`](https://github.com/sinfallas/qa-11x-hub)** — Portal autohospedado de gobernanza multi-repo y atestación criptográfica.
- **[`tecno-consultores/qa-11x-lab`](https://github.com/tecno-consultores/qa-11x-lab)** — Banco de pruebas Ground-Truth multi-stack.

---

## Contribución y Comunidad

- Lee [`CONTRIBUTING.es.md`](CONTRIBUTING.es.md) antes de proponer cambios o ejecutar validaciones locales.
- Todas las personas participantes deben cumplir nuestro [`CODE_OF_CONDUCT.es.md`](CODE_OF_CONDUCT.es.md) y reportar vulnerabilidades de forma privada mediante [`SECURITY.md`](SECURITY.md).

---

## Licencia

Licencia MIT — Copyright (C) 2026 [Jesus Palencia](https://github.com/sinfallas) (Creado en [Tecno Consultores](https://www.tecnoconsultores.net/)). Ver [`LICENSE`](LICENSE) para más detalles.
