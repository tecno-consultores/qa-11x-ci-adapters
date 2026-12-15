<!-- SPDX-License-Identifier: MIT -->
<!-- Copyright (C) 2026 Jesus Palencia <sinfallas@gmail.com> (Creado en Tecno Consultores) -->

# Guía de Consumo y Mirroring por Plataforma CI

> **Idioma / Language:** [English](consumption.md) | **Español**

`qa-11x-ci-adapters` distribuye su núcleo compartido de verificación Rule Zero (`core/qa-11x-ci-runner.sh` + `core/sarif_to_ci.py`) en las `4` plataformas CI/CD soportadas con **cero imágenes OCI nuevas**. Cada plataforma reutiliza las imágenes fijadas por digest `sinfallas/base-bash-qa`, `sinfallas/base-python-uv:3.15`, `sinfallas/base-node-ionic:26` y `sinfallas/remote-graphify` bajo aislamiento estricto Solo-Verificación (`QA-GIT-GATE-01`).

---

## 1. Matriz de Soporte y Reglas de Mirroring

| Plataforma | Consumo Directo desde GitHub | Requisito de Mirror | Estrategia de Distribución del Runner (Cero Imágenes OCI Nuevas) |
| :--- | :---: | :--- | :--- |
| **Forgejo / Gitea Actions** | **Sí** (HTTPS directo a GitHub o mirror local) | Opcional | Automática vía `${{ github.action_path }}/../../core/qa-11x-ci-runner.sh` |
| **Azure DevOps Pipelines** | **Sí** (recurso de repositorio `type: github`) | Opcional | `checkout: qa11xAdapters` explícito (`fetchDepth: 1`, `persistCredentials: false`, `path: _qa11x_adapters`) |
| **GitLab CI/CD Components** | **No** (limitación nativa de GitLab) | **Mirror en GitLab obligatorio** | `runner_path` vendored (+ `runner_sha256` 64-hex opcional) o `git checkout --detach` fijado por SHA-40 (fail-closed) dentro de `sinfallas/base-bash-qa@sha256:...` |
| **Bitbucket Pipelines** | Bloque YAML + SHA-40 / vendored | Opcional | `QA_RUNNER_PATH` vendored (+ `QA_RUNNER_SHA256` 64-hex opcional) o `git checkout --detach` fijado por SHA-40 (fail-closed) dentro de `sinfallas/base-bash-qa@sha256:...` |

---

## 2. Forgejo / Gitea Actions (GitHub Directo o Mirror Autohospedado)

Forgejo y Gitea Actions consumen acciones compuestas directamente desde GitHub (`https://github.com/tecno-consultores/qa-11x-ci-adapters`) o desde un mirror interno, fijando siempre el commit SHA de 40 caracteres hexadecimales (`SEC-CI-ACTION-REF`).

```yaml
name: QA-11X Verification
on: [pull_request]
permissions:
  contents: read

jobs:
  qa-11x:
    runs-on: ubuntu-24.04
    timeout-minutes: 30
    steps:
      - uses: actions/checkout@fbc6f3992d24b796d5a048ff273f7fcc4a7b6c09
        with:
          fetch-depth: 0
          persist-credentials: false
      - uses: https://github.com/tecno-consultores/qa-11x-ci-adapters/forgejo/qa-11x-gate@<sha-commit-40-hex>
        with:
          tier: auto
          lang: auto
          offline: "1"
          emit-annotations: "true"
```

- **Salidas Nativas:** Anotaciones en línea escapadas `::error`/`::warning`, `GITHUB_STEP_SUMMARY` (`PR_VERDICT.md` + tabla de cobertura/JUnit), `GITHUB_OUTPUT` y `.agents/artifacts/ci_gate_result.json` (`schema_version: "1.0.0"`).

---

## 3. Azure DevOps Pipelines (GitHub Directo `type: github`)

Azure DevOps consume `tecno-consultores/qa-11x-ci-adapters` directamente desde GitHub mediante un recurso `type: github` (`qa11xAdapters`). La plantilla realiza un `checkout: qa11xAdapters` en solo lectura (`fetchDepth: 1`, `persistCredentials: false`, `path: _qa11x_adapters`), publica `*.sarif` en el artefacto nativo **`CodeAnalysisLogs`** (descubierto automáticamente por la pestaña SARIF SAST Scans de Azure DevOps), emite anotaciones escapadas `##vso[task.logissue ...]` y publica reportes JUnit (`PublishTestResults@2`) y Cobertura (`PublishCodeCoverageResults@2`).

```yaml
resources:
  repositories:
    - repository: qa11xAdapters
      type: github
      endpoint: tu-conexion-servicio-github
      name: tecno-consultores/qa-11x-ci-adapters
      ref: refs/tags/v1.0.0

stages:
  - template: azure-pipelines/qa-11x-gate.yml@qa11xAdapters
    parameters:
      tier: auto
      lang: auto
      baseRef: main
      offline: "1"
      pool:
        vmImage: "ubuntu-24.04"
```

> **Nota:** Sustituye `pool` por `{ name: "tu-pool-docker-autohospedado" }` en entornos aislados. Se elimina intencionalmente el valor flotante `ubuntu-latest`.

---

## 4. GitLab CI/CD Components (**Regla Obligatoria de Mirror en GitLab**)

`include: component:` en GitLab solo resuelve componentes alojados dentro de una instancia de GitLab (`gitlab.com` o GitLab autohospedado). **Debes mantener un mirror de solo lectura de `tecno-consultores/qa-11x-ci-adapters` en tu namespace de GitLab** antes de incluirlo como componente CI/CD.

### Opción A — Checkout Fijado por SHA-40 Fail-Closed (Sin Vendorizar en el Repo Destino)

```yaml
include:
  - component: $CI_SERVER_FQDN/tu-org/qa-11x-ci-adapters/qa-11x-gate@1.0.0
    inputs:
      tier: auto
      lang: auto
      base_ref: main
      offline: "1"
      adapters_repo_url: "https://gitlab.example.org/tu-org/qa-11x-ci-adapters.git"
      adapters_ref_sha: "<sha-commit-40-hex-minusculas>"
```

### Opción B — Runner Vendored con Verificación SHA-256 Opcional (Entornos Air-Gapped)

```yaml
include:
  - component: $CI_SERVER_FQDN/tu-org/qa-11x-ci-adapters/qa-11x-gate@1.0.0
    inputs:
      tier: enterprise
      offline: "1"
      runner_path: "./ci/qa-11x-ci-runner.sh"
      runner_sha256: "<digest-sha256-64-hex-minusculas>"
```

- **Salidas Nativas:** `gl-sast-report.json` (SAST v15), `gl-code-quality-report.json`, `artifacts: reports: junit`, `artifacts: reports: coverage_report` (Cobertura), `PR_VERDICT.md` y `ci_gate_result.json` (`1.0.0`).

---

## 5. Bitbucket Pipelines

Copia el ancla YAML reutilizable desde [`bitbucket/qa-11x-gate.yml`](../bitbucket/qa-11x-gate.yml) hacia tu `bitbucket-pipelines.yml`. Elige entre:

1. **Runner vendored (`QA_RUNNER_PATH` + `QA_RUNNER_SHA256` opcional):** Versiona `core/qa-11x-ci-runner.sh` y `core/*.py` dentro de tu repositorio y fija `QA_RUNNER_SHA256` a un digest de 64 hex.
2. **Descarga SHA-40 fail-closed (`QA_ADAPTERS_REPO_URL` + `QA_ADAPTERS_REF_SHA`):** Define `QA_ADAPTERS_REPO_URL=https://github.com/tecno-consultores/qa-11x-ci-adapters.git` y un `QA_ADAPTERS_REF_SHA` de 40 hex; el paso corre dentro de `sinfallas/base-bash-qa@sha256:...` y ejecuta `git checkout --detach FETCH_HEAD`.

- **Salidas Nativas:** `bb-code-insights.json` (acotado a 1000 anotaciones preservando las severidades más altas), `PR_VERDICT.md`, `ci_gate_result.json` (`1.0.0`) y `qa-11x-audit.sarif`.

---

## 6. Paridad Offline de Digests y Modo Air-Gapped

- Activa `QA_OFFLINE=1` para bloquear cualquier resolución online vía `pnpm dlx` (`--network none` en cada contenedor).
- Verifica offline que todos los digests `sinfallas/*@sha256:` por defecto coincidan con `dist/fleet.lock.json` (`schema_version: "1.0"`) de `qa-11x-fleet-sync`:
  ```bash
  python3 core/validate_adapters.py --root . --fleet-lock ruta/a/fleet.lock.json
  ```

---

## 7. Contratos Congelados `v1.0.0` y Soberanía Local (`QA-GIT-GATE-01`)

- **Esquemas JSON Congelados (`schemas/`):** `ci-gate-result.v1.schema.json` (`schema_version: "1.0.0"`), `gitlab-sast.v15.schema.json` (`15.0.7`), `gitlab-codequality.v1.schema.json` y `bitbucket-code-insights.v1.schema.json` se validan offline con validadores en stdlib puro (`tests/test_v100_contract_freeze.unit.py`).
- **Verificación en Catálogo de Componentes GitLab CI/CD:** Tras subir la etiqueta `v1.0.0` a tu mirror de solo lectura en GitLab, verifica que el catálogo exponga `templates/qa-11x-gate/template.yml` únicamente con permisos de solo lectura (`0` pasos de deploy/push).
- **Verificación en Forgejo / Gitea:** Fija `forgejo/qa-11x-gate@<sha-commit-40-hex>` en workflows consumidores y valida `permissions: contents: read` + `persist-credentials: false` (`SEC-CI-ACTION-REF`, `SEC-CI-ARTIPACKED-01`).
- **Puente Aguas Abajo sin Snippets (`SEC-06`):** `ci_gate_result.json` (`1.0.0`) transporta exclusivamente metadatos y digests SHA-256 (`0` fragmentos de código fuente) para consumo directo de `qa-11x-compliance-bundle` y `qa-11x-hub`.
