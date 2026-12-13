<!-- SPDX-License-Identifier: MIT -->
<!-- Copyright (C) 2026 Jesus Palencia <sinfallas@gmail.com> (Creado en Tecno Consultores) -->

# 🗺️ Hoja de Ruta Viva (`ROADMAP.es.md`) — `qa-11x-ci-adapters`

> 🌐 **Idioma:** [🇬🇧 Read in English](ROADMAP.md) · **Español (Espejo 1:1)**

**Proyecto:** `qa-11x-ci-adapters` (`tecno-consultores/qa-11x-ci-adapters`)  
**Plano de Control del Ecosistema:** [`tecno-consultores/qa-11x-ecosystem`](https://github.com/tecno-consultores/qa-11x-ecosystem)  
**Política:** Adaptadores CI/CD estrictamente **Solo-Verificación (`Verification-Only`)** (`QA-GIT-GATE-01`: cero despliegues, cero `git push`, cero publicación de paquetes y cero bots con escritura) respaldados por un único núcleo Python 3.15 stdlib + Docker Rule Zero (`core/`).

> **POLÍTICA DE HOJA DE RUTA VIVA (Patrón A — Standard QA-11X):**
> 1. Este archivo registra **únicamente hitos activos (`🚧 En Progreso`) y planificados (`⏳ Pendiente`)** para que mantenedores y agentes IA vean prioridades vigentes sin ruido histórico.
> 2. Cuando un hito alcanza `100%`, sus entregables se resumen bajo `## [Unreleased]` en [`CHANGELOG.es.md`](CHANGELOG.es.md) (con espejo en `CHANGELOG.md`) y se gradúa fuera de `ROADMAP.{md,es.md}`.
> 3. **Historial Entregado (`v0.1.0`):** Preservado permanentemente en [`CHANGELOG.es.md`](CHANGELOG.es.md), [`TESTING.es.md`](TESTING.es.md), `SECURITY.md` y `git log`.

---

## 📊 Hitos Activos y Planificados

| Hito | Alcance, Versión Objetivo, Ola y Dependencias | Prioridad y Criterios de Salida Verificables | Estado | Progreso |
| :--- | :--- | :--- | :---: | :---: |
| **Hito 1** | `v0.2.0` (**Ola 2**, deps: `qa-testing-blueprints` Hito 43 + `qa-11x-fleet-sync` `v0.2.0`) — Distribución sin Nueva Imagen, `ci_gate_result.json` `1.0.0`, SARIF Unificado y Lab Embebido | **Alta** · `make qa-all`, `make qa-lab` (`< 60s` offline), guardia `@sha256:` en runtime, Azure `CodeAnalysisLogs`, paridad SARIF `R6` | ⏳ Pendiente | `0%` |
| **Hito 2** | `v0.3.0` (**Ola 2–3**, deps: Hito 1 + `qa-11x-fleet-sync` `v0.2.0`) — Anotaciones/Cobertura Nativas, Auditoría Estilo `zizmor`, Multi-SARIF y Compuerta de Mutación | **Alta** · `validate_adapters.py` cubre `SEC-CI-*`/`QA-CI-ESCAPE-01`/`QA-DOCKER-LOOP-01`, `make qa-mutation` (`>= 80%` MSI), paridad `fleet.lock.json` | ⏳ Pendiente | `0%` |
| **Hito 3** | `v1.0.0` (**Ola 3**, deps: Hito 2 + `qa-11x-hub` + `qa-11x-lab` E2E) — Contratos `v1` Congelados, Esquemas Nativos Offline y Certificación Ecosistémica | **Media** · `ci_gate_result.json` `1.0.0` congelado, certificado en `qa-11x-lab` `E2E-01`/`E2E-02`, `>= 95%` cob. Python y `kcov` Bash | ⏳ Pendiente | `0%` |

---

## ⏳ Hito 1: `v0.2.0` — Distribución sin Nueva Imagen, `ci_gate_result.json` `1.0.0`, SARIF Unificado y Lab Embebido

- [ ] Resolver la distribución del runner compartido en las 4 plataformas CI con **cero imágenes OCI nuevas**: mantener Forgejo `${{ github.action_path }}/../../core/qa-11x-ci-runner.sh`, añadir `checkout: qa11xAdapters` explícito (`fetchDepth: 1`, `persistCredentials: false`, `path: _qa11x_adapters`) en `azure-pipelines/qa-11x-gate.yml`, y soportar `runner_path` vendored (con `runner_sha256` opcional) o `git checkout --detach` fijado por SHA-40 (fail-closed) dentro de `sinfallas/base-bash-qa@sha256:...` para GitLab CI Components y Bitbucket Pipelines.
- [ ] Corregir el descubrimiento nativo de SARIF en Azure DevOps publicando `*.sarif` en el artefacto `CodeAnalysisLogs` junto a `PR_VERDICT.md` y parametrizando el pool de agentes (eliminando el valor flotante `ubuntu-latest`).
- [ ] Endurecer `core/qa-11x-ci-runner.sh`: exigir validación estricta `@sha256:<64-hex>` en tiempo de ejecución para `--python-image`/`--node-image`/`--graphify-image`, actualizar el paquete fijado a `@sinfallas/mcp-qa-11x@3.20.1` con modo estricto `QA_OFFLINE=1` (cero `pnpm dlx` online), ejecutar las pruebas seleccionadas por `select_tests_by_blast_radius.py` y serializar `.agents/artifacts/ci_gate_result.json` (`schema_version: "1.0.0"`) mediante JSON stdlib de Python (cero `printf` crudo).
- [ ] Alinear `core/sarif_to_ci.py` con el perfil único SARIF v2.1.0 del ecosistema (`R6`): precedencia `result.properties.severity > security-severity > rule.properties > level`, 4 niveles `CRITICAL|HIGH|MEDIUM|LOW`, ignorar supresiones `status: "rejected"`, preservar `partialFingerprints` emitidos por `sarifFormatter.ts` del núcleo y eliminar la cadena fija `"0.1.0"` en la versión del analizador.
- [ ] Redactar especificación EARS `APPROVED` (`docs/specs/features/v020-runner-and-provider-docs.spec.md`), subir `.qa-11x.json` a `tier: "enterprise"` (`governanceDocs` `"present"` → `"enabled"` + `"ROADMAP.md": "enabled"`), crear `SECURITY.es.md` como espejo de `SECURITY.md`, corregir `4` enlaces obsoletos `github.com/sinfallas/qa-11x-*` → `tecno-consultores/*`, sincronizar el bloque unificado de `10` repositorios, documentar el consumo real y mirrors por plataforma (`README.{md,es.md}` + `docs/consumption.{md,es.md}`: GitHub directo para Forgejo y Azure `type: github`, requisito de mirror en GitLab para GitLab CI Components, bloque Bitbucket + runner SHA-40/vendored) y verificar `QA-GIT-MODE-01` (`100755`) en `core/qa-11x-ci-runner.sh`.
- [ ] Construir el laboratorio embebido offline en `tests/lab/` (`fixtures/{virgin,nominal,degraded}`, mutantes adversarios CI/SARIF, `verify_lab.py` + `verify_providers.bats`) y conectar `make qa-lab` (`< 60s`, `--network none`, Zero-Footprint, cubriendo `R6`).

---

## ⏳ Hito 2: `v0.3.0` — Anotaciones/Cobertura Nativas, Auditoría Estilo `zizmor`, Multi-SARIF y Compuerta de Mutación

- [ ] Emitir anotaciones nativas en línea de CI (`::error` para Forgejo/GitHub, `##vso[task.logissue]` para Azure DevOps) y resumir deltas de cobertura/pruebas Cobertura XML / LCOV / JUnit en `PR_VERDICT.md`, `ci_gate_result.json`, `artifacts: reports:` de GitLab (`coverage_report` + `junit`) y Azure (`PublishTestResults@2`, `PublishCodeCoverageResults@2`).
- [ ] Extender `core/validate_adapters.py` con reglas estáticas inspiradas en `zizmor` (`SEC-CI-ACTION-REF` fijación SHA-40 en `uses:`, `SEC-CI-PR-TARGET-01` `pull_request_target` peligroso, `SEC-CI-ARTIPACKED-01` `persist-credentials: false`, `QA-CI-ESCAPE-01` expansión shell `$$`, `QA-DOCKER-LOOP-01` `restart: "no"` + límites de recursos y detección de claves duplicadas en flow mappings YAML) manteniendo stdlib puro Python 3.15.
- [ ] Soportar fusión determinista multi-SARIF v2.1.0 (QA-11X + Trivy + Semgrep) en `core/sarif_to_ci.py` con deduplicación por `partialFingerprints`/SHA-256 y filtrado OpenVEX (`.openvex.json`, `not_affected`), más respaldo solo-lectura de atestación SHA-256 cuando falten scripts del workspace.
- [ ] Añadir chequeo offline de contrato que mantenga los digests `@sha256:` por defecto alineados con `dist/fleet.lock.json` (`schema_version: "1.0"`) de `qa-11x-fleet-sync`, e incorporar `make qa-mutation` (`mutmut >= 80%` MSI) sobre `core/` dentro de `qa-python`.

---

## ⏳ Hito 3: `v1.0.0` — Contratos `v1` Congelados, Esquemas Nativos Offline y Certificación Ecosistémica

- [ ] Congelar `ci_gate_result.json` (`schema_version: "1.0.0"`) y las interfaces CLI/entorno en GitLab, Azure DevOps, Bitbucket y Forgejo/Gitea con pruebas de retrocompatibilidad.
- [ ] Incorporar validadores JSON Schema offline en stdlib puro dentro de `tests/` para GitLab SAST v15.x (`gl-sast-report.json`), GitLab Code Quality (`gl-code-quality-report.json`) y Bitbucket Code Insights (`bb-code-insights.json`).
- [ ] Añadir contrato de exportación solo-lectura sin snippets (`SEC-06`) compatible con la ingesta de `qa-11x-hub` y la agregación de evidencias de `qa-11x-compliance-bundle`.
- [ ] Certificar `v1.0.0` extremo a extremo dentro de `qa-11x-lab` `E2E-01`/`E2E-02` y finalizar las guías de catálogo de GitLab CI/CD Components y Forgejo/Gitea Actions bajo estricta soberanía local de liberaciones (`QA-GIT-GATE-01`).

---

## 🧪 Diseño del Laboratorio

### Laboratorio Embebido Offline (`tests/lab/`)
- **Ubicación y Política Cero Repos `-lab`:** Embebido directamente en `tests/lab/{fixtures/{virgin,nominal,degraded},mutants,verify_lab.py,verify_providers.bats}` (sin crear un repositorio `-lab` separado).
- **Fixtures Trimodales:**
  - *Virgen:* Repositorio Git mínimo sin `.qa-11x.json` (valida fallback seguro a tier `standard` y contabilidad limpia de veredicto `docs-only` / `SKIPPED`).
  - *Nominal:* Cinco entornos de proveedor simulados (`GITLAB_CI`, `TF_BUILD`, `BITBUCKET_BUILD_NUMBER`, `FORGEJO_ACTIONS`, `GITHUB_ACTIONS`) con diffs PR reales y reportes SARIF v2.1.0 con `partialFingerprints` y supresiones aceptadas/rechazadas (`R6`).
  - *Degradado:* JSON SARIF malformado, claves duplicadas, `--tier` inválido, `--working-directory` con escape de ruta y `--python-image` con tag sin `@sha256:`.
- **Mutantes Adversarios Negativos:** Plantillas CI con `git push`/`npm publish`, `permissions: write-all`, acciones `uses:` sin SHA-40 (`SEC-CI-ACTION-REF`), `pull_request_target` (`SEC-CI-PR-TARGET-01`), falta de `persist-credentials: false` (`SEC-CI-ARTIPACKED-01`), inyección de expresiones (`SEC-CI-INJECT-01`), imágenes sin fijar, llamadas `npm`/`npx`, falta de timeout y claves YAML duplicadas (incluyendo flow mappings).
- **Comando Offline y Presupuesto:** `make qa-lab` ejecuta `qa-python python3 tests/lab/verify_lab.py` y `qa-bash bats tests/lab/verify_providers.bats` (`--rm --restart=no --network none --cap-drop=ALL --read-only`, `QA_MAX_CONCURRENT_CONTAINERS=1`), montando fixtures `:ro` hacia `/tmp`, verificando Zero-Footprint y completando en `< 60s`.

### Participación E2E Cross-Repo (`qa-11x-lab`)
- **`E2E-01` (`golden-chain-offline`, `< 90s`):** El paso 3 ejecuta `core/sarif_to_ci.py` y `core/validate_adapters.py` sobre el SARIF del paso 1 produciendo `gl-sast-report.json`, `bb-code-insights.json` y `ci_gate_result.json` (`1.0.0`) en el bus `/tmp` compartido para consumo de `compliance-bundle`, `hub` y `ui`.
- **`E2E-02` (`adversarial-chain-fail-closed`):** Inyecta SARIF con supresiones `status: "rejected"` (`R6`), URIs con traversal (`SEC-PATH-01`) y violaciones Verification-Only en `core/` para exigir salidas fail-closed distintas de cero y Zero-Footprint en `qa-11x-ci-adapters` montado `:ro`.

---

## 🔗 Contratos de Integración y No-Regresión

| Artefacto / Esquema | Rol | Contrapartes | `schema_version` | Política de Compatibilidad y No-Regresión |
| :--- | :---: | :--- | :---: | :--- |
| `.qa-11x.json` | Consumidor | `qa-testing-blueprints` (dueño) | `3` (int) | Aditiva; enum estricto `enabled\|declined\|legacy_preserved`. |
| `.agents/artifacts/*.sarif` | Consumidor | `qa-testing-blueprints` (dueño) | `"2.1.0"` | Perfil único de 4 niveles (`R6`), ignorar `rejected`, validación URI `SEC-PATH-01`, `partialFingerprints`. |
| `.agents/artifacts/pr_verdict_attestation.json` | Consumidor | `qa-testing-blueprints` (dueño) | `1` (int) | Congelada v1; verificación SHA-256 solo-lectura. |
| `.agents/artifacts/ci_gate_result.json` | **Dueño** | `qa-11x-compliance-bundle`, `qa-11x-hub`, `qa-11x-ui` | `"1.0.0"` | Emitido vía JSON escapado en Python (cero `printf` crudo); aditiva en `1.x`. |
| `gl-sast-report.json`, `gl-code-quality-report.json`, `bb-code-insights.json` | **Dueño** | GitLab CI, Bitbucket Pipelines | SAST `15.x` / CQ / Insights | Orden determinista, tope de 1000 anotaciones en Bitbucket, cero fuga de snippets `SEC-06`. |
| `dist/fleet.lock.json` | Consumidor | `qa-11x-fleet-sync` (dueño) | `"1.0"` | Alineación de paridad de digests para imágenes por defecto (`sinfallas/*`). |

- **Invariantes de No-Regresión:** Política estricta Verification-Only (`QA-GIT-GATE-01`: cero deploy/push/publish/permisos write); núcleo único DRY `core/` (`stdlib puro Python 3.15`, `CC <= 5`, `mypy --strict`, `>= 95%` cobertura Python y `kcov` rootless Bash); `core/qa-11x-ci-runner.sh` conserva modo `100755` (`QA-GIT-MODE-01`); solo `pnpm` en contenedores Node; `QA_MAX_CONCURRENT_CONTAINERS=1` y cero `docker.sock`.

---

## 🚫 Fuera de Alcance / Decisiones de No-Hacer

- **Nueva imagen OCI dedicada para `qa-11x-ci-adapters`:** Vetado por la política Zero-New-Image y `QA-GIT-GATE-01` (cero CI de publicación de imágenes); reusar `sinfallas/base-bash-qa`, `base-python-uv:3.15`, `base-node-ionic:26` y `remote-graphify` fijadas por `@sha256:` con resolución SHA-40/vendored del runner.
- **Formato de salida `reviewdog` RDJSON (pospuesto post-`v1.0.0`):** Quinto formato de reporte sin consumidor activo en el ecosistema; las anotaciones CI nativas y salidas GitLab/Azure/Bitbucket/Forgejo cubren las plataformas objetivo.
- **Adaptadores CI adicionales — Jenkins, CircleCI, Woodpecker, Buildkite (pospuestos post-`v1.0.0`):** Recortados de `v0.2.0–v1.0.0` para enfocar el esfuerzo en distribución sólida del runner, endurecimiento estilo `zizmor` y validación offline de esquemas en las 4 plataformas núcleo.
- **Pasos de deploy, publicación, etiquetado de releases o bots de escritura en PR:** Vetados permanentemente por `QA-GIT-GATE-01` y auditados estáticamente por `core/validate_adapters.py`.
- **Dependencias runtime externas en Python o repositorio separado `qa-11x-ci-adapters-lab`:** Descartados permanentemente (`dependencies = []`, lab embebido en `tests/lab/`).
