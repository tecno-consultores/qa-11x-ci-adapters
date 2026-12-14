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
> 3. **Historial Entregado (`v0.1.0`, Hitos 1–2 / `v0.2.0–v0.3.0`):** Preservado permanentemente en [`CHANGELOG.es.md`](CHANGELOG.es.md), [`TESTING.es.md`](TESTING.es.md), [`SECURITY.es.md`](SECURITY.es.md), [`docs/consumption.es.md`](docs/consumption.es.md) y `git log`.

---

## 📊 Hitos Activos y Planificados

| Hito | Alcance, Versión Objetivo, Ola y Dependencias | Prioridad y Criterios de Salida Verificables | Estado | Progreso |
| :--- | :--- | :--- | :---: | :---: |
| **Hito 3** | `v1.0.0` (**Ola 3**, deps: Ola 2 `qa-11x-hub` + `qa-11x-lab` E2E) — Contratos `v1` Congelados, Esquemas Nativos Offline y Certificación Ecosistémica | **Media** · `ci_gate_result.json` `1.0.0` congelado, certificado en `qa-11x-lab` `E2E-01`/`E2E-02`, `>= 95%` cob. Python y `kcov` Bash | ⏳ Pendiente | `0%` |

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
- **Comando Offline y Presupuesto:** `make qa-lab` ejecuta `qa-python python3 tests/lab/verify_lab.py` y `qa-bash bats tests/lab/verify_providers.bats` (`--rm --restart=no --network none --cap-drop=ALL --read-only`, `QA_MAX_CONCURRENT_CONTAINERS=1`), verificando Zero-Footprint y completando en `< 60s`.

### Participación E2E Cross-Repo (`qa-11x-lab`)
- **`E2E-01` (`golden-chain-offline`, `< 90s`):** El paso 3 ejecuta `core/sarif_to_ci.py` y `core/validate_adapters.py` sobre el SARIF del paso 1 produciendo `gl-sast-report.json`, `bb-code-insights.json` y `ci_gate_result.json` (`1.0.0`) en el bus `/tmp` compartido para consumo de `compliance-bundle`, `hub` y `ui`.
- **`E2E-02` (`adversarial-chain-fail-closed`):** Inyecta SARIF con supresiones `status: "rejected"` (`R6`), URIs con traversal (`SEC-PATH-01`) y violaciones Verification-Only en `core/` para exigir salidas fail-closed distintas de cero y Zero-Footprint en `qa-11x-ci-adapters` montado `:ro`.

---

## 🔗 Contratos de Integración y No-Regresión

| Artefacto / Esquema | Rol | Contrapartes | `schema_version` | Política de Compatibilidad y No-Regresión |
| :--- | :---: | :--- | :---: | :--- |
| `.qa-11x.json` | Consumidor | `qa-testing-blueprints` (dueño) | `3` (int) | Aditiva; enum estricto `enabled\|declined\|legacy_preserved`. |
| `.agents/artifacts/*.sarif` | Consumidor | `qa-testing-blueprints` (dueño) | `"2.1.0"` | Perfil único de 4 niveles (`R6`), ignorar `rejected`, validación URI `SEC-PATH-01`, `partialFingerprints`. |
| `.agents/artifacts/pr_verdict_attestation.json` | Consumidor | `qa-testing-blueprints` (dueño) | `1` (int) | Congelada v1; verificación SHA-256 solo-lectura aceptando `manifest_sha256: string \| null` (`R1`). |
| `.agents/artifacts/ci_gate_result.json` | **Dueño** | `qa-11x-compliance-bundle`, `qa-11x-hub`, `qa-11x-ui` | `"1.0.0"` | Emitido vía JSON escapado en Python (cero `printf` crudo); aditiva en `1.x`. |
| `gl-sast-report.json`, `gl-code-quality-report.json`, `bb-code-insights.json` | **Dueño** | GitLab CI, Bitbucket Pipelines | SAST `15.x` / CQ / Insights | Orden determinista, tope de 1000 anotaciones en Bitbucket, cero fuga de snippets `SEC-06`. |
| `dist/fleet.lock.json` | Consumidor | `qa-11x-fleet-sync` (dueño) | `"1.0"` | Alineación offline de paridad de digests para imágenes por defecto (`sinfallas/*`). |

- **Invariantes de No-Regresión:** Política estricta Verification-Only (`QA-GIT-GATE-01`: cero deploy/push/publish/permisos write); núcleo único DRY `core/` (`stdlib puro Python 3.15`, `CC <= 5`, Radon CC/MI Grado A, `mypy --strict`, `>= 95%` cobertura Python y `kcov` rootless Bash, `mutmut >= 80%` MSI); `core/qa-11x-ci-runner.sh` conserva modo `100755` (`QA-GIT-MODE-01`); solo `pnpm` en contenedores Node; `QA_MAX_CONCURRENT_CONTAINERS=1` y cero `docker.sock`.

---

## 🚫 Fuera de Alcance / Decisiones de No-Hacer

- **Nueva imagen OCI dedicada para `qa-11x-ci-adapters`:** Vetado por la política Zero-New-Image y `QA-GIT-GATE-01` (cero CI de publicación de imágenes); reusar `sinfallas/base-bash-qa`, `base-python-uv:3.15`, `base-node-ionic:26` y `remote-graphify` fijadas por `@sha256:` con resolución SHA-40/vendored del runner.
- **Formato de salida `reviewdog` RDJSON (pospuesto post-`v1.0.0`):** Quinto formato de reporte sin consumidor activo en el ecosistema; las anotaciones CI nativas y salidas GitLab/Azure/Bitbucket/Forgejo cubren las plataformas objetivo.
- **Adaptadores CI adicionales — Jenkins, CircleCI, Woodpecker, Buildkite (pospuestos post-`v1.0.0`):** Recortados de `v0.2.0–v1.0.0` para enfocar el esfuerzo en distribución sólida del runner, endurecimiento estilo `zizmor` y validación offline de esquemas en las 4 plataformas núcleo.
- **Pasos de deploy, publicación, etiquetado de releases o bots de escritura en PR:** Vetados permanentemente por `QA-GIT-GATE-01` y auditados estáticamente por `core/validate_adapters.py`.
- **Dependencias runtime externas en Python o repositorio separado `qa-11x-ci-adapters-lab`:** Descartados permanentemente (`dependencies = []`, lab embebido en `tests/lab/`).
