<!-- SPDX-License-Identifier: MIT -->
<!-- Copyright (C) 2026 Jesus Palencia <sinfallas@gmail.com> (Creado en Tecno Consultores) -->

# Guía de Pruebas y Certificación de Calidad (`Estándar QA-11X`)

> **Idioma / Language:** [English](TESTING.md) | **Español**

Todas las cargas de verificación en `qa-11x-ci-adapters` cumplen estrictamente **Rule Zero**: cero instalaciones ni ejecución en host de Python, linters, BATS, `mutmut` o `actionlint`. Cada compuerta corre offline (`network_mode: none`) dentro de contenedores Docker efímeros no-root fijados por `@sha256:` serializados **1 contenedor a la vez** (`QA_MAX_CONCURRENT_CONTAINERS=1`, `COMPOSE_PARALLEL_LIMIT=1`).

---

## 1. Comandos Rápidos

| Target | Servicio(s) Docker | Compuerta de Calidad y Umbral |
| :--- | :--- | :--- |
| `make qa-lint` | `qa-python`, `qa-bash`, `qa-actionlint` | `ruff check` (`CC <= 5`, `max-args <= 4`, `max-returns <= 4`), `ruff format --check`, `mypy --strict`, `bandit` (`0`), `radon cc/mi` Grado A (`CC <= 5`, `MI >= 20.0`), `validate_adapters.py` + paridad `fleet.lock.json` (`0` hallazgos), `QA-GIT-MODE-01` (`+x`), `shellcheck -s bash -x`, `shfmt -i 2 -ci -d`, `actionlint` (`0` errores) |
| `make qa-unit` | `qa-python` | `pytest --cov=core --cov-branch --cov-fail-under=95 --ignore=tests/lab tests/` (`>= 95.0%` cobertura en líneas y ramas, Cobertura XML en `.agents/.cache/coverage/python.xml`) |
| `make qa-bats` | `qa-bash` | `bats` + `kcov` rootless (`cap_drop: [ALL]`, cero `SYS_PTRACE`) simulando GitLab, Azure, Bitbucket, Forgejo, GitHub y local (`>= 95.0%` cobertura, Cobertura XML en `.agents/.cache/coverage/bash.xml`) |
| `make qa-lab` | `qa-python`, `qa-bash` | Laboratorio embebido offline (`tests/lab/verify_lab.py` + `tests/lab/verify_providers.bats`, `< 60s`, `--network none`, Zero-Footprint, fixtures trimodales + mutantes `R1`/`R6`/`zizmor`/XXE/Verification-Only) |
| `make qa-mutation` | `qa-python` | Compuerta offline de mutación `mutmut` sobre `core/` (`PYTEST_DISABLE_PLUGIN_AUTOLOAD=1`, MSI `>= 80.0%`) |
| `make qa-all` | Todos serializados | Ejecuta `qa-lint` → `qa-unit` → `qa-bats` de forma secuencial |
| `make qa-ci` | Todos serializados | Ejecuta `qa-lint` → `qa-unit` → `qa-bats` → `qa-lab` de forma secuencial |
| `make qa-clean` | Limpieza local | Detiene contenedores huérfanos de Compose y elimina cachés técnicos Nivel 1 (preservando reportes e imágenes) |

---

## 2. Arquitectura de Pruebas y Matriz Trimodal

### Suites Python Stdlib Puro (`tests/`)
- **`tests/test_sarif_to_ci.unit.py` (`REQ-002`, `REQ-003`, `REQ-004`, `REQ-007`):**
  - **Virgen:** SARIF v2.1.0 vacío (`0` hallazgos) produce GitLab SAST v15 válido (`ADAPTERS_VERSION` dinámica, cero `"0.1.0"`), GitLab Code Quality `[]`, Bitbucket `PASSED`, anotaciones vacías y resumen Markdown compacto.
  - **Nominal:** Precedencia unificada SARIF `R6` de 4 niveles (`result.properties.severity > security-severity > rule.properties > level`, `INFO -> LOW`, umbrales flotantes finitos `9.0`/`7.0`/`4.0`/`3.9`), ignorar supresiones `status: "rejected"`, preservar `partialFingerprints.primaryLocationLineHash`, fusión multi-SARIF con deduplicación y mezcla CWE, filtrado OpenVEX `not_affected`, verificación `R1` de `pr_verdict_attestation.json` (`manifest_sha256: null | 64-hex`, SHA-256 canónico + HMAC-SHA256) y respaldo SHA-256 de solo lectura, anotaciones escapadas para Forgejo (`::error`/`::warning`) y Azure (`##vso[task.logissue]`), resúmenes Cobertura/LCOV/JUnit y `ci_gate_result.json` (`1.0.0`) serializado vía Python.
  - **Degradado:** JSON corrupto, claves JSON duplicadas, versiones SARIF no soportadas, traversal/symlinks `SEC-PATH-01`, regiones de código fuente prohibidas `SEC-06` (`snippet`/`contextRegion`/`contents`/`rendered`), rechazo anti-XXE (`<!ENTITY` / `<!DOCTYPE` interno), atestaciones `R1` alteradas y truncado de Bitbucket `> 1000` anotaciones.
- **`tests/test_validate_adapters.unit.py` (`REQ-001`, `REQ-005`, `REQ-007`, `REQ-008`):**
  - Audita los `4` adaptadores reales, `.github/workflows/ci.yml` y `docker-compose.qa.yml` (`0` hallazgos) más la paridad offline de digests `fleet.lock.json` (`schema_version: "1.0"`).
  - Pruebas negativas demostrando bloqueo (`exit 1`) de `ADAPTER-VERIFY-ONLY`, `ADAPTER-NPM-FORBIDDEN`, `ADAPTER-TIMEOUT-MISSING`, `ADAPTER-IMAGE-UNPINNED`, `ADAPTER-YAML-DUP-KEY` (mapeos de bloque y flow mappings anidados), `SEC-CI-INJECT-01`, `SEC-CI-ACTION-REF`, `SEC-CI-PR-TARGET-01`, `SEC-CI-ARTIPACKED-01`, `QA-CI-ESCAPE-01`, `QA-DOCKER-LOOP-01` y `ADAPTER-FLEET-DRIFT`.
  - Valida `.qa-11x.json` enterprise v3 y el modelo FINOS CALM `1.2` (`architecture/qa-11x-ci-adapters.calm.json`).
- **`tests/test_cosign_bundle.unit.py` (`C-02`, `REQ-002`, `REQ-003`):**
  - Verifica sidecars desacoplados `.cosign.bundle` offline en stdlib puro (enlace de digest `messageSignature` SHA-256/384/512 y enlace JSON `dsseEnvelope`), codificación determinista `X-QA11X-Cosign-Bundle` en base64, metadatos `cosign_bundle_present` y rechazo fail-closed ante archivos faltantes, symlinks, claves privadas, claves duplicadas, sobres vacíos o digests alterados.
- **`tests/test_mutation_boundaries.unit.py` (`REQ-003`..`REQ-007`):**
  - Pruebas de frontera de alta precisión para flow mappings YAML, OpenVEX, atestaciones `R1`, Cobertura/LCOV/JUnit, contratos exactos de GitLab/Bitbucket/Forgejo/Azure y `QA-DOCKER-LOOP-01`, garantizando `mutmut` offline con MSI `>= 80.0%`.

### Suite Bash Multi-Proveedor y BATS (`tests/bats/test_ci_adapters.bats`)
Ejecuta `core/qa-11x-ci-runner.sh` sobre repositorios Git reales temporales simulando los `5` entornos CI (`GITLAB_CI`, `TF_BUILD`, `BITBUCKET_BUILD_NUMBER`, `FORGEJO_ACTIONS`, `GITHUB_ACTIONS`) más local:
- Validación estricta `@sha256:<64-hex>` de imágenes Docker en runtime (rechazando tags sin fijar).
- Fast-path `docs-only` (`~85%` ahorro) y ejecución selectiva de suites desde `select_tests_by_blast_radius.py` (éxito, `exit 20` `SKIPPED` y propagación `exit 1` `FAIL` sin enmascarar).
- Modo estricto `QA_OFFLINE=1`, fijación `@sinfallas/mcp-qa-11x@3.23.1`, `ci_gate_result.json` (`1.0.0`) vía Python stdlib, verificación `R1` y propagación de sidecar desacoplado `.cosign.bundle` (`--cosign-bundle`, `QA11X_COSIGN_BUNDLE`, `--hub-ingest-script`), anotaciones `::error` y `##vso[task.logissue]` + `code-analysis-logs/*.sarif`, métricas Cobertura/JUnit en `PR_VERDICT.md` y guardia `QA-GIT-MODE-01` (`+x` / `100755`).

### Laboratorio Embebido Offline (`tests/lab/`)
Ejecutado vía `make qa-lab` (`< 60s`, `--network none`, verificación SHA-256 Zero-Footprint) sobre `tests/lab/fixtures/{virgin,nominal,degraded}` y `tests/lab/mutants/` (con fixtures intencionales de claves duplicadas nombrados `*.badjson`).

---

## 3. Imágenes Base Fijadas por Digest (Rule Zero)

- **Python QA:** `sinfallas/base-python-uv:3.15@sha256:b7b2fe03853e3e26229d3f61bb0a92ccfae3251b450eb402cd5f9c57e0e530f7`
- **Bash QA:** `sinfallas/base-bash-qa@sha256:9aa9aff39303b33268917378585f1706cfec079a02aaabc6bf29c8df2cd5059d`
- **Node QA (solo pnpm):** `sinfallas/base-node-ionic:26@sha256:3349056a95914ff0d8ea2373ef21f9519d2350c5fbf14cbc99b5b87b1904ccf9`
- **Graphify AST:** `sinfallas/remote-graphify@sha256:25519c837d7a772de97928565ea9765ad3b87230a7c2d5160dc3f87e6065692c`
- **Actionlint:** `rhysd/actionlint:1.7.7@sha256:887a259a5a534f3c4f36cb02dca341673c6089431057242cdc931e9f133147e9`

---

## 4. Línea Base Certificada Reciente (`v1.0.0`)

- **Pruebas Unitarias y Cobertura Python (`make qa-unit`):** `54/54` aprobadas (incl. `4` pruebas de contratos JSON Schema v1.0.0 en `tests/test_v100_contract_freeze.unit.py`), `99.74%` de cobertura de líneas y ramas (`>= 95%`).
- **Bash y BATS Multi-Proveedor (`make qa-bats`):** `7/7` aprobadas, `97.17%` de cobertura `kcov` rootless (`>= 95%`).
- **Laboratorio Embebido Offline (`make qa-lab`):** Python `verify_lab.py` (`0.03s`, Zero-Footprint) + BATS `verify_providers.bats` (`3/3` aprobadas).
- **Compuerta de Mutación Offline (`make qa-mutation`):** `mutmut` MSI `86.25%` (`2773` eliminados / `442` sobrevivientes / `0` timeouts, `>= 80%`).
- **Compuertas Estáticas y Gobernanza:** `ruff`, `mypy --strict`, `bandit` (`0`), `radon cc/mi` Grado A, `validate_adapters.py` + `fleet.lock.json` (`0`), `shellcheck`/`shfmt`, `actionlint`, FINOS CALM `1.2` (`1.0.0`, `6` nodos / `5` relaciones / `5` controles), `0` hallazgos STIG/OWASP.
