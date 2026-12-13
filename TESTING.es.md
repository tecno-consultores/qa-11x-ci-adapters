<!-- SPDX-License-Identifier: MIT -->
<!-- Copyright (C) 2026 Jesus Palencia <sinfallas@gmail.com> (Creado en Tecno Consultores) -->

# Guía de Pruebas y Certificación de Calidad (`Estándar QA-11X`)

> **Idioma / Language:** [English](TESTING.md) | **Español**

Todas las cargas de verificación en `qa-11x-ci-adapters` cumplen estrictamente **Rule Zero**: cero instalaciones ni ejecución de Python, linters, BATS o `actionlint` en el host. Cada compuerta corre offline (`network_mode: none`) dentro de contenedores Docker efímeros no-root fijados por `@sha256:` serializados **1 contenedor a la vez** (`QA_MAX_CONCURRENT_CONTAINERS=1`, `COMPOSE_PARALLEL_LIMIT=1`).

---

## 1. Comandos Rápidos

| Target | Servicio(s) Docker | Compuerta de Calidad y Umbral |
| :--- | :--- | :--- |
| `make qa-lint` | `qa-python`, `qa-bash`, `qa-actionlint` | `ruff check` (`CC <= 5`, `max-args <= 4`), `ruff format --check`, `mypy --strict`, `bandit`, `radon`, `validate_adapters.py` (`0` hallazgos), `shellcheck -s bash -x`, `shfmt -i 2 -ci -d`, `actionlint` (`0` errores) |
| `make qa-unit` | `qa-python` | `pytest --cov=core --cov-branch --cov-fail-under=95` (`>= 95.0%` cobertura en líneas y ramas, Cobertura XML en `.agents/.cache/coverage/python.xml`) |
| `make qa-bats` | `qa-bash` | `bats` + `kcov` rootless (`cap_drop: [ALL]`, cero `SYS_PTRACE`) simulando GitLab, Azure, Bitbucket y Forgejo (`>= 95.0%` cobertura, Cobertura XML en `.agents/.cache/coverage/bash.xml`) |
| `make qa-all` | Todos serializados | Ejecuta `qa-lint` → `qa-unit` → `qa-bats` de forma secuencial |
| `make qa-clean` | Limpieza local | Detiene contenedores huérfanos de Compose y elimina cachés técnicos Nivel 1 (preservando reportes humanos e imágenes Docker) |

---

## 2. Arquitectura de Pruebas y Matriz Trimodal

### Suites Python Stdlib Puro (`tests/`)
- **`tests/test_sarif_to_ci.unit.py`:**
  - **Virgen:** SARIF v2.1.0 vacío (`0` hallazgos) produce GitLab SAST v15 válido, GitLab Code Quality `[]`, Bitbucket `PASSED` y resumen Markdown compacto.
  - **Nominal:** Hallazgos mixtos `CRITICAL`, `HIGH`, `MEDIUM`, `LOW` con etiquetas CWE y supresiones SARIF (`accepted` filtradas, `rejected` retenidas), IDs/huellas SHA-256 deterministas y ordenamiento por severidad.
  - **Degradado:** JSON corrupto, claves JSON duplicadas, versiones SARIF no soportadas, traversal `../` / rutas absolutas / backslashes / NUL (`SEC-PATH-01`), symlinks y truncado de Bitbucket `> 1000` anotaciones (`truncated: true`, preservando hallazgos de mayor severidad).
- **`tests/test_validate_adapters.unit.py`:**
  - Audita los 4 adaptadores reales (`templates/`, `azure-pipelines/`, `bitbucket/`, `forgejo/`) y `.github/workflows/ci.yml` (`0` hallazgos).
  - Pruebas negativas demostrando detección y bloqueo (`exit 1`) de `git push`, `pnpm publish`, `kubectl apply`, `contents: write`, `npm run lint`, timeout ausente, imágenes Docker sin digest, claves YAML duplicadas e inyección de plantillas `SEC-CI-INJECT-01`.

### Suite Bash Multi-Proveedor y BATS (`tests/bats/test_ci_adapters.bats`)
Ejecuta `core/qa-11x-ci-runner.sh` sobre repositorios Git reales temporales simulando los 4 entornos CI (`GITLAB_CI=true`, `TF_BUILD=True`, `BITBUCKET_BUILD_NUMBER=42`, `FORGEJO_ACTIONS=true`) además de GitHub y local:
- Fast-path `docs-only` (`~85%` ahorro) → `verdict=PASS` con ganchos de gobernanza/documentación.
- `pr-targeted` con fallo de lint → propaga `exit 1` y emite `verdict=FAIL` sin enmascarar.
- `pr-targeted` sin `node_modules` (`exit 20`) → emite `verdict=SKIPPED` sin fallar.
- Validación estricta de entradas rechazando `--tier`, `--lang`, `--export-format` inválidos, traversal en `--base-ref`, escape en `--working-directory` e imágenes Docker malformadas.
- Emisión real y validación JSON de `gl-sast-report.json`, `gl-code-quality-report.json`, `bb-code-insights.json`, `PR_VERDICT.md` y `ci_gate_result.json`.
- Compuertas enterprise CALM + certificación y extracción SHA-256 de `pr_verdict_attestation.json`.
- Guardia `QA-GIT-MODE-01` verificando `+x` en disco y modo `100755` en Git.

---

## 3. Imágenes Base Fijadas por Digest (Rule Zero)

- **Python QA:** `sinfallas/base-python-uv:3.15@sha256:af07117bff4fe45e86f38e474ad16b45c8fd7e20b07952d1ec6d9d8a85b78653`
- **Bash QA:** `sinfallas/base-bash-qa@sha256:9aa9aff39303b33268917378585f1706cfec079a02aaabc6bf29c8df2cd5059d`
- **Node QA (solo pnpm):** `sinfallas/base-node-ionic:26@sha256:3349056a95914ff0d8ea2373ef21f9519d2350c5fbf14cbc99b5b87b1904ccf9`
- **Graphify AST:** `sinfallas/remote-graphify@sha256:25519c837d7a772de97928565ea9765ad3b87230a7c2d5160dc3f87e6065692c`
- **Actionlint:** `rhysd/actionlint:1.7.7@sha256:887a259a5a534f3c4f36cb02dca341673c6089431057242cdc931e9f133147e9`
