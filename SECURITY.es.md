<!-- SPDX-License-Identifier: MIT -->
<!-- Copyright (C) 2026 Jesus Palencia <sinfallas@gmail.com> (Creado en Tecno Consultores) -->

# Política de Seguridad

> **Idioma / Language:** [English](SECURITY.md) | **Español**

## Alcance y Garantía Estricta Solo-Verificación

`qa-11x-ci-adapters` está diseñado bajo un **límite de seguridad estrictamente Solo-Verificación (`Verification-Only`)**:

1. **Superficie Cero de Escritura/Despliegue (`ADAPTER-VERIFY-ONLY`):** Ningún componente CI, plantilla, acción compuesta o workflow de este repositorio puede ejecutar `deploy`, `git push`, publicación de paquetes (`npm`/`pnpm`/`uv`/`twine` publish), creación de releases/tags ni solicitar permisos de escritura (`contents: write`, `packages: write`, `deployments: write`, `write-all`). Esta invariante es verificada estáticamente por `core/validate_adapters.py` en cada ejecución de lint.
2. **Endurecimiento CI Inspirado en `zizmor`:**
   - **`SEC-CI-INJECT-01`:** Las expresiones CI no confiables (`${{ ... }}`, `$[[ inputs.* ]]`, `$(System.PullRequest.*)`) nunca se interpolan directamente dentro de bloques `run:` / `script:` / `bash:`; toda entrada se enlaza vía `env:` / `variables:`.
   - **`SEC-CI-ACTION-REF`:** Toda acción de terceros en `uses:` debe fijarse a un commit SHA completo de 40 caracteres hexadecimales.
   - **`SEC-CI-PR-TARGET-01`:** Los disparadores `pull_request_target` están bloqueados estáticamente.
   - **`SEC-CI-ARTIPACKED-01`:** Cada paso de checkout (`actions/checkout`, Azure `checkout:`) debe declarar `persist-credentials: false` / `persistCredentials: false`.
   - **`QA-CI-ESCAPE-01`:** Se bloquean expansiones shell accidentales `$$` dentro de bloques de script CI.
   - **`QA-DOCKER-LOOP-01`:** Los manifiestos Compose deben declarar `restart: "no"`, límites explícitos de recursos (`mem_limit`, `cpus`, `pids_limit`), cero `ipc: host` y cero montajes de `/var/run/docker.sock`.
3. **Defensa contra Path Traversal, Symlinks, XXE y Fuga de Código Fuente (`SEC-PATH-01`, `SEC-06`):**
   - `core/qa-11x-ci-runner.sh` (`--base-ref`, `--working-directory`, `runner_path` vendored) y `core/sarif_to_ci.py` (rutas CLI y `artifactLocation.uri` de SARIF) rechazan bytes NUL, segmentos `..`, rutas absolutas, barras invertidas y escapes por enlaces simbólicos.
   - `core/sarif_to_ci.py` falla cerrado ante payloads SARIF con regiones de código fuente embebidas (`snippet`, `contextRegion`, `contents`, `rendered`), rechaza declaraciones XML `<!ENTITY` y DTD internas `<!DOCTYPE` (anti-XXE), verifica digests canónicos SHA-256/HMAC de `pr_verdict_attestation.json` (`R1`) y aplica la normalización unificada de 4 niveles SARIF `R6` (ignorando supresiones `status: "rejected"`).
4. **Integridad Estricta JSON y YAML:** `core/sarif_to_ci.py` rechaza claves JSON duplicadas y documentos SARIF/OpenVEX/atestación malformados; `core/validate_adapters.py` rechaza claves YAML duplicadas tanto en mapeos de bloque como en flow mappings en línea (`{a: 1, a: 2}`).
5. **Cadena de Suministro y Endurecimiento de Contenedores (Rule Zero):**
   - Toda imagen de contenedor está fijada por digest inmutable `@sha256:<64-hex>`, validada en tiempo de ejecución por `core/qa-11x-ci-runner.sh` y auditada offline contra `fleet.lock.json` (`schema_version: "1.0"`).
   - Se requieren cero imágenes OCI nuevas para distribuir el runner en las 4 plataformas CI.
   - Los contenedores ejecutan con UID/GID no privilegiado del host (`-u "$(id -u):$(id -g)"`) con `--rm --restart=no --cap-drop=ALL --security-opt=no-new-privileges:true`, `--network none` bajo `QA_OFFLINE=1` y `QA_MAX_CONCURRENT_CONTAINERS=1`.
   - Dentro de `sinfallas/base-node-ionic:26`, `npm` y `npx` están estrictamente prohibidos; solo se utiliza `pnpm` / `pnpm dlx` (`@sinfallas/mcp-qa-11x@3.23.1`) con `pnpm_config_manage_package_manager_versions=false`.
   - El modo ejecutable `100755` / `+x` se verifica en `core/qa-11x-ci-runner.sh` (`QA-GIT-MODE-01`).

## Versiones Soportadas

| Versión | Soportada |
| :--- | :--- |
| `0.3.x` | Sí |
| `0.2.x` | Sí |
| `0.1.x` | Solo correcciones de seguridad |

## Reportar una Vulnerabilidad

Por favor reporta vulnerabilidades sospechadas de forma privada a **Tecno Consultores** vía `soporte@tecnoconsultores.net` indicando:

- Adaptador o módulo núcleo afectado (`core/`, `templates/`, `azure-pipelines/`, `bitbucket/`, `forgejo/`).
- Pasos mínimos de reproducción y comportamiento esperado frente al observado.
- Fragmentos relevantes de SARIF, YAML o logs del runner (redactando cualquier secreto).

Acusamos recibo en menos de 48 horas hábiles y coordinamos divulgación responsable una vez comprometida la corrección verificada localmente (`QA-GIT-GATE-01`).
