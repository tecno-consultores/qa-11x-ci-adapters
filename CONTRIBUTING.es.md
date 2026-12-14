<!-- SPDX-License-Identifier: MIT -->
<!-- Copyright (C) 2026 Jesus Palencia <sinfallas@gmail.com> (Creado en Tecno Consultores) -->

# 🤝 Contribuir a `qa-11x-ci-adapters`

> 🌐 **Idioma:** [🇺🇸 English (Canonical)](CONTRIBUTING.md) · **Español (Espejo 1:1)**

Gracias por contribuir a **`qa-11x-ci-adapters`** (`tecno-consultores/qa-11x-ci-adapters`), los adaptadores CI/CD estrictamente solo-verificación que llevan la compuerta de calidad AST proporcional QA-11X a GitLab CI/CD, Azure DevOps, Bitbucket Pipelines y Forgejo/Gitea Actions.

---

## 1. Invariantes del Repositorio y Directivas para Agentes IA

- **Política Estricta Solo-Verificación:** Nunca añadas pasos de despliegue, `git push`, publicación `npm`/`pnpm`, creación de tags ni permisos de escritura en ningún adaptador (`templates/`, `azure-pipelines/`, `bitbucket/`, `forgejo/`) ni en `.github/workflows/`.
- **Núcleo Único DRY y Cero Dependencias Externas en Python:** Mantén la lógica de ejecución en `core/` (`qa-11x-ci-runner.sh`, `sarif_to_ci.py`, `validate_adapters.py`) usando biblioteca estándar pura de Python 3.15 (`CC <= 5`, `mypy --strict`, `>= 95%` cobertura en líneas y ramas) y conserva las plantillas por plataforma delgadas y declarativas.
- **Modo Ejecutable de Scripts (`QA-GIT-MODE-01`):** Todo script con shebang bajo `core/` o `scripts/` debe mantener `+x` en disco y `100755` en Git.
- **Agentes IA de Programación:** Los agentes autónomos deben seguir [AGENTS.md](AGENTS.md) y coordinar contratos compartidos de veredicto CI/SARIF con `tecno-consultores/qa-11x-ecosystem`.

## 2. Cómo Proponer Cambios

1. **Especificación Antes del Código (SDD / EARS):** Las funcionalidades no triviales requieren una especificación EARS aprobada (`docs/specs/features/<slug>.spec.md`, `Status: APPROVED`) antes de implementarse; los cambios cross-repo se coordinan con `qa-11x-ecosystem/docs/specs/ecosystem/`.
2. **Co-evolución de Pruebas (`QA-TEST-SYNC-01`):** Actualiza las pruebas unitarias en Python (`>= 95%` cobertura en líneas y ramas), las validaciones de plantillas/seguridad (`validate_adapters.py`) y las suites BATS + `kcov` junto con cada cambio de código o plantilla.
3. **Paridad de Documentación Bilingüe:** Mantén sincronizados [README.es.md](README.es.md), [CHANGELOG.es.md](CHANGELOG.es.md), [ROADMAP.es.md](ROADMAP.es.md) y [TESTING.es.md](TESTING.es.md) con sus originales canónicos en inglés (`*.md`), sin enlaces rotos ni rutas absolutas de host (`SEC-06`).
4. **Soberanía Local (`QA-GIT-GATE-01`):** Usa Conventional Commits en inglés (`feat(core): ...`, `fix(gitlab): ...`, `docs(adapters): ...`). La CI debe permanecer estrictamente solo-verificación; nunca añadas flujos de auto-push ni publicación.

## 3. Validación Offline Obligatoria (Rule Zero)

Ejecuta todos los linters, pruebas unitarias Python, validaciones de adaptadores y suites BATS dentro de Docker efímero no-root (`--rm --restart=no --network none --cap-drop=ALL`, serializado `QA_MAX_CONCURRENT_CONTAINERS=1`), tal como se documenta en [TESTING.es.md](TESTING.es.md):

```bash
make qa-all
make clean
```

## 4. Código de Conducta y Seguridad

- Todas las personas participantes deben cumplir nuestro [Código de Conducta](CODE_OF_CONDUCT.es.md).
- Reporta vulnerabilidades de forma privada siguiendo [SECURITY.md](SECURITY.md) en lugar de abrir issues públicos.
