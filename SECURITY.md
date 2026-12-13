<!-- SPDX-License-Identifier: MIT -->
<!-- Copyright (C) 2026 Jesus Palencia <sinfallas@gmail.com> (Creado en Tecno Consultores) -->

# Security Policy

## Scope & Verification-Only Guarantee

`qa-11x-ci-adapters` is designed under a **strict Verification-Only security boundary**:

1. **Zero Write/Deploy Surface:** No CI component, template, composite action, or workflow in this repository is allowed to execute `deploy`, `git push`, package publication (`npm`/`pnpm`/`uv`/`twine` publish), release/tag creation, or request write repository permissions (`contents: write`, `packages: write`, `deployments: write`, `write-all`). This invariant is statically enforced by `core/validate_adapters.py` on every lint run.
2. **Anti-Injection (`SEC-CI-INJECT-01`):** Untrusted CI expressions (`${{ ... }}`, `$[[ inputs.* ]]`, `$(System.PullRequest.*)`) are never interpolated directly inside `run:` / `script:` / `bash:` blocks. Every input is bound via `env:` / `variables:` and validated strictly before execution.
3. **Path Traversal & Symlink Defense (`SEC-PATH-01`):** Both `core/qa-11x-ci-runner.sh` (`--base-ref`, `--working-directory`) and `core/sarif_to_ci.py` (CLI paths and SARIF `artifactLocation.uri`) reject NUL bytes, `..` traversal segments, absolute escapes, backslashes, and symlink escapes.
4. **Strict JSON & YAML Integrity:** `core/sarif_to_ci.py` rejects duplicate JSON keys and malformed SARIF v2.1.0 documents; `core/validate_adapters.py` rejects duplicate YAML mapping keys across all CI templates.
5. **Supply-Chain & Container Hardening (Rule Zero):**
   - Every container image is pinned by immutable `@sha256:` digest.
   - Containers execute as unprivileged host UID/GID (`-u "$(id -u):$(id -g)"`) with `--rm --restart=no --cap-drop=ALL --security-opt=no-new-privileges:true` and `--network none` for offline checks.
   - Inside `sinfallas/base-node-ionic:26`, `npm` and `npx` are strictly forbidden; only `pnpm` / `pnpm dlx` with `pnpm_config_manage_package_manager_versions=false` are used.
   - Git checkouts enforce `persist-credentials: false` and explicit job/step timeouts (`<= 30m`).

## Supported Versions

| Version | Supported |
| :--- | :--- |
| `0.1.x` | Yes |

## Reporting a Vulnerability

Please report suspected security vulnerabilities privately to **Tecno Consultores** via `soporte@tecnoconsultores.net` with:

- Affected adapter or core script (`core/`, `templates/`, `azure-pipelines/`, `bitbucket/`, `forgejo/`).
- Minimal reproduction steps and expected vs. observed security behavior.
- Any relevant SARIF, YAML, or runner log excerpts (redacting secrets).

We acknowledge reports within 48 business hours and coordinate responsible disclosure once a verified fix is committed.
