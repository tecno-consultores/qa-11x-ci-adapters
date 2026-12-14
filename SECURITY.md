<!-- SPDX-License-Identifier: MIT -->
<!-- Copyright (C) 2026 Jesus Palencia <sinfallas@gmail.com> (Creado en Tecno Consultores) -->

# Security Policy

> **Language / Idioma:** **English** | [Español](SECURITY.es.md)

## Scope & Verification-Only Guarantee

`qa-11x-ci-adapters` is designed under a **strict Verification-Only security boundary**:

1. **Zero Write/Deploy Surface (`ADAPTER-VERIFY-ONLY`):** No CI component, template, composite action, or workflow in this repository is allowed to execute `deploy`, `git push`, package publication (`npm`/`pnpm`/`uv`/`twine` publish), release/tag creation, or request write repository permissions (`contents: write`, `packages: write`, `deployments: write`, `write-all`). This invariant is statically enforced by `core/validate_adapters.py` on every lint run.
2. **`zizmor`-Inspired CI Hardening:**
   - **`SEC-CI-INJECT-01`:** Untrusted CI expressions (`${{ ... }}`, `$[[ inputs.* ]]`, `$(System.PullRequest.*)`) are never interpolated directly inside `run:` / `script:` / `bash:` blocks; every input is bound via `env:` / `variables:`.
   - **`SEC-CI-ACTION-REF`:** Every third-party `uses:` action must be pinned to a full 40-hex commit SHA.
   - **`SEC-CI-PR-TARGET-01`:** `pull_request_target` workflow triggers are statically blocked.
   - **`SEC-CI-ARTIPACKED-01`:** Every checkout step (`actions/checkout`, Azure `checkout:`) must declare `persist-credentials: false` / `persistCredentials: false`.
   - **`QA-CI-ESCAPE-01`:** Unintended `$$` shell expansion inside CI script blocks is blocked.
   - **`QA-DOCKER-LOOP-01`:** Compose manifests must declare `restart: "no"`, explicit resource limits (`mem_limit`, `cpus`, `pids_limit`), zero `ipc: host`, and zero `/var/run/docker.sock` mounts.
3. **Path Traversal, Symlink, Anti-XXE & Zero-Source Defense (`SEC-PATH-01`, `SEC-06`):**
   - `core/qa-11x-ci-runner.sh` (`--base-ref`, `--working-directory`, vendored `runner_path`) and `core/sarif_to_ci.py` (CLI paths and SARIF `artifactLocation.uri`) reject NUL bytes, `..` traversal segments, absolute escapes, backslashes, and symlink escapes.
   - `core/sarif_to_ci.py` fails closed on SARIF payloads containing embedded source regions (`snippet`, `contextRegion`, `contents`, `rendered`), rejects XML `<!ENTITY` and internal `<!DOCTYPE` DTD declarations (anti-XXE), verifies canonical `pr_verdict_attestation.json` SHA-256/HMAC digests (`R1`), and enforces unified 4-level SARIF `R6` severity normalization (ignoring `status: "rejected"` suppressions).
4. **Strict JSON & YAML Integrity:** `core/sarif_to_ci.py` rejects duplicate JSON keys and malformed SARIF/OpenVEX/attestation documents; `core/validate_adapters.py` rejects duplicate YAML mapping keys across both block mappings and inline flow mappings (`{a: 1, a: 2}`).
5. **Supply-Chain & Container Hardening (Rule Zero):**
   - Every container image is pinned by immutable `@sha256:<64-hex>` digest, validated at runtime by `core/qa-11x-ci-runner.sh`, and checked offline against `fleet.lock.json` (`schema_version: "1.0"`).
   - Zero new OCI images are required to distribute the runner across all 4 CI platforms.
   - Containers execute as unprivileged host UID/GID (`-u "$(id -u):$(id -g)"`) with `--rm --restart=no --cap-drop=ALL --security-opt=no-new-privileges:true`, `--network none` under `QA_OFFLINE=1`, and `QA_MAX_CONCURRENT_CONTAINERS=1`.
   - Inside `sinfallas/base-node-ionic:26`, `npm` and `npx` are strictly forbidden; only `pnpm` / `pnpm dlx` (`@sinfallas/mcp-qa-11x@3.20.1`) with `pnpm_config_manage_package_manager_versions=false` are used.
   - Executable mode `100755` / `+x` is verified on `core/qa-11x-ci-runner.sh` (`QA-GIT-MODE-01`).

## Supported Versions

| Version | Supported |
| :--- | :--- |
| `0.3.x` | Yes |
| `0.2.x` | Yes |
| `0.1.x` | Security fixes only |

## Reporting a Vulnerability

Please report suspected security vulnerabilities privately to **Tecno Consultores** via `soporte@tecnoconsultores.net` with:

- Affected adapter or core module (`core/`, `templates/`, `azure-pipelines/`, `bitbucket/`, `forgejo/`).
- Minimal reproduction steps and expected vs. observed security behavior.
- Any relevant SARIF, YAML, or runner log excerpts (redacting secrets).

We acknowledge reports within 48 business hours and coordinate responsible disclosure once a verified fix is committed locally (`QA-GIT-GATE-01`).
