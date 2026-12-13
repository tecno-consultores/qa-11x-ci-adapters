# SPDX-License-Identifier: MIT
# Copyright (C) 2026 Jesus Palencia <sinfallas@gmail.com> (Creado en Tecno Consultores)

setup() {
  load '/opt/bats-libs/bats-support/load.bash'
  load '/opt/bats-libs/bats-assert/load.bash'

  REPO_ROOT="$(cd "${BATS_TEST_DIRNAME}/../.." && pwd -P)"
  RUNNER="${REPO_ROOT}/core/qa-11x-ci-runner.sh"
  FAKE_BIN="${BATS_TEST_TMPDIR}/bin"
  WORK_REPO="${BATS_TEST_TMPDIR}/repo"
  mkdir -p "${FAKE_BIN}" "${WORK_REPO}"

  # Clean CI provider environment variables to guarantee deterministic isolation
  unset GITLAB_CI TF_BUILD BITBUCKET_BUILD_NUMBER FORGEJO_ACTIONS GITEA_ACTIONS GITHUB_ACTIONS
  unset CI_PIPELINE_SOURCE CI_MERGE_REQUEST_DIFF_BASE_SHA CI_COMMIT_BEFORE_SHA CI_COMMIT_SHA
  unset BUILD_REASON SYSTEM_PULLREQUEST_TARGETBRANCH BITBUCKET_PR_DESTINATION_BRANCH
  unset GITHUB_EVENT_NAME GITHUB_BASE_REF GITHUB_OUTPUT GITHUB_STEP_SUMMARY PR_BASE_SHA PR_HEAD_SHA
  unset QA_TIER QA_LANG QA_BASE_REF QA_WORKING_DIRECTORY QA_EXPORT_FORMAT QA_EVENT_NAME QA_OFFLINE
  unset INPUT_TIER INPUT_LANG INPUT_BASE_REF INPUT_WORKDIR

  # Mock docker executes real container Python/shell payloads locally inside qa-bash container
  cat >"${FAKE_BIN}/docker" <<'EOF'
#!/usr/bin/env bash
set -euo pipefail
QA_CORE_HOST=""
APP_HOST=""
CI_TMP_HOST=""
args=("$@")
i=0
while [ "${i}" -lt "${#args[@]}" ]; do
  a="${args[${i}]}"
  if [ "${a}" = "-v" ]; then
    i=$((i + 1))
    spec="${args[${i}]}"
    case "${spec}" in
      *:/qa-core:ro|*:/qa-core) QA_CORE_HOST="${spec%%:/qa-core*}" ;;
      *:/app:ro|*:/app) APP_HOST="${spec%%:/app*}" ;;
      *:/ci-tmp:ro|*:/ci-tmp) CI_TMP_HOST="${spec%%:/ci-tmp*}" ;;
    esac
  elif [ "${a}" = "python3" ] || [ "${a}" = "sh" ] || [ "${a}" = "node" ] || [ "${a}" = "pnpm" ]; then
    cmd=("${args[@]:${i}}")
    break
  fi
  i=$((i + 1))
done

if [ -z "${cmd[0]:-}" ]; then
  exit 0
fi

# Remap container mount paths (/qa-core, /ci-tmp, /app) without chained replacement
remapped=()
for tok in "${cmd[@]}"; do
  case "${tok}" in
    /qa-core | /qa-core/*)
      [ -n "${QA_CORE_HOST}" ] && tok="${QA_CORE_HOST}${tok#/qa-core}"
      ;;
    /ci-tmp | /ci-tmp/*)
      [ -n "${CI_TMP_HOST}" ] && tok="${CI_TMP_HOST}${tok#/ci-tmp}"
      ;;
    /app | /app/*)
      [ -n "${APP_HOST}" ] && tok="${APP_HOST}${tok#/app}"
      ;;
  esac
  remapped+=("${tok}")
done

case "${remapped[0]}" in
  python3)
    if [ "${MOCK_PY_FAIL:-0}" = "1" ]; then
      exit 1
    fi
    exec /usr/bin/python3 "${remapped[@]:1}"
    ;;
  sh)
    if [[ "${remapped[*]}" == *"graphify extract"* ]]; then
      if [ "${MOCK_GRAPHIFY_OK:-1}" = "1" ]; then
        mkdir -p "${APP_HOST}/graphify-out"
        printf '{"nodes":[],"edges":[]}\n' >"${APP_HOST}/graphify-out/graph.json"
      fi
      exit 0
    fi
    exec sh "${remapped[@]:1}"
    ;;
  node)
    if [[ "${remapped[*]}" == *"audit --mode security --sarif"* ]]; then
      if [ -n "${MOCK_SARIF_FIXTURE:-}" ] && [ -f "${MOCK_SARIF_FIXTURE}" ]; then
        cat "${MOCK_SARIF_FIXTURE}"
      fi
      exit "${MOCK_AUDIT_RC:-0}"
    fi
    if [[ "${remapped[*]}" == *"certify --offline"* ]]; then
      printf '%s\n' "${MOCK_CERTIFY_OUT:-OK: certify offline passed}"
      exit "${MOCK_CERTIFY_RC:-0}"
    fi
    exit 0
    ;;
  pnpm)
    if [[ "${remapped[*]}" == *"audit --help"* ]]; then
      exit "${MOCK_PNPM_DLX_OK:-1}"
    fi
    if [[ "${remapped[*]}" == *"audit --mode security --sarif"* ]]; then
      if [ -n "${MOCK_SARIF_FIXTURE:-}" ] && [ -f "${MOCK_SARIF_FIXTURE}" ]; then
        cat "${MOCK_SARIF_FIXTURE}"
      fi
      exit "${MOCK_AUDIT_RC:-0}"
    fi
    exit 0
    ;;
esac
EOF
  chmod +x "${FAKE_BIN}/docker"

  cat >"${FAKE_BIN}/make" <<'EOF'
#!/usr/bin/env bash
set -euo pipefail
target="${1:-}"
if [ ! -f Makefile ] || ! grep -q "^${target}:" Makefile; then
  exit 2
fi
awk -v t="${target}" '
  $0 ~ "^" t ":" { active=1; next }
  active && /^\t/ { sub(/^\t@?/, ""); print; next }
  active { exit }
' Makefile | env -u BASH_ENV bash -euo pipefail
EOF
  chmod +x "${FAKE_BIN}/make"

  cat >"${FAKE_BIN}/pnpm" <<'EOF'
#!/usr/bin/env bash
if [ "${MOCK_LINT_RC:-0}" -ne 0 ]; then
  echo "Simulated pnpm lint error" >&2
  exit "${MOCK_LINT_RC}"
fi
echo "OK: pnpm lint passed"
exit 0
EOF
  chmod +x "${FAKE_BIN}/pnpm"

  SARIF_FIXTURE="${BATS_TEST_TMPDIR}/sample.sarif"
  cat >"${SARIF_FIXTURE}" <<'EOF'
{
  "version": "2.1.0",
  "runs": [
    {
      "tool": {
        "driver": {
          "name": "QA-11X Audit",
          "version": "3.20.0",
          "rules": [
            {
              "id": "SEC-CI-INJECT-01",
              "name": "TemplateInjection",
              "properties": {
                "security-severity": "9.1",
                "tags": ["external/cwe/cwe-78"]
              }
            }
          ]
        }
      },
      "results": [
        {
          "ruleId": "SEC-CI-INJECT-01",
          "level": "error",
          "message": {"text": "Simulated untrusted expression"},
          "locations": [
            {
              "physicalLocation": {
                "artifactLocation": {"uri": "src/pipeline.yml"},
                "region": {"startLine": 14}
              }
            }
          ]
        }
      ]
    }
  ]
}
EOF
}

init_git_repo() {
  local dir="$1"
  git -C "${dir}" init -b main >/dev/null 2>&1
  git -C "${dir}" config user.name "QA Bot"
  git -C "${dir}" config user.email "qa@example.com"
  printf '# Demo\n' >"${dir}/README.md"
  printf '{"tier":"standard","lang":"en"}\n' >"${dir}/.qa-11x.json"
  git -C "${dir}" add .
  git -C "${dir}" commit -m "chore: init" >/dev/null 2>&1
}

@test "QA-GIT-MODE-01: core/qa-11x-ci-runner.sh tiene permiso +x en disco y modo 100755 en Git" {
  [ -x "${RUNNER}" ]
  if git -C "${REPO_ROOT}" ls-files --error-unmatch core/qa-11x-ci-runner.sh >/dev/null 2>&1; then
    run git -C "${REPO_ROOT}" ls-files --stage core/qa-11x-ci-runner.sh
    assert_success
    assert_output --partial "100755"
  fi
}

@test "CLI: --help responde 0 y rechaza flags, tier, lang, export-format, base-ref, workdir e imagen invalidos" {
  run bash "${RUNNER}" --help
  assert_success
  assert_output --partial "Usage: qa-11x-ci-runner.sh"

  run bash "${RUNNER}" --unknown-flag
  assert_failure 1

  run bash "${RUNNER}" --tier invalid
  assert_failure 1
  assert_output --partial "Unsupported tier"

  run bash "${RUNNER}" --lang fr
  assert_failure 1
  assert_output --partial "Unsupported lang"

  run bash "${RUNNER}" --export-format xml
  assert_failure 1
  assert_output --partial "Unsupported export-format"

  run bash "${RUNNER}" --base-ref "../evil"
  assert_failure 1
  assert_output --partial "Invalid base-ref"

  run bash "${RUNNER}" --working-directory "/etc"
  assert_failure 1
  assert_output --partial "Invalid working-directory"

  local sym="${BATS_TEST_TMPDIR}/sym_work"
  ln -s "${WORK_REPO}" "${sym}"
  run bash -c "cd '${BATS_TEST_TMPDIR}' && bash '${RUNNER}' --working-directory sym_work"
  assert_failure 1
  assert_output --partial "Invalid working-directory"

  run bash "${RUNNER}" --python-image "BAD!IMAGE"
  assert_failure 1
  assert_output --partial "Invalid Docker image"
}

@test "GitLab CI: fast-path docs-only ejecuta sync_governance y verify_docs_invariants con verdict=PASS" {
  init_git_repo "${WORK_REPO}"
  local base_sha
  base_sha="$(git -C "${WORK_REPO}" rev-parse HEAD)"

  mkdir -p "${WORK_REPO}/.agents/scripts"
  printf '{}\n' >"${WORK_REPO}/manifest.json"
  printf 'print("governance ok")\n' >"${WORK_REPO}/.agents/scripts/sync_governance.py"
  printf 'print("docs ok")\n' >"${WORK_REPO}/.agents/scripts/verify_docs_invariants.py"
  printf '\nMore docs\n' >>"${WORK_REPO}/README.md"
  git -C "${WORK_REPO}" add README.md
  git -C "${WORK_REPO}" commit -m "docs: update readme" >/dev/null 2>&1
  local head_sha
  head_sha="$(git -C "${WORK_REPO}" rev-parse HEAD)"

  run env PATH="${FAKE_BIN}:${PATH}" \
    GITLAB_CI=true CI_PIPELINE_SOURCE=merge_request_event \
    CI_MERGE_REQUEST_DIFF_BASE_SHA="${base_sha}" CI_COMMIT_SHA="${head_sha}" \
    bash -c "cd '${WORK_REPO}' && bash '${RUNNER}' --tier auto --lang auto --base-ref main --working-directory ."
  assert_success
  assert_output --partial "[QA-11X | Provider: gitlab | Tier: standard | Path: docs-only]"
  assert_output --partial "governance ok"
  assert_output --partial "docs ok"

  run cat "${WORK_REPO}/.agents/artifacts/ci_gate_result.json"
  assert_success
  assert_output --partial '"provider": "gitlab"'
  assert_output --partial '"blast_plan_tier": "docs-only"'
  assert_output --partial '"estimated_savings_pct": 85'
  assert_output --partial '"verdict": "PASS"'
}

@test "GitLab CI: pr-targeted emite gl-sast-report.json y gl-code-quality-report.json reales desde SARIF" {
  init_git_repo "${WORK_REPO}"
  local before_sha
  before_sha="$(git -C "${WORK_REPO}" rev-parse HEAD)"

  mkdir -p "${WORK_REPO}/src" "${WORK_REPO}/mcp-server/dist"
  printf 'print("hi")\n' >"${WORK_REPO}/src/app.py"
  printf '// stub\n' >"${WORK_REPO}/mcp-server/dist/index.js"
  printf 'qa-lint:\n\t@echo "qa-lint passed"\n' >"${WORK_REPO}/Makefile"
  git -C "${WORK_REPO}" add src/app.py Makefile
  git -C "${WORK_REPO}" commit -m "feat: add app" >/dev/null 2>&1

  run env PATH="${FAKE_BIN}:${PATH}" \
    GITLAB_CI=true CI_COMMIT_BEFORE_SHA="${before_sha}" \
    MOCK_SARIF_FIXTURE="${SARIF_FIXTURE}" \
    bash -c "cd '${WORK_REPO}' && bash '${RUNNER}' --export-format auto"
  assert_success
  assert_output --partial "qa-lint passed"

  [ -s "${WORK_REPO}/.agents/artifacts/gl-sast-report.json" ]
  [ -s "${WORK_REPO}/.agents/artifacts/gl-code-quality-report.json" ]

  run /usr/bin/python3 -c 'import json,sys; d=json.load(open(sys.argv[1])); assert d["version"]=="15.0.7" and d["vulnerabilities"][0]["severity"]=="Critical"; q=json.load(open(sys.argv[2])); assert q[0]["severity"]=="blocker" and len(q[0]["fingerprint"])==64; print("GL_OK")' \
    "${WORK_REPO}/.agents/artifacts/gl-sast-report.json" \
    "${WORK_REPO}/.agents/artifacts/gl-code-quality-report.json"
  assert_success
  assert_output --partial "GL_OK"

  # Scheduled GitLab pipeline => nightly-full
  run env PATH="${FAKE_BIN}:${PATH}" \
    GITLAB_CI=true CI_PIPELINE_SOURCE=schedule \
    MOCK_SARIF_FIXTURE="${SARIF_FIXTURE}" \
    bash -c "cd '${WORK_REPO}' && bash '${RUNNER}' --export-format none"
  assert_success
  assert_output --partial "Path: nightly-full"
}

@test "Azure DevOps: pr-targeted propaga exit 1 y verdict=FAIL ante fallo de lint (y maneja Schedule/Manual)" {
  init_git_repo "${WORK_REPO}"
  git -C "${WORK_REPO}" checkout -b feature/az >/dev/null 2>&1
  mkdir -p "${WORK_REPO}/node_modules/.bin"
  printf '{"name":"az-demo","scripts":{"lint":"eslint ."}}\n' >"${WORK_REPO}/package.json"
  git -C "${WORK_REPO}" add package.json
  git -C "${WORK_REPO}" commit -m "feat: add package" >/dev/null 2>&1

  mkdir -p "${WORK_REPO}/.agents/artifacts"
  cp "${SARIF_FIXTURE}" "${WORK_REPO}/.agents/artifacts/qa-11x-audit.sarif"

  # Also exercise origin/main remote ref resolution for Azure PR target
  git -C "${WORK_REPO}" update-ref refs/remotes/origin/main "$(git -C "${WORK_REPO}" rev-parse main)"
  run env PATH="${FAKE_BIN}:${PATH}" \
    TF_BUILD=True SYSTEM_PULLREQUEST_TARGETBRANCH="refs/heads/main" \
    QA_OFFLINE=1 MOCK_LINT_RC=1 \
    bash -c "cd '${WORK_REPO}' && bash '${RUNNER}'"
  assert_failure 1

  run cat "${WORK_REPO}/.agents/artifacts/ci_gate_result.json"
  assert_success
  assert_output --partial '"provider": "azure"'
  assert_output --partial '"verdict": "FAIL"'
  assert_output --partial '"exit_code": 1'

  run cat "${WORK_REPO}/.agents/artifacts/PR_VERDICT.md"
  assert_success
  assert_output --partial "**FAIL**"
  assert_output --partial "SARIF Findings Summary"

  # Azure Manual & Schedule + make lint target
  printf 'lint:\n\t@echo "make lint ok"\n' >"${WORK_REPO}/Makefile"
  run env PATH="${FAKE_BIN}:${PATH}" TF_BUILD=True BUILD_REASON=Schedule QA_OFFLINE=1 \
    bash -c "cd '${WORK_REPO}' && bash '${RUNNER}'"
  assert_success
  assert_output --partial "Path: nightly-full"

  run env PATH="${FAKE_BIN}:${PATH}" TF_BUILD=True BUILD_REASON=Manual QA_OFFLINE=1 \
    bash -c "cd '${WORK_REPO}' && bash '${RUNNER}'"
  assert_success
  assert_output --partial "Path: nightly-full"

  run env PATH="${FAKE_BIN}:${PATH}" TF_BUILD=True QA_OFFLINE=1 \
    bash -c "cd '${WORK_REPO}' && bash '${RUNNER}'"
  assert_success
}

@test "Bitbucket Pipelines: pr-targeted sin node_modules emite verdict=SKIPPED y bb-code-insights.json real" {
  init_git_repo "${WORK_REPO}"
  git -C "${WORK_REPO}" checkout -b feature/bb >/dev/null 2>&1
  printf '{"name":"bb-demo","scripts":{"lint":"eslint ."}}\n' >"${WORK_REPO}/package.json"
  git -C "${WORK_REPO}" add package.json
  git -C "${WORK_REPO}" commit -m "feat: add package without node_modules" >/dev/null 2>&1

  mkdir -p "${WORK_REPO}/.agents/artifacts"
  cp "${SARIF_FIXTURE}" "${WORK_REPO}/.agents/artifacts/qa-11x-audit.sarif"

  run env PATH="${FAKE_BIN}:${PATH}" \
    BITBUCKET_BUILD_NUMBER=42 BITBUCKET_PR_DESTINATION_BRANCH=main QA_OFFLINE=1 \
    bash -c "cd '${WORK_REPO}' && bash '${RUNNER}'"
  assert_success
  assert_output --partial "⚠️ [SKIPPED] pnpm lint omitted (no node_modules)"

  run cat "${WORK_REPO}/.agents/artifacts/ci_gate_result.json"
  assert_success
  assert_output --partial '"provider": "bitbucket"'
  assert_output --partial '"verdict": "SKIPPED"'

  [ -s "${WORK_REPO}/.agents/artifacts/bb-code-insights.json" ]
  run /usr/bin/python3 -c 'import json,sys; d=json.load(open(sys.argv[1])); assert d["report"]["result"]=="FAILED" and len(d["annotations"])==1 and d["annotations"][0]["severity"]=="CRITICAL"; print("BB_OK")' \
    "${WORK_REPO}/.agents/artifacts/bb-code-insights.json"
  assert_success
  assert_output --partial "BB_OK"

  # Bitbucket push (no PR destination) + starter tier from .qa-11x.json
  printf '{"tier":"starter","lang":"es"}\n' >"${WORK_REPO}/.qa-11x.json"
  run env PATH="${FAKE_BIN}:${PATH}" BITBUCKET_BUILD_NUMBER=43 \
    bash -c "cd '${WORK_REPO}' && bash '${RUNNER}'"
  assert_success
  assert_output --partial "Tier: starter"
}

@test "Forgejo / GitHub / Local: AST blast selector, attestation SHA, GITHUB_OUTPUT y enterprise gates" {
  init_git_repo "${WORK_REPO}"
  local base_sha
  base_sha="$(git -C "${WORK_REPO}" rev-parse HEAD)"

  mkdir -p "${WORK_REPO}/src" "${WORK_REPO}/scripts" "${WORK_REPO}/.agents/scripts"
  printf 'x = 1\n' >"${WORK_REPO}/src/mod.py"
  cat >"${WORK_REPO}/scripts/verificar-secretos.sh" <<'EOF'
#!/usr/bin/env bash
echo "secrets ok"
EOF
  chmod +x "${WORK_REPO}/scripts/verificar-secretos.sh"

  cat >"${WORK_REPO}/.agents/scripts/select_tests_by_blast_radius.py" <<'EOF'
import pathlib, sys
out = sys.argv[sys.argv.index("--github-output") + 1]
pathlib.Path(out).write_text("tier=pr-targeted\nestimated_savings_pct=60\n", encoding="utf-8")
EOF

  cat >"${WORK_REPO}/.agents/scripts/generate_pr_verdict.py" <<'EOF'
import json, pathlib
p = pathlib.Path(".agents/artifacts/pr_verdict_attestation.json")
p.parent.mkdir(parents=True, exist_ok=True)
p.write_text(json.dumps({"attestation_sha256": "abcdef0123456789abcdef0123456789"}), encoding="utf-8")
EOF

  cat >"${WORK_REPO}/.agents/scripts/validate_calm_architecture.sh" <<'EOF'
#!/usr/bin/env bash
echo "calm script ok"
EOF
  cat >"${WORK_REPO}/.agents/scripts/certify_task_completion.sh" <<'EOF'
#!/usr/bin/env bash
echo "certify script ok"
EOF
  chmod +x "${WORK_REPO}/.agents/scripts/validate_calm_architecture.sh" "${WORK_REPO}/.agents/scripts/certify_task_completion.sh"

  git -C "${WORK_REPO}" add src/mod.py
  git -C "${WORK_REPO}" commit -m "feat: add mod" >/dev/null 2>&1
  local head_sha
  head_sha="$(git -C "${WORK_REPO}" rev-parse HEAD)"

  local gh_out="${BATS_TEST_TMPDIR}/gh_output.txt"
  local gh_sum="${BATS_TEST_TMPDIR}/gh_summary.md"
  : >"${gh_out}"
  : >"${gh_sum}"

  run env PATH="${FAKE_BIN}:${PATH}" \
    FORGEJO_ACTIONS=true GITHUB_EVENT_NAME=pull_request_target \
    PR_BASE_SHA="${base_sha}" PR_HEAD_SHA="${head_sha}" \
    GITHUB_OUTPUT="${gh_out}" GITHUB_STEP_SUMMARY="${gh_sum}" \
    MOCK_PNPM_DLX_OK=0 MOCK_SARIF_FIXTURE="${SARIF_FIXTURE}" \
    bash -c "cd '${WORK_REPO}' && bash '${RUNNER}' --tier enterprise --python-image py:test --node-image node:test --graphify-image graph:test --event pull_request_target"
  assert_success
  assert_output --partial "calm script ok"
  assert_output --partial "certify script ok"

  run cat "${gh_out}"
  assert_success
  assert_output --partial "provider=forgejo"
  assert_output --partial "tier=enterprise"
  assert_output --partial "estimated-savings-pct=60"
  assert_output --partial "graph=PASS"
  assert_output --partial "verdict-sha=abcdef012345"
  assert_output --partial "verdict=SKIPPED"

  run cat "${gh_sum}"
  assert_success
  assert_output --partial "PR Verdict SHA-256"

  # Enterprise with Makefile targets (validate-calm & certify reporting 1 SKIPPED)
  cat >"${WORK_REPO}/Makefile" <<'EOF'
qa-lint:
	@echo "lint ok"
validate-calm:
	@echo "make calm ok"
certify:
	@echo "9/10 PASS, 1 SKIPPED, 0 FAIL"
EOF
  run env PATH="${FAKE_BIN}:${PATH}" \
    GITHUB_ACTIONS=true GITHUB_BASE_REF=main QA_OFFLINE=1 \
    bash -c "cd '${WORK_REPO}' && bash '${RUNNER}' --tier enterprise"
  assert_success
  assert_output --partial "make calm ok"
  run cat "${WORK_REPO}/.agents/artifacts/ci_gate_result.json"
  assert_output --partial '"provider": "github"'
  assert_output --partial '"verdict": "SKIPPED"'

  # Enterprise fallback: mcp-server/dist/index.js certify --offline & unavailable certify + local empty diff
  rm -f "${WORK_REPO}/Makefile" "${WORK_REPO}/.agents/scripts/certify_task_completion.sh" \
    "${WORK_REPO}/.agents/scripts/select_tests_by_blast_radius.py"
  mkdir -p "${WORK_REPO}/mcp-server/dist"
  printf '// stub\n' >"${WORK_REPO}/mcp-server/dist/index.js"
  run env PATH="${FAKE_BIN}:${PATH}" MOCK_SARIF_FIXTURE="${SARIF_FIXTURE}" \
    bash -c "cd '${WORK_REPO}' && bash '${RUNNER}' --tier enterprise"
  assert_success
  assert_output --partial "certify offline passed"

  rm -rf "${WORK_REPO}/mcp-server"
  local empty_repo="${BATS_TEST_TMPDIR}/empty_repo"
  mkdir -p "${empty_repo}"
  git -C "${empty_repo}" init -b main >/dev/null 2>&1
  run env PATH="${FAKE_BIN}:${PATH}" QA_OFFLINE=1 \
    bash -c "cd '${empty_repo}' && bash '${RUNNER}' --tier enterprise"
  assert_success
  run cat "${empty_repo}/.agents/artifacts/ci_gate_result.json"
  assert_output --partial '"provider": "local"'
  assert_output --partial '"blast_plan_tier": "full-regression"'
  assert_output --partial '"verdict": "SKIPPED"'
}
