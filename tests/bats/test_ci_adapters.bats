# SPDX-License-Identifier: MIT
# Copyright (C) 2026 Jesus Palencia <sinfallas@gmail.com> (Creado en Tecno Consultores)
# Multi-provider Bash & rootless kcov suite (REQ-001, REQ-002, REQ-004, REQ-007).

setup() {
  load '/opt/bats-libs/bats-support/load.bash'
  load '/opt/bats-libs/bats-assert/load.bash'

  REPO_ROOT="$(cd "${BATS_TEST_DIRNAME}/../.." && pwd -P)"
  RUNNER="${REPO_ROOT}/core/qa-11x-ci-runner.sh"
  FAKE_BIN="${BATS_TEST_TMPDIR}/bin"
  WORK_REPO="${BATS_TEST_TMPDIR}/repo"
  mkdir -p "${FAKE_BIN}" "${WORK_REPO}"

  PINNED_PY="sinfallas/base-python-uv:3.15@sha256:b7b2fe03853e3e26229d3f61bb0a92ccfae3251b450eb402cd5f9c57e0e530f7"
  PINNED_NODE="sinfallas/base-node-ionic:26@sha256:3349056a95914ff0d8ea2373ef21f9519d2350c5fbf14cbc99b5b87b1904ccf9"
  PINNED_GRAPHIFY="sinfallas/remote-graphify@sha256:25519c837d7a772de97928565ea9765ad3b87230a7c2d5160dc3f87e6065692c"

  # Clean CI provider environment variables to guarantee deterministic isolation
  unset GITLAB_CI TF_BUILD BITBUCKET_BUILD_NUMBER FORGEJO_ACTIONS GITEA_ACTIONS GITHUB_ACTIONS
  unset CI_PIPELINE_SOURCE CI_MERGE_REQUEST_DIFF_BASE_SHA CI_COMMIT_BEFORE_SHA CI_COMMIT_SHA
  unset BUILD_REASON SYSTEM_PULLREQUEST_TARGETBRANCH BITBUCKET_PR_DESTINATION_BRANCH
  unset GITHUB_EVENT_NAME GITHUB_BASE_REF GITHUB_OUTPUT GITHUB_STEP_SUMMARY PR_BASE_SHA PR_HEAD_SHA
  unset QA_TIER QA_LANG QA_BASE_REF QA_WORKING_DIRECTORY QA_EXPORT_FORMAT QA_EVENT_NAME QA_OFFLINE QA_OUTPUT_JSON
  unset QA_EMIT_ANNOTATIONS QA_COVERAGE_FILE QA_JUNIT_FILE QA_OPENVEX_FILE QA_MUTATION_SUMMARY_FILE
  unset QA11X_COSIGN_BUNDLE QA_COSIGN_BUNDLE_FILE QA11X_COSIGN_KEY COSIGN_PASSWORD
  unset QA_HUB_INGEST_SCRIPT QA_HUB_URL QA_HUB_REPO_SLUG QA_HUB_DRY_RUN HUB_API_TOKEN
  unset INPUT_TIER INPUT_LANG INPUT_BASE_REF INPUT_WORKDIR

  # Mock docker executes real container Python/shell payloads locally inside qa-bash container
  cat >"${FAKE_BIN}/docker" <<'EOF'
#!/usr/bin/env bash
set -euo pipefail
if [ -n "${MOCK_DOCKER_LOG:-}" ]; then
  printf '%s\n' "$*" >>"${MOCK_DOCKER_LOG}"
fi
QA_CORE_HOST=""
APP_HOST=""
ARTIFACTS_HOST=""
COSIGN_KEY_HOST=""
CI_TMP_HOST=""
PASS_ENVS=()
args=("$@")
i=0
while [ "${i}" -lt "${#args[@]}" ]; do
  a="${args[${i}]}"
  if [ "${a}" = "-v" ]; then
    i=$((i + 1))
    spec="${args[${i}]}"
    case "${spec}" in
      *:/qa-core/core:ro|*:/qa-core/core) QA_CORE_HOST="${spec%%:/qa-core/core*}" ;;
      *:/qa-core:ro|*:/qa-core) QA_CORE_HOST="${spec%%:/qa-core*}" ;;
      *:/app/.agents/artifacts:rw|*:/app/.agents/artifacts) ARTIFACTS_HOST="${spec%%:/app/.agents/artifacts*}" ;;
      *:/run/qa11x-cosign.key:ro|*:/run/qa11x-cosign.key) COSIGN_KEY_HOST="${spec%%:/run/qa11x-cosign.key*}" ;;
      *:/app:ro|*:/app) APP_HOST="${spec%%:/app*}" ;;
      *:/ci-tmp:ro|*:/ci-tmp) CI_TMP_HOST="${spec%%:/ci-tmp*}" ;;
    esac
  elif [ "${a}" = "-e" ]; then
    i=$((i + 1))
    ev="${args[${i}]}"
    case "${ev}" in
      QA11X_COSIGN_KEY=*|COSIGN_PASSWORD=*|QA11X_ATTESTATION_KEY=*) PASS_ENVS+=("${ev}") ;;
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

# Remap container mount paths (/qa-core, /ci-tmp, /run/qa11x-cosign.key, /app/.agents/artifacts, /app)
remapped=()
for tok in "${cmd[@]}"; do
  case "${tok}" in
    /qa-core/core | /qa-core/core/*)
      [ -n "${QA_CORE_HOST}" ] && tok="${QA_CORE_HOST}${tok#/qa-core/core}"
      ;;
    /qa-core | /qa-core/*)
      [ -n "${QA_CORE_HOST}" ] && tok="${QA_CORE_HOST}${tok#/qa-core}"
      ;;
    /ci-tmp | /ci-tmp/*)
      [ -n "${CI_TMP_HOST}" ] && tok="${CI_TMP_HOST}${tok#/ci-tmp}"
      ;;
    /run/qa11x-cosign.key)
      [ -n "${COSIGN_KEY_HOST}" ] && tok="${COSIGN_KEY_HOST}"
      ;;
    /app/.agents/artifacts | /app/.agents/artifacts/*)
      [ -n "${ARTIFACTS_HOST}" ] && tok="${ARTIFACTS_HOST}${tok#/app/.agents/artifacts}"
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
    if [ -n "${QA_CORE_HOST}" ]; then
      exec env -u QA11X_COSIGN_KEY -u COSIGN_PASSWORD -u QA11X_ATTESTATION_KEY \
        ${PASS_ENVS[@]+"${PASS_ENVS[@]}"} \
        PYTHONPATH="$(dirname "${QA_CORE_HOST}")" /usr/bin/python3 "${remapped[@]:1}"
    fi
    exec env -u QA11X_COSIGN_KEY -u COSIGN_PASSWORD -u QA11X_ATTESTATION_KEY \
      ${PASS_ENVS[@]+"${PASS_ENVS[@]}"} \
      /usr/bin/python3 "${remapped[@]:1}"
    ;;
  sh)
    if [[ "${remapped[*]}" == *"graphify extract"* ]]; then
      if [ "${MOCK_GRAPHIFY_OK:-1}" = "1" ]; then
        mkdir -p "${APP_HOST}/graphify-out"
        printf '{"nodes":[],"edges":[]}\n' >"${APP_HOST}/graphify-out/graph.json"
      fi
      exit 0
    fi
    exec env -u QA11X_COSIGN_KEY -u COSIGN_PASSWORD -u QA11X_ATTESTATION_KEY \
      ${PASS_ENVS[@]+"${PASS_ENVS[@]}"} sh "${remapped[@]:1}"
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
    if [ -n "${MOCK_PNPM_LOG:-}" ]; then
      printf '%s\n' "${remapped[*]}" >>"${MOCK_PNPM_LOG}"
    fi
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
          "version": "3.23.1",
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

@test "REQ-002 / QA-GIT-MODE-01: core/qa-11x-ci-runner.sh tiene permiso +x en disco y modo 100755 en Git" {
  [ -x "${RUNNER}" ]
  if git -C "${REPO_ROOT}" ls-files --error-unmatch core/qa-11x-ci-runner.sh >/dev/null 2>&1; then
    run git -C "${REPO_ROOT}" ls-files --stage core/qa-11x-ci-runner.sh
    assert_success
    assert_output --partial "100755"
  fi
}

@test "REQ-002 CLI: --help responde 0 y rechaza flags, tier, lang, export-format, base-ref, workdir e imagen sin @sha256" {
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

  run bash "${RUNNER}" --python-image "sinfallas/base-python-uv:3.15"
  assert_failure 1
  assert_output --partial "@sha256:"

  run bash "${RUNNER}" --node-image "BAD!IMAGE"
  assert_failure 1
  assert_output --partial "Invalid Docker image"
}

@test "REQ-001 / REQ-002 GitLab CI: docs-only ejecuta sync_governance y emite ci_gate_result.json 1.0.0" {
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

  run /usr/bin/python3 -c 'import json,sys; d=json.load(open(sys.argv[1])); assert d["schema_version"]=="1.0.0" and d["provider"]=="gitlab" and d["blast_plan_tier"]=="docs-only" and d["estimated_savings_pct"]==85 and d["verdict"]=="PASS"; print("JSON_100_OK")' \
    "${WORK_REPO}/.agents/artifacts/ci_gate_result.json"
  assert_success
  assert_output --partial "JSON_100_OK"
}

@test "REQ-002 / REQ-004 GitLab CI: pr-targeted emite SAST, Code Quality, cobertura y JUnit reales" {
  init_git_repo "${WORK_REPO}"
  local before_sha
  before_sha="$(git -C "${WORK_REPO}" rev-parse HEAD)"

  mkdir -p "${WORK_REPO}/src" "${WORK_REPO}/mcp-server/dist" "${WORK_REPO}/.agents/.cache/coverage"
  printf 'print("hi")\n' >"${WORK_REPO}/src/app.py"
  printf '// stub\n' >"${WORK_REPO}/mcp-server/dist/index.js"
  printf 'qa-lint:\n\t@echo "qa-lint passed"\n' >"${WORK_REPO}/Makefile"
  printf '<coverage lines-valid="50" lines-covered="49" branches-valid="20" branches-covered="19"/>\n' >"${WORK_REPO}/.agents/.cache/coverage/cobertura.xml"
  printf '<testsuite tests="12" failures="0" errors="0" skipped="0"/>\n' >"${WORK_REPO}/.agents/.cache/coverage/junit.xml"
  printf '{"statements":[]}\n' >"${WORK_REPO}/policy.openvex.json"
  git -C "${WORK_REPO}" add src/app.py Makefile
  git -C "${WORK_REPO}" commit -m "feat: add app" >/dev/null 2>&1

  run env PATH="${FAKE_BIN}:${PATH}" \
    GITLAB_CI=true CI_COMMIT_BEFORE_SHA="${before_sha}" \
    MOCK_SARIF_FIXTURE="${SARIF_FIXTURE}" \
    bash -c "cd '${WORK_REPO}' && bash '${RUNNER}' --export-format auto --openvex-file policy.openvex.json"
  assert_success
  assert_output --partial "qa-lint passed"

  [ -s "${WORK_REPO}/.agents/artifacts/gl-sast-report.json" ]
  [ -s "${WORK_REPO}/.agents/artifacts/gl-code-quality-report.json" ]

  run /usr/bin/python3 -c 'import json,sys; d=json.load(open(sys.argv[1])); assert d["version"]=="15.2.5" and d["vulnerabilities"][0]["severity"]=="Critical"; q=json.load(open(sys.argv[2])); assert q[0]["severity"]=="blocker" and len(q[0]["fingerprint"])==64; g=json.load(open(sys.argv[3])); assert g["schema_version"]=="1.0.0" and g["coverage"]["line_pct"]==98.0 and g["tests"]["total"]==12; print("GL_OK")' \
    "${WORK_REPO}/.agents/artifacts/gl-sast-report.json" \
    "${WORK_REPO}/.agents/artifacts/gl-code-quality-report.json" \
    "${WORK_REPO}/.agents/artifacts/ci_gate_result.json"
  assert_success
  assert_output --partial "GL_OK"

  # Scheduled GitLab pipeline => nightly-full + explicit --coverage-file / --junit-file + standalone metrics-summary.md
  run env PATH="${FAKE_BIN}:${PATH}" \
    GITLAB_CI=true CI_PIPELINE_SOURCE=schedule \
    MOCK_SARIF_FIXTURE="${SARIF_FIXTURE}" \
    bash -c "cd '${WORK_REPO}' && bash '${RUNNER}' --export-format none --coverage-file .agents/.cache/coverage/cobertura.xml --junit-file .agents/.cache/coverage/junit.xml"
  assert_success
  assert_output --partial "Path: nightly-full"
  run cat "${WORK_REPO}/.agents/artifacts/PR_VERDICT.md"
  assert_output --partial "Coverage & Test Summary"
}

@test "REQ-001 / REQ-004 Azure DevOps: propaga exit 1, emite ##vso[task.logissue] y CodeAnalysisLogs SARIF" {
  init_git_repo "${WORK_REPO}"
  git -C "${WORK_REPO}" checkout -b feature/az >/dev/null 2>&1
  mkdir -p "${WORK_REPO}/node_modules/.bin"
  printf '{"name":"az-demo","scripts":{"lint":"eslint ."}}\n' >"${WORK_REPO}/package.json"
  git -C "${WORK_REPO}" add package.json
  git -C "${WORK_REPO}" commit -m "feat: add package" >/dev/null 2>&1

  mkdir -p "${WORK_REPO}/.agents/artifacts"
  cp "${SARIF_FIXTURE}" "${WORK_REPO}/.agents/artifacts/qa-11x-audit.sarif"

  git -C "${WORK_REPO}" update-ref refs/remotes/origin/main "$(git -C "${WORK_REPO}" rev-parse main)"
  run env PATH="${FAKE_BIN}:${PATH}" \
    TF_BUILD=True SYSTEM_PULLREQUEST_TARGETBRANCH="refs/heads/main" \
    QA_OFFLINE=1 MOCK_LINT_RC=1 \
    bash -c "cd '${WORK_REPO}' && bash '${RUNNER}'"
  assert_failure 1
  assert_output --partial "##vso[task.logissue type=error;sourcepath=src/pipeline.yml;"
  [ -s "${WORK_REPO}/.agents/artifacts/code-analysis-logs/qa-11x-audit.sarif" ]

  run cat "${WORK_REPO}/.agents/artifacts/ci_gate_result.json"
  assert_success
  assert_output --partial '"schema_version": "1.0.0"'
  assert_output --partial '"provider": "azure"'
  assert_output --partial '"verdict": "FAIL"'
  assert_output --partial '"exit_code": 1'

  run cat "${WORK_REPO}/.agents/artifacts/PR_VERDICT.md"
  assert_success
  assert_output --partial "**FAIL**"
  assert_output --partial "SARIF Findings Summary"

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

@test "REQ-001 / REQ-002 Bitbucket Pipelines: sin node_modules emite SKIPPED y bb-code-insights.json" {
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

  printf '{"tier":"starter","lang":"es"}\n' >"${WORK_REPO}/.qa-11x.json"
  run env PATH="${FAKE_BIN}:${PATH}" BITBUCKET_BUILD_NUMBER=43 \
    bash -c "cd '${WORK_REPO}' && bash '${RUNNER}'"
  assert_success
  assert_output --partial "Tier: starter"
}

@test "REQ-002 / REQ-004 / REQ-007 Forgejo / GitHub / Local: blast targets, R1 attestation, ::error y enterprise" {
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
pathlib.Path(out).write_text(
    "tier=pr-targeted\n"
    "estimated_savings_pct=60\n"
    "run_backend=true\n"
    "run_frontend=true\n"
    "run_mobile=true\n"
    "run_mcp=true\n"
    "run_ai_offline=true\n"
    "run_meta_qa=true\n"
    "validate_calm=true\n"
    "run_full_regression=true\n",
    encoding="utf-8",
)
EOF

  cat >"${WORK_REPO}/.agents/scripts/generate_pr_verdict.py" <<'EOF'
import hashlib, json, pathlib
p = pathlib.Path(".agents/artifacts/pr_verdict_attestation.json")
p.parent.mkdir(parents=True, exist_ok=True)
core = {"schema_version": 1, "manifest_sha256": None, "verdict": "APTO PARA MERGE"}
canon = json.dumps(core, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
core["attestation_sha256"] = hashlib.sha256(canon.encode()).hexdigest()
p.write_text(json.dumps(core), encoding="utf-8")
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

  local pnpm_log="${BATS_TEST_TMPDIR}/pnpm_dlx.log"
  : >"${pnpm_log}"

  # First run without Makefile => blast selected targets trigger SKIPPED cleanly
  run env PATH="${FAKE_BIN}:${PATH}" \
    FORGEJO_ACTIONS=true GITHUB_EVENT_NAME=pull_request_target \
    PR_BASE_SHA="${base_sha}" PR_HEAD_SHA="${head_sha}" \
    GITHUB_OUTPUT="${gh_out}" GITHUB_STEP_SUMMARY="${gh_sum}" \
    MOCK_PNPM_DLX_OK=0 MOCK_PNPM_LOG="${pnpm_log}" MOCK_SARIF_FIXTURE="${SARIF_FIXTURE}" \
    bash -c "cd '${WORK_REPO}' && bash '${RUNNER}' --tier enterprise --python-image '${PINNED_PY}' --node-image '${PINNED_NODE}' --graphify-image '${PINNED_GRAPHIFY}' --event pull_request_target"
  assert_success
  assert_output --partial "calm script ok"
  assert_output --partial "certify script ok"
  assert_output --partial "::error file=src/pipeline.yml,line=14"
  assert_output --partial "Selected blast targets"

  run cat "${pnpm_log}"
  assert_success
  assert_output --partial "@sinfallas/mcp-qa-11x@3.24.0"

  run cat "${gh_out}"
  assert_success
  assert_output --partial "provider=forgejo"
  assert_output --partial "tier=enterprise"
  assert_output --partial "estimated-savings-pct=60"
  assert_output --partial "graph=PASS"
  assert_output --partial "verdict=SKIPPED"
  assert_output --partial "cosign-bundle-present=false"

  run cat "${gh_sum}"
  assert_success
  assert_output --partial "PR Verdict SHA-256"

  # Run with Makefile targets: qa-unit passes, qa-frontend returns exit 20 (SKIPPED), qa-mcp fails (exit 1)
  cat >"${WORK_REPO}/Makefile" <<'EOF'
qa-lint:
	@echo "lint ok"
qa-unit:
	@echo "blast qa-unit ok"
qa-frontend:
	@exit 20
validate-calm:
	@echo "make calm ok"
certify:
	@echo "9/10 PASS, 1 SKIPPED, 0 FAIL"
EOF
  run env PATH="${FAKE_BIN}:${PATH}" \
    GITHUB_ACTIONS=true GITHUB_BASE_REF=main QA_OFFLINE=1 \
    bash -c "cd '${WORK_REPO}' && bash '${RUNNER}' --tier enterprise"
  assert_success
  assert_output --partial "blast qa-unit ok"
  assert_output --partial "make calm ok"
  run cat "${WORK_REPO}/.agents/artifacts/ci_gate_result.json"
  assert_output --partial '"provider": "github"'
  assert_output --partial '"verdict": "SKIPPED"'

  # Blast selected test failure propagates exit 1 without masking
  printf '\nqa-mcp:\n\t@exit 1\n' >>"${WORK_REPO}/Makefile"
  run env PATH="${FAKE_BIN}:${PATH}" \
    GITHUB_ACTIONS=true GITHUB_BASE_REF=main QA_OFFLINE=1 \
    bash -c "cd '${WORK_REPO}' && bash '${RUNNER}' --tier standard"
  assert_failure 1

  # Enterprise fallback: mcp-server/dist/index.js certify --offline & unavailable certify + local empty diff
  rm -f "${WORK_REPO}/Makefile" "${WORK_REPO}/.agents/scripts/certify_task_completion.sh" \
    "${WORK_REPO}/.agents/scripts/select_tests_by_blast_radius.py" \
    "${WORK_REPO}/.agents/artifacts/pr_verdict_attestation.json" \
    "${WORK_REPO}/.agents/scripts/generate_pr_verdict.py"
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

@test "Step 20B: auto-discovers .agents/.cache/mutation_summary.json and supports --mutation-summary" {
  local mut_repo="${BATS_TEST_TMPDIR}/mut_repo"
  mkdir -p "${mut_repo}/.agents/.cache"
  git -C "${mut_repo}" init -b main >/dev/null 2>&1
  printf '{"schema_version":"1.0","mutation_mode":"incremental","mutation_msi_pct":91.5,"status":"PASSED"}\n' \
    >"${mut_repo}/.agents/.cache/mutation_summary.json"

  run env PATH="${FAKE_BIN}:${PATH}" QA_OFFLINE=1 \
    bash -c "cd '${mut_repo}' && bash '${RUNNER}' --tier enterprise"
  assert_success
  run cat "${mut_repo}/.agents/artifacts/ci_gate_result.json"
  assert_output --partial '"mutation_msi_pct": 91.5'
  assert_output --partial '"mutation_mode": "incremental"'

  printf '{"schema_version":"1.0","mutation_mode":"full","mutation_msi_pct":84.2,"status":"PASSED"}\n' \
    >"${mut_repo}/custom-mut.json"
  run env PATH="${FAKE_BIN}:${PATH}" QA_OFFLINE=1 \
    bash -c "cd '${mut_repo}' && bash '${RUNNER}' --tier enterprise --mutation-summary custom-mut.json"
  assert_success
  run cat "${mut_repo}/.agents/artifacts/ci_gate_result.json"
  assert_output --partial '"mutation_msi_pct": 84.2'
  assert_output --partial '"mutation_mode": "full"'
}

@test "Step 21 (C-02): propaga .cosign.bundle, QA11X_COSIGN_KEY externa y --hub-ingest-script (positivo + fail-closed)" {
  local c_repo="${BATS_TEST_TMPDIR}/cosign_repo"
  mkdir -p "${c_repo}/.agents/scripts" "${c_repo}/.agents/artifacts" "${c_repo}/scripts"
  init_git_repo "${c_repo}"
  printf 'x = 1\n' >"${c_repo}/app.py"
  printf 'qa-lint:\n\t@echo "lint ok"\n' >"${c_repo}/Makefile"
  git -C "${c_repo}" add app.py Makefile
  git -C "${c_repo}" commit -m "feat: add app" >/dev/null 2>&1

  # Mock cosign binary used ONLY by trusted /qa-core/core/sarif_to_ci.py --sign-attestation
  cat >"${FAKE_BIN}/cosign" <<'EOF'
#!/usr/bin/env bash
set -euo pipefail
bundle=""
att=""
while [ "$#" -gt 0 ]; do
  case "$1" in
    --bundle) bundle="$2"; shift 2 ;;
    --key) shift 2 ;;
    --yes|sign-blob) shift ;;
    *) att="$1"; shift ;;
  esac
done
/usr/bin/python3 -c 'import base64,hashlib,json,pathlib,sys
att_bytes=pathlib.Path(sys.argv[1]).read_bytes()
bundle={"mediaType":"application/vnd.dev.sigstore.bundle.v0.3+json","messageSignature":{"messageDigest":{"algorithm":"SHA2_256","digest":base64.b64encode(hashlib.sha256(att_bytes).digest()).decode("ascii")},"signature":base64.b64encode(b"FAKE_TEST_ONLY_COSIGN_SIG").decode("ascii")}}
pathlib.Path(sys.argv[2]).write_text(json.dumps(bundle),encoding="utf-8")' "${att}" "${bundle}"
EOF
  chmod +x "${FAKE_BIN}/cosign"

  # Mock generate_pr_verdict.py MUST NEVER receive QA11X_COSIGN_KEY or QA11X_ATTESTATION_KEY ([CON-02])
  cat >"${c_repo}/.agents/scripts/generate_pr_verdict.py" <<'EOF'
import hashlib, json, os, pathlib, sys
for forbidden in ("QA11X_COSIGN_KEY", "COSIGN_PASSWORD", "QA11X_ATTESTATION_KEY"):
    if os.environ.get(forbidden):
        sys.stderr.write(f"SECURITY BREACH: {forbidden} leaked to PR script\n")
        sys.exit(99)
att_path = pathlib.Path(".agents/artifacts/pr_verdict_attestation.json")
att_path.parent.mkdir(parents=True, exist_ok=True)
core = {"schema_version": 1, "manifest_sha256": None, "verdict": "APTO PARA MERGE"}
canon = json.dumps(core, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
core["attestation_sha256"] = hashlib.sha256(canon.encode()).hexdigest()
att_bytes = (json.dumps(core, indent=2) + "\n").encode("utf-8")
att_path.write_bytes(att_bytes)
EOF

  # Mock Python Hub ingest client recording forwarded CLI arguments
  cat >"${c_repo}/scripts/mock_hub_ingest.py" <<'EOF'
import pathlib, sys
pathlib.Path("hub_py_args.txt").write_text(" ".join(sys.argv[1:]) + "\n", encoding="utf-8")
EOF

  # Mock shell Hub ingest wrapper recording forwarded CLI arguments
  cat >"${c_repo}/scripts/mock-hub-ingest.sh" <<'EOF'
#!/usr/bin/env bash
printf '%s\n' "$*" >hub_sh_args.txt
EOF
  chmod +x "${c_repo}/scripts/mock-hub-ingest.sh"

  cp "${SARIF_FIXTURE}" "${c_repo}/.agents/artifacts/qa-11x-audit.sarif"

  # 1. Valid external QA11X_COSIGN_KEY -> generates & auto-discovers .cosign.bundle + forwards --cosign-bundle to Python Hub ingest
  local ext_key="${BATS_TEST_TMPDIR}/external_cosign.key"
  printf 'FAKE_TEST_ONLY_KEY_MARKER\n' >"${ext_key}"
  local gh_out="${BATS_TEST_TMPDIR}/cosign_gh_out.txt"
  : >"${gh_out}"

  run env PATH="${FAKE_BIN}:${PATH}" QA_OFFLINE=1 \
    QA11X_COSIGN_KEY="${ext_key}" GITHUB_OUTPUT="${gh_out}" \
    QA_HUB_URL="https://hub.example.local" QA_HUB_REPO_SLUG="tecno-consultores/demo" \
    bash -c "cd '${c_repo}' && bash '${RUNNER}' --tier standard --hub-ingest-script scripts/mock_hub_ingest.py"
  assert_success

  run cat "${gh_out}"
  assert_output --partial "cosign-bundle-present=true"
  assert_output --partial "cosign-bundle-path=.agents/artifacts/pr_verdict_attestation.json.cosign.bundle"

  run cat "${c_repo}/.agents/artifacts/PR_VERDICT.md"
  assert_output --partial "| Cosign Sidecar | \`present ("

  run cat "${c_repo}/.agents/artifacts/ci_gate_result.json"
  assert_output --partial ".agents/artifacts/pr_verdict_attestation.json.cosign.bundle"

  run cat "${c_repo}/hub_py_args.txt"
  assert_output --partial "--cosign-bundle .agents/artifacts/pr_verdict_attestation.json.cosign.bundle"
  assert_output --partial "--attestation .agents/artifacts/pr_verdict_attestation.json"
  assert_output --partial "--sarif .agents/artifacts/qa-11x-audit.sarif"
  assert_output --partial "--metadata .qa-11x.json"
  assert_output --partial "--dry-run"

  # 2. Custom --cosign-bundle staged to canonical path (with empty SARIF exports) + shell Hub ingest without --dry-run
  cp "${c_repo}/.agents/artifacts/pr_verdict_attestation.json.cosign.bundle" "${c_repo}/custom.cosign.bundle"
  rm -f "${c_repo}/.agents/artifacts/pr_verdict_attestation.json.cosign.bundle" "${c_repo}/.agents/artifacts/qa-11x-audit.sarif"
  run env PATH="${FAKE_BIN}:${PATH}" QA_OFFLINE=0 QA_HUB_DRY_RUN=0 MOCK_PNPM_DLX_OK=1 \
    QA_HUB_URL="https://hub.example.local" QA_HUB_REPO_SLUG="tecno-consultores/demo" \
    bash -c "cd '${c_repo}' && bash '${RUNNER}' --tier starter --cosign-bundle custom.cosign.bundle --hub-ingest-script scripts/mock-hub-ingest.sh"
  assert_success
  [ -s "${c_repo}/.agents/artifacts/pr_verdict_attestation.json.cosign.bundle" ]
  run cat "${c_repo}/hub_sh_args.txt"
  assert_output --partial "--cosign-bundle .agents/artifacts/pr_verdict_attestation.json.cosign.bundle"
  refute_output --partial "--dry-run"

  # 3. Negative SEC-PATH-01 / fail-closed CLI guards
  run bash -c "cd '${c_repo}' && bash '${RUNNER}' --cosign-bundle ../evil.cosign.bundle"
  assert_failure 1
  assert_output --partial "SEC-PATH-01"

  run bash -c "cd '${c_repo}' && bash '${RUNNER}' --hub-ingest-script /etc/passwd"
  assert_failure 1
  assert_output --partial "SEC-PATH-01"

  # 4. Missing explicit --cosign-bundle fails closed with verdict=FAIL
  run env PATH="${FAKE_BIN}:${PATH}" QA_OFFLINE=1 \
    bash -c "cd '${c_repo}' && bash '${RUNNER}' --tier starter --cosign-bundle missing.cosign.bundle"
  assert_failure 1
  run cat "${c_repo}/.agents/artifacts/ci_gate_result.json"
  assert_output --partial '"verdict": "FAIL"'

  # 5. Malformed empty messageSignature sidecar auto-discovered fails closed
  printf '{"messageSignature":{}}\n' >"${c_repo}/.agents/artifacts/pr_verdict_attestation.json.cosign.bundle"
  run env PATH="${FAKE_BIN}:${PATH}" QA_OFFLINE=1 \
    bash -c "cd '${c_repo}' && bash '${RUNNER}' --tier starter"
  assert_failure 1
  run cat "${c_repo}/.agents/artifacts/ci_gate_result.json"
  assert_output --partial '"verdict": "FAIL"'

  # 6. Symlink target at canonical sidecar path rejected when staging custom --cosign-bundle
  rm -f "${c_repo}/.agents/artifacts/pr_verdict_attestation.json.cosign.bundle"
  ln -s "${c_repo}/custom.cosign.bundle" "${c_repo}/.agents/artifacts/pr_verdict_attestation.json.cosign.bundle"
  run env PATH="${FAKE_BIN}:${PATH}" QA_OFFLINE=1 \
    bash -c "cd '${c_repo}' && bash '${RUNNER}' --tier starter --cosign-bundle custom.cosign.bundle"
  assert_failure 1
  assert_output --partial "Symlink forbidden"
  rm -f "${c_repo}/.agents/artifacts/pr_verdict_attestation.json.cosign.bundle"

  # 7. Missing hub-ingest-script file & missing QA_HUB_URL fail closed
  run env PATH="${FAKE_BIN}:${PATH}" QA_OFFLINE=1 \
    bash -c "cd '${c_repo}' && bash '${RUNNER}' --tier starter --hub-ingest-script scripts/nope.py"
  assert_failure 1
  assert_output --partial "Invalid hub-ingest-script"

  run env PATH="${FAKE_BIN}:${PATH}" QA_OFFLINE=1 \
    bash -c "cd '${c_repo}' && bash '${RUNNER}' --tier starter --hub-ingest-script scripts/mock_hub_ingest.py"
  assert_failure 1
  assert_output --partial "QA_HUB_URL and QA_HUB_REPO_SLUG"

  # 8. QA11X_COSIGN_KEY missing or inside workspace fails closed (SEC-PATH-01 / SEC-06)
  rm -f "${c_repo}/.agents/artifacts/pr_verdict_attestation.json"
  run env PATH="${FAKE_BIN}:${PATH}" QA_OFFLINE=1 QA11X_COSIGN_KEY="${BATS_TEST_TMPDIR}/no_such.key" \
    bash -c "cd '${c_repo}' && bash '${RUNNER}' --tier starter"
  assert_failure 1
  assert_output --partial "Invalid QA11X_COSIGN_KEY"

  printf 'FAKE_IN_REPO_KEY\n' >"${c_repo}/in_repo.key"
  run env PATH="${FAKE_BIN}:${PATH}" QA_OFFLINE=1 QA11X_COSIGN_KEY="${c_repo}/in_repo.key" \
    bash -c "cd '${c_repo}' && bash '${RUNNER}' --tier starter"
  assert_failure 1
  assert_output --partial "inside workspace forbidden"
}

@test "REQ-002 / L-02 (QA-AI-TOKEN-ECON-01): --help documents --json and --json/QA_OUTPUT_JSON emit compact ANSI-free JSON on PASS and FAIL" {
  run bash "${RUNNER}" --help
  assert_success
  assert_output --partial "--json"
  assert_output --partial "QA_OUTPUT_JSON=1"
  assert_output --partial "./core/qa-11x-ci-runner.sh --tier standard --json"

  local j_repo="${BATS_TEST_TMPDIR}/json_pass_repo"
  mkdir -p "${j_repo}/src" "${j_repo}/.agents/artifacts"
  init_git_repo "${j_repo}"
  printf 'x = 1\n' >"${j_repo}/src/app.py"
  printf 'qa-lint:\n\t@echo "qa-lint stdout noise"\n' >"${j_repo}/Makefile"
  git -C "${j_repo}" add src/app.py Makefile
  git -C "${j_repo}" commit -m "feat: add app for json pass" >/dev/null 2>&1
  cp "${SARIF_FIXTURE}" "${j_repo}/.agents/artifacts/qa-11x-audit.sarif"

  # 1. PASS with --json: stdout is 1 compact ANSI-free JSON line <= 2048 B; progress/annotations go to stderr
  local pass_out="${BATS_TEST_TMPDIR}/json_pass.stdout"
  local pass_err="${BATS_TEST_TMPDIR}/json_pass.stderr"
  run env PATH="${FAKE_BIN}:${PATH}" FORGEJO_ACTIONS=true QA_OFFLINE=1 \
    bash -c 'cd "$1" && bash "$2" --tier standard --export-format summary --json >"$3" 2>"$4"' \
    _ "${j_repo}" "${RUNNER}" "${pass_out}" "${pass_err}"
  assert_success

  run /usr/bin/python3 -c '
import json, pathlib, sys
raw = pathlib.Path(sys.argv[1]).read_text(encoding="utf-8")
lines = raw.splitlines()
assert len(lines) == 1, f"expected 1 stdout line, got {len(lines)}: {raw!r}"
line = lines[0]
assert "\x1b" not in line, "ANSI escape leaked into --json stdout"
assert len(line.encode("utf-8")) <= 2048, f"PASS JSON exceeded 2048 B: {len(line.encode())}"
def no_dups(pairs):
    out = {}
    for k, v in pairs:
        assert k not in out, f"duplicate key {k}"
        out[k] = v
    return out
d = json.loads(line, object_pairs_hook=no_dups)
assert d["schema_version"] == "1.0.0"
assert d["status"] == "PASS"
assert d["exit_code"] == 0
assert d["tier"] == "standard"
assert d["export_format"] == "summary"
assert d["ci_gate_result_path"] == ".agents/artifacts/ci_gate_result.json"
assert "remediation" not in d
assert line == json.dumps(d, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
print("JSON_PASS_OK")
' "${pass_out}"
  assert_success
  assert_output --partial "JSON_PASS_OK"

  run cat "${pass_err}"
  assert_success
  assert_output --partial "[QA-11X | Provider: forgejo | Tier: standard"
  assert_output --partial "qa-lint stdout noise"
  assert_output --partial "::error file=src/pipeline.yml,line=14"

  # 2. PASS with QA_OUTPUT_JSON=1 env var (without --json flag)
  local env_out="${BATS_TEST_TMPDIR}/json_env.stdout"
  local env_err="${BATS_TEST_TMPDIR}/json_env.stderr"
  run env PATH="${FAKE_BIN}:${PATH}" QA_OFFLINE=1 QA_OUTPUT_JSON=1 \
    bash -c 'cd "$1" && bash "$2" --tier standard >"$3" 2>"$4"' \
    _ "${j_repo}" "${RUNNER}" "${env_out}" "${env_err}"
  assert_success

  run /usr/bin/python3 -c '
import json, pathlib, sys
lines = pathlib.Path(sys.argv[1]).read_text(encoding="utf-8").splitlines()
assert len(lines) == 1
line = lines[0]
assert "\x1b" not in line and len(line.encode("utf-8")) <= 2048
d = json.loads(line)
assert d["schema_version"] == "1.0.0" and d["status"] == "PASS" and d["exit_code"] == 0
assert d["tier"] == "standard" and d["export_format"] == "auto"
assert d["ci_gate_result_path"] == ".agents/artifacts/ci_gate_result.json"
assert "remediation" not in d
print("JSON_ENV_OK")
' "${env_out}"
  assert_success
  assert_output --partial "JSON_ENV_OK"

  run cat "${env_err}"
  assert_success
  assert_output --partial "[QA-11X | Provider: local"

  # 3. Runtime FAIL with --json + Azure annotations: stdout stays pure single-line JSON <= 2048 B with remediation
  local j_fail_repo="${BATS_TEST_TMPDIR}/json_fail_repo"
  mkdir -p "${j_fail_repo}/node_modules/.bin" "${j_fail_repo}/.agents/artifacts"
  init_git_repo "${j_fail_repo}"
  printf '{"name":"json-fail","scripts":{"lint":"eslint ."}}\n' >"${j_fail_repo}/package.json"
  git -C "${j_fail_repo}" add package.json
  git -C "${j_fail_repo}" commit -m "feat: add failing package" >/dev/null 2>&1
  cp "${SARIF_FIXTURE}" "${j_fail_repo}/.agents/artifacts/qa-11x-audit.sarif"

  local fail_out="${BATS_TEST_TMPDIR}/json_fail.stdout"
  local fail_err="${BATS_TEST_TMPDIR}/json_fail.stderr"
  run env PATH="${FAKE_BIN}:${PATH}" TF_BUILD=True QA_OFFLINE=1 MOCK_LINT_RC=1 \
    bash -c 'cd "$1" && bash "$2" --tier standard --export-format summary --json >"$3" 2>"$4"' \
    _ "${j_fail_repo}" "${RUNNER}" "${fail_out}" "${fail_err}"
  assert_failure 1

  run /usr/bin/python3 -c '
import json, pathlib, sys
lines = pathlib.Path(sys.argv[1]).read_text(encoding="utf-8").splitlines()
assert len(lines) == 1, f"expected 1 stdout line on FAIL, got {len(lines)}"
line = lines[0]
assert "\x1b" not in line and len(line.encode("utf-8")) <= 2048
d = json.loads(line)
assert d["schema_version"] == "1.0.0"
assert d["status"] == "FAIL"
assert d["exit_code"] == 1
assert d["tier"] == "standard"
assert d["export_format"] == "summary"
assert d["ci_gate_result_path"] == ".agents/artifacts/ci_gate_result.json"
assert isinstance(d["remediation"], str) and len(d["remediation"]) > 0
assert line == json.dumps(d, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
print("JSON_FAIL_OK")
' "${fail_out}"
  assert_success
  assert_output --partial "JSON_FAIL_OK"

  run cat "${fail_err}"
  assert_success
  assert_output --partial "[QA-11X | Provider: azure"
  assert_output --partial "##vso[task.logissue"

  # 4. Early CLI validation FAIL with --json + ANSI/quote/backslash escaping (no ci_gate_result_path)
  local cli_out="${BATS_TEST_TMPDIR}/json_cli.stdout"
  local cli_err="${BATS_TEST_TMPDIR}/json_cli.stderr"
  local evil_tier
  evil_tier="$(printf 'bad\033[31m"\\')"
  run env EVIL_TIER="${evil_tier}" \
    bash -c 'bash "$1" --json --tier "${EVIL_TIER}" >"$2" 2>"$3"' _ "${RUNNER}" "${cli_out}" "${cli_err}"
  assert_failure 1

  run /usr/bin/python3 -c '
import json, pathlib, sys
lines = pathlib.Path(sys.argv[1]).read_text(encoding="utf-8").splitlines()
assert len(lines) == 1
line = lines[0]
assert "\x1b" not in line and len(line.encode("utf-8")) <= 2048
d = json.loads(line)
assert d["schema_version"] == "1.0.0"
assert d["status"] == "FAIL"
assert d["exit_code"] == 1
assert d["tier"] == "bad\"\\"
assert d["export_format"] == "auto"
assert "ci_gate_result_path" not in d
assert isinstance(d["remediation"], str) and "--help" in d["remediation"]
print("JSON_CLI_FAIL_OK")
' "${cli_out}"
  assert_success
  assert_output --partial "JSON_CLI_FAIL_OK"

  run cat "${cli_err}"
  assert_success
  assert_output --partial "ERROR: Unsupported tier"
}

@test "SPEC-CI-V120 REQ-002: Jenkins, CircleCI y Buildkite autodeteccion PR/push y rango diff seguro" {
  init_git_repo "${WORK_REPO}"
  local base_sha
  base_sha="$(git -C "${WORK_REPO}" rev-parse HEAD)"
  git -C "${WORK_REPO}" checkout -b feature/v120 >/dev/null 2>&1
  printf '# docs change\n' >"${WORK_REPO}/docs.md"
  git -C "${WORK_REPO}" add docs.md
  git -C "${WORK_REPO}" commit -m "docs: v120" >/dev/null 2>&1

  # Jenkins PR + push
  run env PATH="${FAKE_BIN}:${PATH}" JENKINS_URL="https://jenkins.invalid" CHANGE_TARGET="main" QA_OFFLINE=1 \
    bash -c "cd '${WORK_REPO}' && bash '${RUNNER}' --export-format summary"
  assert_success
  assert_output --partial "[QA-11X | Provider: jenkins |"

  run env PATH="${FAKE_BIN}:${PATH}" JENKINS_URL="https://jenkins.invalid" QA_OFFLINE=1 \
    bash -c "cd '${WORK_REPO}' && bash '${RUNNER}' --export-format summary"
  assert_success
  assert_output --partial "[QA-11X | Provider: jenkins |"

  # CircleCI PR + push
  run env PATH="${FAKE_BIN}:${PATH}" CIRCLECI="true" CIRCLE_PULL_REQUEST="https://github.com/org/repo/pull/1" \
    CIRCLE_BASE_REVISION="${base_sha}" CIRCLE_SHA1="HEAD" QA_OFFLINE=1 \
    bash -c "cd '${WORK_REPO}' && bash '${RUNNER}' --export-format summary"
  assert_success
  assert_output --partial "[QA-11X | Provider: circleci |"

  run env PATH="${FAKE_BIN}:${PATH}" CIRCLECI="true" QA_OFFLINE=1 \
    bash -c "cd '${WORK_REPO}' && bash '${RUNNER}' --export-format summary"
  assert_success
  assert_output --partial "[QA-11X | Provider: circleci |"

  # Buildkite PR + push
  run env PATH="${FAKE_BIN}:${PATH}" BUILDKITE="true" BUILDKITE_PULL_REQUEST="42" \
    BUILDKITE_PULL_REQUEST_BASE_BRANCH="main" QA_OFFLINE=1 \
    bash -c "cd '${WORK_REPO}' && bash '${RUNNER}' --export-format summary"
  assert_success
  assert_output --partial "[QA-11X | Provider: buildkite |"

  run env PATH="${FAKE_BIN}:${PATH}" BUILDKITE="true" BUILDKITE_PULL_REQUEST="false" QA_OFFLINE=1 \
    bash -c "cd '${WORK_REPO}' && bash '${RUNNER}' --export-format summary"
  assert_success
  assert_output --partial "[QA-11X | Provider: buildkite |"
}
