# SPDX-License-Identifier: MIT
# Copyright (C) 2026 Jesus Palencia <sinfallas@gmail.com> (Creado en Tecno Consultores)
# Embedded offline multi-provider BATS lab (REQ-001, REQ-002, REQ-003, REQ-004, REQ-006).

setup() {
  load '/opt/bats-libs/bats-support/load.bash'
  load '/opt/bats-libs/bats-assert/load.bash'

  REPO_ROOT="$(cd "${BATS_TEST_DIRNAME}/../.." && pwd -P)"
  RUNNER="${REPO_ROOT}/core/qa-11x-ci-runner.sh"
  FIXTURES_DIR="${BATS_TEST_DIRNAME}/fixtures"
  FAKE_BIN="${BATS_TEST_TMPDIR}/bin"
  WORK_REPO="${BATS_TEST_TMPDIR}/repo"
  mkdir -p "${FAKE_BIN}" "${WORK_REPO}"

  unset GITLAB_CI TF_BUILD BITBUCKET_BUILD_NUMBER FORGEJO_ACTIONS GITEA_ACTIONS GITHUB_ACTIONS
  unset CI_PIPELINE_SOURCE CI_MERGE_REQUEST_DIFF_BASE_SHA CI_COMMIT_BEFORE_SHA CI_COMMIT_SHA
  unset BUILD_REASON SYSTEM_PULLREQUEST_TARGETBRANCH BITBUCKET_PR_DESTINATION_BRANCH
  unset GITHUB_EVENT_NAME GITHUB_BASE_REF GITHUB_OUTPUT GITHUB_STEP_SUMMARY PR_BASE_SHA PR_HEAD_SHA
  unset QA_TIER QA_LANG QA_BASE_REF QA_WORKING_DIRECTORY QA_EXPORT_FORMAT QA_EVENT_NAME QA_OFFLINE QA_OUTPUT_JSON
  unset QA_EMIT_ANNOTATIONS QA_COVERAGE_FILE QA_JUNIT_FILE QA_OPENVEX_FILE QA_MUTATION_SUMMARY_FILE
  unset QA11X_COSIGN_BUNDLE QA_COSIGN_BUNDLE_FILE QA11X_COSIGN_KEY COSIGN_PASSWORD
  unset QA_HUB_INGEST_SCRIPT QA_HUB_URL QA_HUB_REPO_SLUG QA_HUB_DRY_RUN HUB_API_TOKEN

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
remapped=()
for tok in "${cmd[@]}"; do
  case "${tok}" in
    /qa-core/core | /qa-core/core/*) [ -n "${QA_CORE_HOST}" ] && tok="${QA_CORE_HOST}${tok#/qa-core/core}" ;;
    /qa-core | /qa-core/*) [ -n "${QA_CORE_HOST}" ] && tok="${QA_CORE_HOST}${tok#/qa-core}" ;;
    /ci-tmp | /ci-tmp/*) [ -n "${CI_TMP_HOST}" ] && tok="${CI_TMP_HOST}${tok#/ci-tmp}" ;;
    /run/qa11x-cosign.key) [ -n "${COSIGN_KEY_HOST}" ] && tok="${COSIGN_KEY_HOST}" ;;
    /app/.agents/artifacts | /app/.agents/artifacts/*) [ -n "${ARTIFACTS_HOST}" ] && tok="${ARTIFACTS_HOST}${tok#/app/.agents/artifacts}" ;;
    /app | /app/*) [ -n "${APP_HOST}" ] && tok="${APP_HOST}${tok#/app}" ;;
  esac
  remapped+=("${tok}")
done
case "${remapped[0]}" in
  python3)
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
    exec env -u QA11X_COSIGN_KEY -u COSIGN_PASSWORD -u QA11X_ATTESTATION_KEY \
      ${PASS_ENVS[@]+"${PASS_ENVS[@]}"} sh "${remapped[@]:1}"
    ;;
  node)
    if [[ "${remapped[*]}" == *"audit --mode security --sarif"* ]]; then
      [ -n "${MOCK_SARIF_FIXTURE:-}" ] && cat "${MOCK_SARIF_FIXTURE}"
    fi
    exit 0
    ;;
  pnpm)
    echo "ERROR: online pnpm dlx must never run under QA_OFFLINE=1" >&2
    exit 99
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
}

init_repo() {
  local dir="$1"
  git -C "${dir}" init -b main >/dev/null 2>&1
  git -C "${dir}" config user.name "QA Lab"
  git -C "${dir}" config user.email "qa-lab@example.com"
  cp "${FIXTURES_DIR}/virgin/README.md" "${dir}/README.md"
  git -C "${dir}" add README.md
  git -C "${dir}" commit -m "chore: init virgin" >/dev/null 2>&1
}

@test "REQ-006 Virgin: repo without .qa-11x.json falls back to standard and emits ci_gate_result 1.0.0" {
  init_repo "${WORK_REPO}"
  printf '\nDocs update\n' >>"${WORK_REPO}/README.md"
  git -C "${WORK_REPO}" add README.md
  git -C "${WORK_REPO}" commit -m "docs: update" >/dev/null 2>&1

  run env PATH="${FAKE_BIN}:${PATH}" QA_OFFLINE=1 \
    bash -c "cd '${WORK_REPO}' && bash '${RUNNER}'"
  assert_success
  assert_output --partial "[QA-11X | Provider: local | Tier: standard | Path: docs-only]"

  run /usr/bin/python3 -c 'import json,sys; d=json.load(open(sys.argv[1])); assert d["schema_version"]=="1.0.0" and d["tier"]=="standard" and d["verdict"]=="PASS"; print("VIRGIN_OK")' \
    "${WORK_REPO}/.agents/artifacts/ci_gate_result.json"
  assert_success
  assert_output --partial "VIRGIN_OK"
}

@test "REQ-002 / REQ-004 / REQ-006 Nominal: all 5 providers emit native formats, annotations, R1 & metrics" {
  init_repo "${WORK_REPO}"
  mkdir -p "${WORK_REPO}/src" "${WORK_REPO}/.agents/artifacts" "${WORK_REPO}/.agents/.cache/coverage"
  printf 'x = 1\n' >"${WORK_REPO}/src/app.py"
  printf 'qa-lint:\n\t@echo "lint ok"\nqa-unit:\n\t@echo "blast unit ok"\n' >"${WORK_REPO}/Makefile"
  cp "${FIXTURES_DIR}/nominal/qa-11x-r6.sarif" "${WORK_REPO}/.agents/artifacts/qa-11x-audit.sarif"
  cp "${FIXTURES_DIR}/nominal/cobertura.xml" "${WORK_REPO}/.agents/.cache/coverage/cobertura.xml"
  cp "${FIXTURES_DIR}/nominal/junit.xml" "${WORK_REPO}/.agents/.cache/coverage/junit.xml"
  /usr/bin/python3 -c 'import base64,hashlib,json,pathlib,sys; core=json.load(open(sys.argv[1])); canon=json.dumps(core,sort_keys=True,separators=(",",":"),ensure_ascii=False); core["attestation_sha256"]=hashlib.sha256(canon.encode()).hexdigest(); att_bytes=json.dumps(core,indent=2).encode("utf-8"); pathlib.Path(sys.argv[2]).write_bytes(att_bytes); bundle={"mediaType":"application/vnd.dev.sigstore.bundle.v0.3+json","messageSignature":{"messageDigest":{"algorithm":"SHA2_256","digest":base64.b64encode(hashlib.sha256(att_bytes).digest()).decode("ascii")},"signature":base64.b64encode(b"FAKE_TEST_ONLY_LAB_SIG").decode("ascii")}}; pathlib.Path(sys.argv[2]+".cosign.bundle").write_text(json.dumps(bundle),encoding="utf-8")' \
    "${FIXTURES_DIR}/nominal/pr_verdict_attestation_core.json" \
    "${WORK_REPO}/.agents/artifacts/pr_verdict_attestation.json"
  git -C "${WORK_REPO}" add src/app.py Makefile
  git -C "${WORK_REPO}" commit -m "feat: code change" >/dev/null 2>&1

  # 1. GitLab
  run env PATH="${FAKE_BIN}:${PATH}" GITLAB_CI=true QA_OFFLINE=1 \
    bash -c "cd '${WORK_REPO}' && bash '${RUNNER}'"
  assert_success
  [ -s "${WORK_REPO}/.agents/artifacts/gl-sast-report.json" ]
  [ -s "${WORK_REPO}/.agents/artifacts/gl-code-quality-report.json" ]

  # 2. Azure DevOps (annotations + CodeAnalysisLogs SARIF staging)
  run env PATH="${FAKE_BIN}:${PATH}" TF_BUILD=True QA_OFFLINE=1 \
    bash -c "cd '${WORK_REPO}' && bash '${RUNNER}'"
  assert_success
  assert_output --partial "##vso[task.logissue type=error;sourcepath=src/db.py;"
  [ -s "${WORK_REPO}/.agents/artifacts/code-analysis-logs/qa-11x-audit.sarif" ]

  # 3. Bitbucket
  run env PATH="${FAKE_BIN}:${PATH}" BITBUCKET_BUILD_NUMBER=7 QA_OFFLINE=1 \
    bash -c "cd '${WORK_REPO}' && bash '${RUNNER}'"
  assert_success
  [ -s "${WORK_REPO}/.agents/artifacts/bb-code-insights.json" ]

  # 4. Forgejo (::error annotations + GITHUB_OUTPUT + Cosign sidecar outputs)
  local gh_out="${BATS_TEST_TMPDIR}/forgejo.out"
  : >"${gh_out}"
  run env PATH="${FAKE_BIN}:${PATH}" FORGEJO_ACTIONS=true GITHUB_OUTPUT="${gh_out}" QA_OFFLINE=1 \
    bash -c "cd '${WORK_REPO}' && bash '${RUNNER}'"
  assert_success
  assert_output --partial "::error file=src/db.py,line=19"
  run cat "${gh_out}"
  assert_output --partial "cosign-bundle-present=true"
  assert_output --partial "cosign-bundle-path=.agents/artifacts/pr_verdict_attestation.json.cosign.bundle"

  # 5. GitHub
  run env PATH="${FAKE_BIN}:${PATH}" GITHUB_ACTIONS=true QA_OFFLINE=1 \
    bash -c "cd '${WORK_REPO}' && bash '${RUNNER}'"
  assert_success
  assert_output --partial "::error file=src/db.py,line=19"

  run /usr/bin/python3 -c 'import json,sys; d=json.load(open(sys.argv[1])); assert d["schema_version"]=="1.0.0" and d["coverage"]["line_pct"]==97.0 and d["tests"]["total"]==42 and len(d["verdict_sha"])==12 and ".cosign.bundle" in d["exports"]; print("NOMINAL_5_OK")' \
    "${WORK_REPO}/.agents/artifacts/ci_gate_result.json"
  assert_success
  assert_output --partial "NOMINAL_5_OK"
}

@test "REQ-001 / REQ-002 / REQ-006 Degraded: rejects unpinned images, traversal workdir, and verifies QA-GIT-MODE-01" {
  [ -x "${RUNNER}" ]
  run bash "${RUNNER}" --python-image "sinfallas/base-python-uv:3.15"
  assert_failure 1
  assert_output --partial "@sha256:"

  run bash "${RUNNER}" --node-image "alpine:latest"
  assert_failure 1
  assert_output --partial "@sha256:"

  run bash "${RUNNER}" --working-directory "../escape"
  assert_failure 1
  assert_output --partial "Invalid working-directory"

  run bash "${RUNNER}" --tier invalid-tier
  assert_failure 1
  assert_output --partial "Unsupported tier"

  run bash "${RUNNER}" --cosign-bundle "../escape.cosign.bundle"
  assert_failure 1
  assert_output --partial "SEC-PATH-01"

  init_repo "${WORK_REPO}"
  mkdir -p "${WORK_REPO}/.agents/artifacts"
  printf '{"messageSignature":{}}\n' >"${WORK_REPO}/.agents/artifacts/pr_verdict_attestation.json.cosign.bundle"
  run env PATH="${FAKE_BIN}:${PATH}" QA_OFFLINE=1 \
    bash -c "cd '${WORK_REPO}' && bash '${RUNNER}' --tier starter"
  assert_failure 1
  run cat "${WORK_REPO}/.agents/artifacts/ci_gate_result.json"
  assert_output --partial '"verdict": "FAIL"'
}

@test "[CON-02] Security hardening: Docker flags enforced, decoy tier ignored, PR script isolated from signing keys" {
  init_repo "${WORK_REPO}"
  mkdir -p "${WORK_REPO}/.agents/scripts" "${WORK_REPO}/.agents/artifacts" "${WORK_REPO}/src"
  printf '{"meta":{"tier":"starter"},"tier":"enterprise","lang":"en"}\n' >"${WORK_REPO}/.qa-11x.json"
  printf 'x = 1\n' >"${WORK_REPO}/src/app.py"
  cat >"${WORK_REPO}/.agents/scripts/generate_pr_verdict.py" <<'EOF'
import hashlib, json, os, pathlib, sys
assert not os.environ.get("QA11X_COSIGN_KEY"), "QA11X_COSIGN_KEY leaked"
assert not os.environ.get("QA11X_ATTESTATION_KEY"), "QA11X_ATTESTATION_KEY leaked"
att = pathlib.Path(".agents/artifacts/pr_verdict_attestation.json")
att.parent.mkdir(parents=True, exist_ok=True)
core = {"schema_version": 1, "manifest_sha256": None, "verdict": "APTO PARA MERGE"}
core["attestation_sha256"] = hashlib.sha256(json.dumps(core, sort_keys=True, separators=(",", ":")).encode()).hexdigest()
att.write_text(json.dumps(core), encoding="utf-8")
EOF
  git -C "${WORK_REPO}" add .qa-11x.json src/app.py
  git -C "${WORK_REPO}" commit -m "feat: add decoy meta tier" >/dev/null 2>&1

  local docker_log="${BATS_TEST_TMPDIR}/docker_contract.log"
  : >"${docker_log}"
  run env PATH="${FAKE_BIN}:${PATH}" MOCK_DOCKER_LOG="${docker_log}" QA_OFFLINE=1 \
    QA11X_ATTESTATION_KEY="ephemeral-hmac-secret-test-key-32b" \
    bash -c "cd '${WORK_REPO}' && bash '${RUNNER}'"
  assert_success
  assert_output --partial "Tier: enterprise"
  run cat "${docker_log}"
  assert_output --partial "--read-only"
  assert_output --partial "--tmpfs /tmp:rw,noexec,nosuid,nodev"
  assert_output --partial "--pids-limit="
  assert_output --partial "--memory="
  assert_output --partial "--cpus="
  # Verify PR verdict generation ran without QA11X_ATTESTATION_KEY and trusted signer ran separately
  run grep "generate_pr_verdict.py" "${docker_log}"
  assert_success
  refute_output --partial "QA11X_ATTESTATION_KEY"
  run grep -- "--sign-attestation" "${docker_log}"
  assert_success
}
