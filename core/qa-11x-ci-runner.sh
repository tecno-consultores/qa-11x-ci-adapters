#!/usr/bin/env bash
# SPDX-License-Identifier: MIT
# Copyright (C) 2026 Jesus Palencia <sinfallas@gmail.com> (Creado en Tecno Consultores)
#
# Shared Verification-Only QA-11X CI runner (Rule Zero ephemeral non-root Docker).
# Mirrors .github/actions/qa-11x-pr-check 1:1 across GitLab, Azure, Bitbucket, Forgejo, GitHub, and local runs.

set -euo pipefail
export LC_ALL=C

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd -P)"

DEFAULT_PYTHON_IMAGE="sinfallas/base-python-uv:3.15@sha256:b7b2fe03853e3e26229d3f61bb0a92ccfae3251b450eb402cd5f9c57e0e530f7"
DEFAULT_NODE_IMAGE="sinfallas/base-node-ionic:26@sha256:3349056a95914ff0d8ea2373ef21f9519d2350c5fbf14cbc99b5b87b1904ccf9"
DEFAULT_GRAPHIFY_IMAGE="sinfallas/remote-graphify@sha256:25519c837d7a772de97928565ea9765ad3b87230a7c2d5160dc3f87e6065692c"
MCP_QA_11X_PKG="@sinfallas/mcp-qa-11x@3.20.1"

INPUT_TIER="${QA_TIER:-${INPUT_TIER:-auto}}"
INPUT_LANG="${QA_LANG:-${INPUT_LANG:-auto}}"
INPUT_BASE_REF="${QA_BASE_REF:-${INPUT_BASE_REF:-main}}"
INPUT_WORKDIR="${QA_WORKING_DIRECTORY:-${INPUT_WORKDIR:-.}}"
INPUT_PYTHON_IMAGE="${QA_PYTHON_IMAGE:-${INPUT_PYTHON_IMAGE:-${DEFAULT_PYTHON_IMAGE}}}"
INPUT_NODE_IMAGE="${QA_NODE_IMAGE:-${INPUT_NODE_IMAGE:-${DEFAULT_NODE_IMAGE}}}"
INPUT_GRAPHIFY_IMAGE="${QA_GRAPHIFY_IMAGE:-${INPUT_GRAPHIFY_IMAGE:-${DEFAULT_GRAPHIFY_IMAGE}}}"
INPUT_EVENT="${QA_EVENT_NAME:-${EVENT_NAME:-}}"
EXPORT_FORMAT="${QA_EXPORT_FORMAT:-auto}"
INPUT_COVERAGE_FILE="${QA_COVERAGE_FILE:-}"
INPUT_JUNIT_FILE="${QA_JUNIT_FILE:-}"
INPUT_OPENVEX_FILE="${QA_OPENVEX_FILE:-}"
INPUT_MUTATION_SUMMARY_FILE="${QA_MUTATION_SUMMARY_FILE:-}"

usage() {
  cat <<'EOF'
Usage: qa-11x-ci-runner.sh [options]
  --tier <auto|starter|standard|enterprise>
  --lang <auto|en|es>
  --base-ref <git-ref>
  --working-directory <relative-path>
  --python-image <image@sha256:64-hex>
  --node-image <image@sha256:64-hex>
  --graphify-image <image@sha256:64-hex>
  --event <pull_request|push|schedule|workflow_dispatch>
  --export-format <auto|none|gitlab|bitbucket|summary>
  --coverage-file <relative-path>
  --junit-file <relative-path>
  --openvex-file <relative-path>
  --mutation-summary <relative-path>
  --help

Exit codes:
  0  Verification gates passed (or --help)
  1  Gate failure, invalid input, or security violation

Examples:
  ./core/qa-11x-ci-runner.sh --tier enterprise --export-format summary
  ./core/qa-11x-ci-runner.sh --mutation-summary .agents/.cache/mutation_summary.json
EOF
}

parse_args() {
  while [ "$#" -gt 0 ]; do
    case "$1" in
      --tier)
        INPUT_TIER="${2:?missing value for --tier}"
        shift 2
        ;;
      --lang)
        INPUT_LANG="${2:?missing value for --lang}"
        shift 2
        ;;
      --base-ref)
        INPUT_BASE_REF="${2:?missing value for --base-ref}"
        shift 2
        ;;
      --working-directory)
        INPUT_WORKDIR="${2:?missing value for --working-directory}"
        shift 2
        ;;
      --python-image)
        INPUT_PYTHON_IMAGE="${2:?missing value for --python-image}"
        shift 2
        ;;
      --node-image)
        INPUT_NODE_IMAGE="${2:?missing value for --node-image}"
        shift 2
        ;;
      --graphify-image)
        INPUT_GRAPHIFY_IMAGE="${2:?missing value for --graphify-image}"
        shift 2
        ;;
      --event)
        INPUT_EVENT="${2:?missing value for --event}"
        shift 2
        ;;
      --export-format)
        EXPORT_FORMAT="${2:?missing value for --export-format}"
        shift 2
        ;;
      --coverage-file)
        INPUT_COVERAGE_FILE="${2:?missing value for --coverage-file}"
        shift 2
        ;;
      --junit-file)
        INPUT_JUNIT_FILE="${2:?missing value for --junit-file}"
        shift 2
        ;;
      --openvex-file)
        INPUT_OPENVEX_FILE="${2:?missing value for --openvex-file}"
        shift 2
        ;;
      --mutation-summary)
        INPUT_MUTATION_SUMMARY_FILE="${2:?missing value for --mutation-summary}"
        shift 2
        ;;
      --help | -h)
        usage
        exit 0
        ;;
      *)
        printf 'ERROR: Unknown option %s\n' "$1" >&2
        exit 1
        ;;
    esac
  done
}

validate_git_ref() {
  local ref="$1"
  [[ "${ref}" =~ ^[A-Za-z0-9._/][A-Za-z0-9._/-]*$ ]] && [[ "${ref}" != *".."* ]]
}

validate_inputs() {
  case "${INPUT_TIER}" in
    auto | starter | standard | enterprise) ;;
    *)
      printf "ERROR: Unsupported tier '%s'. Allowed: auto | starter | standard | enterprise.\n" "${INPUT_TIER}" >&2
      exit 1
      ;;
  esac
  case "${INPUT_LANG}" in
    auto | en | es) ;;
    *)
      printf "ERROR: Unsupported lang '%s'. Allowed: auto | en | es.\n" "${INPUT_LANG}" >&2
      exit 1
      ;;
  esac
  case "${EXPORT_FORMAT}" in
    auto | none | gitlab | bitbucket | summary) ;;
    *)
      printf "ERROR: Unsupported export-format '%s'.\n" "${EXPORT_FORMAT}" >&2
      exit 1
      ;;
  esac
  if ! validate_git_ref "${INPUT_BASE_REF}"; then
    printf "ERROR: Invalid base-ref '%s'.\n" "${INPUT_BASE_REF}" >&2
    exit 1
  fi
  if [[ "${INPUT_WORKDIR}" == -* ]] || [[ "${INPUT_WORKDIR}" == /* ]] || [[ "${INPUT_WORKDIR}" == *".."* ]] || [ ! -d "${INPUT_WORKDIR}" ] || [ -L "${INPUT_WORKDIR}" ]; then
    printf "ERROR: Invalid working-directory '%s'.\n" "${INPUT_WORKDIR}" >&2
    exit 1
  fi
  local real_root real_work
  real_root="$(pwd -P)"
  real_work="$(cd "${INPUT_WORKDIR}" && pwd -P)"
  case "${real_work}" in
    "${real_root}" | "${real_root}/"*) ;;
    *)
      printf "ERROR: working-directory escapes workspace root: '%s'.\n" "${INPUT_WORKDIR}" >&2
      exit 1
      ;;
  esac
  local image_re='^[a-z0-9][a-z0-9._/-]*(:[A-Za-z0-9_.-]+)?@sha256:[0-9a-f]{64}$'
  if [[ ! "${INPUT_PYTHON_IMAGE}" =~ ${image_re} ]] || [[ ! "${INPUT_NODE_IMAGE}" =~ ${image_re} ]] || [[ ! "${INPUT_GRAPHIFY_IMAGE}" =~ ${image_re} ]]; then
    printf 'ERROR: Invalid Docker image specification (expected immutable @sha256:<64-hex> digest).\n' >&2
    exit 1
  fi
}

detect_provider() {
  if [ -n "${GITLAB_CI:-}" ] && [ "${GITLAB_CI}" != "false" ]; then
    printf 'gitlab\n'
  elif [ -n "${TF_BUILD:-}" ] && [ "${TF_BUILD}" != "false" ] && [ "${TF_BUILD}" != "False" ]; then
    printf 'azure\n'
  elif [ -n "${BITBUCKET_BUILD_NUMBER:-}" ]; then
    printf 'bitbucket\n'
  elif { [ -n "${FORGEJO_ACTIONS:-}" ] && [ "${FORGEJO_ACTIONS}" != "false" ]; } || { [ -n "${GITEA_ACTIONS:-}" ] && [ "${GITEA_ACTIONS}" != "false" ]; }; then
    printf 'forgejo\n'
  elif [ -n "${GITHUB_ACTIONS:-}" ] && [ "${GITHUB_ACTIONS}" != "false" ]; then
    printf 'github\n'
  else
    printf 'local\n'
  fi
}

detect_event_name() {
  local provider="$1"
  local ev="${INPUT_EVENT}"
  if [ -z "${ev}" ]; then
    case "${provider}" in
      gitlab)
        if [ "${CI_PIPELINE_SOURCE:-}" = "schedule" ]; then
          ev="schedule"
        elif [ -n "${CI_MERGE_REQUEST_DIFF_BASE_SHA:-}" ] || [ "${CI_PIPELINE_SOURCE:-}" = "merge_request_event" ]; then
          ev="pull_request"
        else
          ev="push"
        fi
        ;;
      azure)
        if [ "${BUILD_REASON:-}" = "Schedule" ]; then
          ev="schedule"
        elif [ "${BUILD_REASON:-}" = "Manual" ]; then
          ev="workflow_dispatch"
        elif [ -n "${SYSTEM_PULLREQUEST_TARGETBRANCH:-}" ]; then
          ev="pull_request"
        else
          ev="push"
        fi
        ;;
      bitbucket)
        if [ -n "${BITBUCKET_PR_DESTINATION_BRANCH:-}" ]; then
          ev="pull_request"
        else
          ev="push"
        fi
        ;;
      forgejo | github)
        ev="${GITHUB_EVENT_NAME:-pull_request}"
        ;;
      *)
        ev="pull_request"
        ;;
    esac
  fi
  case "${ev}" in
    pull_request_target | merge_group) ev="pull_request" ;;
  esac
  printf '%s\n' "${ev}"
}

resolve_effective_config() {
  EFFECTIVE_TIER="${INPUT_TIER}"
  if [ "${EFFECTIVE_TIER}" = "auto" ]; then
    EFFECTIVE_TIER="standard"
    if [ -f ".qa-11x.json" ]; then
      local cfg_tier
      cfg_tier="$(sed -nE 's/.*"tier"[[:space:]]*:[[:space:]]*"(starter|standard|enterprise)".*/\1/p' .qa-11x.json | head -n 1 || true)"
      [ -n "${cfg_tier}" ] && EFFECTIVE_TIER="${cfg_tier}"
    fi
  fi
  EFFECTIVE_LANG="${INPUT_LANG}"
  if [ "${EFFECTIVE_LANG}" = "auto" ] && [ -f ".qa-11x.json" ]; then
    local cfg_lang
    cfg_lang="$(sed -nE 's/.*"lang"[[:space:]]*:[[:space:]]*"(auto|en|es)".*/\1/p' .qa-11x.json | head -n 1 || true)"
    [ -n "${cfg_lang}" ] && EFFECTIVE_LANG="${cfg_lang}"
  fi
}

diff_between_refs() {
  local base_ref="$1"
  local head_ref="$2"
  local out_file="$3"
  validate_git_ref "${base_ref}" || return 1
  validate_git_ref "${head_ref}" || return 1
  git -c core.quotePath=false diff --relative --name-only "${base_ref}...${head_ref}" >"${out_file}" 2>/dev/null ||
    git -c core.quotePath=false diff --relative --name-only "${base_ref}" "${head_ref}" >"${out_file}" 2>/dev/null || true
}

diff_against_branch() {
  local branch="$1"
  local out_file="$2"
  if git rev-parse --verify "origin/${branch}" >/dev/null 2>&1; then
    diff_between_refs "origin/${branch}" "HEAD" "${out_file}"
  elif git rev-parse --verify "${branch}" >/dev/null 2>&1; then
    diff_between_refs "${branch}" "HEAD" "${out_file}"
  fi
}

resolve_provider_diff() {
  local provider="$1"
  local norm_event="$2"
  local out_file="$3"
  : >"${out_file}"

  case "${provider}" in
    gitlab)
      if [ -n "${CI_MERGE_REQUEST_DIFF_BASE_SHA:-}" ]; then
        diff_between_refs "${CI_MERGE_REQUEST_DIFF_BASE_SHA}" "${CI_COMMIT_SHA:-HEAD}" "${out_file}"
      elif [ -n "${CI_COMMIT_BEFORE_SHA:-}" ] && [ "${CI_COMMIT_BEFORE_SHA}" != "0000000000000000000000000000000000000000" ]; then
        diff_between_refs "${CI_COMMIT_BEFORE_SHA}" "${CI_COMMIT_SHA:-HEAD}" "${out_file}"
      fi
      ;;
    azure)
      if [ -n "${SYSTEM_PULLREQUEST_TARGETBRANCH:-}" ]; then
        diff_against_branch "${SYSTEM_PULLREQUEST_TARGETBRANCH#refs/heads/}" "${out_file}"
      fi
      ;;
    bitbucket)
      if [ -n "${BITBUCKET_PR_DESTINATION_BRANCH:-}" ]; then
        diff_against_branch "${BITBUCKET_PR_DESTINATION_BRANCH}" "${out_file}"
      fi
      ;;
    forgejo | github)
      if [ -n "${PR_BASE_SHA:-}" ] && [ -n "${PR_HEAD_SHA:-}" ]; then
        diff_between_refs "${PR_BASE_SHA}" "${PR_HEAD_SHA}" "${out_file}"
      elif [ -n "${GITHUB_BASE_REF:-}" ]; then
        diff_against_branch "${GITHUB_BASE_REF}" "${out_file}"
      fi
      ;;
  esac

  if [ ! -s "${out_file}" ] && [ "${norm_event}" = "pull_request" ]; then
    diff_against_branch "${INPUT_BASE_REF}" "${out_file}"
  fi
  if [ ! -s "${out_file}" ] && [ "${norm_event}" != "schedule" ] && [ "${norm_event}" != "workflow_dispatch" ]; then
    if git rev-parse --verify HEAD~1 >/dev/null 2>&1; then
      git -c core.quotePath=false diff --relative --name-only HEAD~1..HEAD >"${out_file}" 2>/dev/null || true
    fi
  fi
}

count_non_doc_files() {
  awk 'NF && ($0 ~ /^(\.agents|catalogs)\// || $0 ~ /^(AGENTS|AI_MASTER_PROMPT(\.es)?|SECURITY(\.es)?)\.md$/ || $0 == "llms.txt" || $0 ~ /^(python|fastapi|node-backend|vue3|react-frontend|bash-scripts|php|mobile-appium|ai-evals|vibe-rescue|dotnet|java|go|flutter|rust)\/README(\.es)?\.md$/ || ($0 !~ /\.md$/ && $0 !~ /^docs\//)) { c++ } END { print c + 0 }' "$1"
}

run_python_ro() {
  docker run --rm --restart=no --network none --cap-drop=ALL \
    --security-opt=no-new-privileges:true \
    -u "$(id -u):$(id -g)" \
    -e HOME=/tmp \
    -e PYTHONDONTWRITEBYTECODE=1 \
    -v "$(pwd):/app:ro" \
    -w /app \
    "${INPUT_PYTHON_IMAGE}" \
    "$@"
}

parse_blast_selected_targets() {
  local blast_out="$1"
  BLAST_TARGETS=()
  local key val target existing seen
  while IFS='=' read -r key val; do
    [ "${val}" = "true" ] || continue
    target=""
    case "${key}" in
      run_full_regression | run_backend) target="qa-unit" ;;
      run_frontend) target="qa-frontend" ;;
      run_mobile) target="qa-mobile" ;;
      run_mcp) target="qa-mcp" ;;
      run_ai_offline) target="qa-ai-offline" ;;
      run_meta_qa) target="qa-meta" ;;
      validate_calm) target="validate-calm" ;;
    esac
    if [ -n "${target}" ]; then
      seen=0
      for existing in "${BLAST_TARGETS[@]}"; do
        [ "${existing}" = "${target}" ] && seen=1
      done
      if [ "${seen}" -eq 0 ]; then
        BLAST_TARGETS+=("${target}")
      fi
    fi
  done <"${blast_out}"
}

compute_blast_plan() {
  local norm_event="$1"
  local changed_file="$2"
  local tmp_dir="$3"
  BLAST_PLAN_TIER="pr-targeted"
  SAVINGS_PCT="50"
  GRAPH_STATUS="SKIPPED"
  BLAST_TARGETS=()

  if [ "${EFFECTIVE_TIER}" != "starter" ] && { [ "${EFFECTIVE_TIER}" = "enterprise" ] || [ -f ".agents/scripts/select_tests_by_blast_radius.py" ]; }; then
    if [ ! -s "graphify-out/graph.json" ]; then
      docker run --rm --restart=no --network none --cap-drop=ALL \
        --security-opt=no-new-privileges:true \
        -u "$(id -u):$(id -g)" \
        -e HOME=/tmp \
        -e OLLAMA_BASE_URL="" \
        -v "$(pwd):/app" \
        -w /app \
        "${INPUT_GRAPHIFY_IMAGE}" \
        sh -c "graphify extract . --code-only --allow-dedup-shrink && graphify cluster-only ." >/dev/null 2>&1 || true
    fi
    if [ -s "graphify-out/graph.json" ]; then
      GRAPH_STATUS="PASS"
    fi
  fi

  if [ "${norm_event}" = "schedule" ] || [ "${norm_event}" = "workflow_dispatch" ]; then
    BLAST_PLAN_TIER="nightly-full"
    SAVINGS_PCT="0"
    return 0
  fi

  if [ "${EFFECTIVE_TIER}" != "starter" ] && [ -f ".agents/scripts/select_tests_by_blast_radius.py" ]; then
    local blast_out="${tmp_dir}/qa11x-blast-outputs.txt"
    : >"${blast_out}"
    docker run --rm --restart=no --network none --cap-drop=ALL \
      --security-opt=no-new-privileges:true \
      -u "$(id -u):$(id -g)" \
      -e HOME=/tmp \
      -e PYTHONDONTWRITEBYTECODE=1 \
      -v "$(pwd):/app:ro" \
      -v "${tmp_dir}:/ci-tmp" \
      -w /app \
      "${INPUT_PYTHON_IMAGE}" \
      python3 .agents/scripts/select_tests_by_blast_radius.py \
      --event "${norm_event}" \
      --changed-files-file /ci-tmp/qa11x-pr-changed.txt \
      --graph graphify-out/graph.json \
      --github-output /ci-tmp/qa11x-blast-outputs.txt
    local parsed_tier parsed_savings
    parsed_tier="$(grep -E '^tier=' "${blast_out}" | tail -n 1 | cut -d= -f2 || true)"
    parsed_savings="$(grep -E '^estimated_savings_pct=' "${blast_out}" | tail -n 1 | cut -d= -f2 || true)"
    [ -n "${parsed_tier}" ] && BLAST_PLAN_TIER="${parsed_tier}"
    [ -n "${parsed_savings}" ] && SAVINGS_PCT="${parsed_savings}"
    parse_blast_selected_targets "${blast_out}"
    return 0
  fi

  if [ -s "${changed_file}" ]; then
    local non_doc_count
    non_doc_count="$(count_non_doc_files "${changed_file}")"
    if [ "${non_doc_count}" -eq 0 ]; then
      BLAST_PLAN_TIER="docs-only"
      SAVINGS_PCT="85"
    fi
  else
    BLAST_PLAN_TIER="full-regression"
    SAVINGS_PCT="0"
  fi
}

run_blast_selected_tests() {
  [ "${#BLAST_TARGETS[@]}" -gt 0 ] || return 0
  local target target_rc ran_any=0
  for target in "${BLAST_TARGETS[@]}"; do
    if command -v make >/dev/null 2>&1 && [ -f "Makefile" ] && grep -q "^${target}:" Makefile; then
      target_rc=0
      make "${target}" || target_rc=$?
      ran_any=1
      if [ "${target_rc}" -eq 20 ]; then
        SKIPPED_GATES=$((SKIPPED_GATES + 1))
      elif [ "${target_rc}" -ne 0 ]; then
        return "${target_rc}"
      fi
    fi
  done
  if [ "${ran_any}" -eq 0 ]; then
    printf '⚠️ [SKIPPED] Selected blast targets (%s) have no matching Makefile target.\n' "${BLAST_TARGETS[*]}"
    SKIPPED_GATES=$((SKIPPED_GATES + 1))
  fi
}

run_secret_gate() {
  if [ -x "scripts/verificar-secretos.sh" ]; then
    ./scripts/verificar-secretos.sh
    return 0
  fi
  run_python_ro python3 -c 'import pathlib,re,sys; pat=re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH |DSA )?PRIVATE KEY-----|(?:ghp|gho|ghu|ghs|npm)_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{30,}|glpat-[A-Za-z0-9_-]{20,}|AKIA[0-9A-Z]{16}|sk-(?:proj-|ant-|live-|test-)?[A-Za-z0-9_-]{20,}"); ign=re.compile(r"example|placeholder|dummy|fake|mock|qa-secret-fixture-ok",re.I); skip={".git","node_modules","dist",".venv","venv","graphify-out",".pytest_cache"}; hits=[f"{p}:{i}" for p in pathlib.Path(".").rglob("*") if p.is_file() and not any(s in skip for s in p.parts) for i,l in enumerate(p.read_text(encoding="utf-8",errors="ignore").splitlines(),1) if pat.search(l) and not ign.search(l)]; sys.exit(print("Exposed secrets:",", ".join(hits[:10]),file=sys.stderr) or 1) if hits else print("OK: Zero exposed secrets detected.")'
}

run_sarif_audit_gate() {
  local pnpm_cache_dir="$1"
  if [ -f "mcp-server/dist/index.js" ]; then
    mkdir -p .agents/artifacts
    local audit_rc=0
    docker run --rm --restart=no --network none --cap-drop=ALL \
      --security-opt=no-new-privileges:true \
      -u "$(id -u):$(id -g)" \
      -e HOME=/tmp \
      -e QA_OUTPUT_LANG="${EFFECTIVE_LANG}" \
      -v "$(pwd):/app:ro" \
      -w /app \
      "${INPUT_NODE_IMAGE}" \
      node mcp-server/dist/index.js audit --mode security --sarif >.agents/artifacts/qa-11x-audit.sarif || audit_rc=$?
    [ -s ".agents/artifacts/qa-11x-audit.sarif" ] && SARIF_PATH=".agents/artifacts/qa-11x-audit.sarif"
    [ "${audit_rc}" -ne 0 ] && return "${audit_rc}"
    return 0
  fi
  if [ "${QA_OFFLINE:-0}" != "1" ] && docker run --rm --restart=no --cap-drop=ALL \
    --security-opt=no-new-privileges:true \
    -u "$(id -u):$(id -g)" \
    -e HOME=/tmp \
    -e PNPM_HOME=/tmp/pnpm \
    -e pnpm_config_store_dir=/tmp/.pnpm-store \
    -e pnpm_config_manage_package_manager_versions=false \
    -v "${pnpm_cache_dir}:/tmp/.pnpm-store" \
    -v "$(pwd):/app:ro" \
    -w /app \
    "${INPUT_NODE_IMAGE}" \
    pnpm dlx "${MCP_QA_11X_PKG}" audit --help >/dev/null 2>&1; then
    mkdir -p .agents/artifacts
    local audit_rc=0
    docker run --rm --restart=no --cap-drop=ALL \
      --security-opt=no-new-privileges:true \
      -u "$(id -u):$(id -g)" \
      -e HOME=/tmp \
      -e PNPM_HOME=/tmp/pnpm \
      -e pnpm_config_store_dir=/tmp/.pnpm-store \
      -e pnpm_config_manage_package_manager_versions=false \
      -e QA_OUTPUT_LANG="${EFFECTIVE_LANG}" \
      -v "${pnpm_cache_dir}:/tmp/.pnpm-store" \
      -v "$(pwd):/app:ro" \
      -w /app \
      "${INPUT_NODE_IMAGE}" \
      pnpm dlx "${MCP_QA_11X_PKG}" audit --mode security --sarif >.agents/artifacts/qa-11x-audit.sarif || audit_rc=$?
    [ -s ".agents/artifacts/qa-11x-audit.sarif" ] && SARIF_PATH=".agents/artifacts/qa-11x-audit.sarif"
    [ "${audit_rc}" -ne 0 ] && return "${audit_rc}"
    return 0
  fi
  if [ -s ".agents/artifacts/qa-11x-audit.sarif" ]; then
    SARIF_PATH=".agents/artifacts/qa-11x-audit.sarif"
    return 0
  fi
  printf '⚠️ [SKIPPED] Security SARIF audit omitted (QA_OFFLINE=%s or no local mcp-server/dist/index.js).\n' "${QA_OFFLINE:-0}"
  SKIPPED_GATES=$((SKIPPED_GATES + 1))
}

run_lint_gate() {
  if command -v make >/dev/null 2>&1 && [ -f "Makefile" ] && grep -q '^qa-lint:' Makefile; then
    make qa-lint
    return 0
  fi
  if command -v make >/dev/null 2>&1 && [ -f "Makefile" ] && grep -q '^lint:' Makefile; then
    make lint
    return 0
  fi
  if [ -f "package.json" ] && grep -q '"lint"' package.json; then
    local lint_rc=0
    docker run --rm --restart=no --network none --cap-drop=ALL \
      --security-opt=no-new-privileges:true \
      -u "$(id -u):$(id -g)" \
      -e HOME=/tmp \
      -e pnpm_config_manage_package_manager_versions=false \
      -v "$(pwd):/app" \
      -w /app \
      "${INPUT_NODE_IMAGE}" \
      sh -c 'if [ -d node_modules/.bin ]; then pnpm run lint || exit 1; else echo "⚠️ [SKIPPED] pnpm lint omitted (no node_modules)"; exit 20; fi' || lint_rc=$?
    if [ "${lint_rc}" -eq 20 ]; then
      SKIPPED_GATES=$((SKIPPED_GATES + 1))
      return 0
    fi
    return "${lint_rc}"
  fi
  printf '⚠️ [SKIPPED] No executable lint target found (qa-lint/lint/package.json).\n'
  SKIPPED_GATES=$((SKIPPED_GATES + 1))
}

run_enterprise_gates() {
  local gate_tmp_dir="$1"
  if command -v make >/dev/null 2>&1 && [ -f "Makefile" ] && grep -q '^validate-calm:' Makefile; then
    make validate-calm
  elif [ -x ".agents/scripts/validate_calm_architecture.sh" ]; then
    ./.agents/scripts/validate_calm_architecture.sh
  fi

  local certify_log="${gate_tmp_dir}/qa11x-certify.log"
  local certify_unavailable=0
  if command -v make >/dev/null 2>&1 && [ -f "Makefile" ] && grep -q '^certify:' Makefile; then
    make certify 2>&1 | tee "${certify_log}"
  elif [ -x ".agents/scripts/certify_task_completion.sh" ]; then
    ./.agents/scripts/certify_task_completion.sh 2>&1 | tee "${certify_log}"
  elif [ -f "mcp-server/dist/index.js" ]; then
    docker run --rm --restart=no --network none --cap-drop=ALL \
      --security-opt=no-new-privileges:true \
      -u "$(id -u):$(id -g)" \
      -e HOME=/tmp \
      -e QA_OUTPUT_LANG="${EFFECTIVE_LANG}" \
      -v "$(pwd):/app:ro" \
      -w /app \
      "${INPUT_NODE_IMAGE}" \
      node mcp-server/dist/index.js certify --offline 2>&1 | tee "${certify_log}"
  else
    certify_unavailable=1
    printf '⚠️ [SKIPPED] certify_11x_gate unavailable in workspace.\n' | tee "${certify_log}"
    SKIPPED_GATES=$((SKIPPED_GATES + 1))
  fi
  if [ "${certify_unavailable}" -eq 0 ] && grep -qE '([1-9][0-9]* SKIPPED|"skipped"[[:space:]]*:[[:space:]]*[1-9]|"verdict"[[:space:]]*:[[:space:]]*"SKIPPED"|\[SKIPPED\])' "${certify_log}" 2>/dev/null; then
    SKIPPED_GATES=$((SKIPPED_GATES + 1))
  fi
}

run_sarif_converter() {
  docker run --rm --restart=no --network none --cap-drop=ALL \
    --security-opt=no-new-privileges:true \
    -u "$(id -u):$(id -g)" \
    -e HOME=/tmp \
    -e PYTHONDONTWRITEBYTECODE=1 \
    -e PYTHONPATH=/qa-core \
    -e QA11X_ATTESTATION_KEY="${QA11X_ATTESTATION_KEY:-}" \
    -e QA_GATE_PROVIDER="${QA_GATE_PROVIDER:-}" \
    -e QA_GATE_TIER="${QA_GATE_TIER:-}" \
    -e QA_GATE_LANG="${QA_GATE_LANG:-}" \
    -e QA_GATE_BLAST_PLAN_TIER="${QA_GATE_BLAST_PLAN_TIER:-}" \
    -e QA_GATE_SAVINGS_PCT="${QA_GATE_SAVINGS_PCT:-0}" \
    -e QA_GATE_GRAPH="${QA_GATE_GRAPH:-SKIPPED}" \
    -e QA_GATE_SKIPPED_GATES="${QA_GATE_SKIPPED_GATES:-0}" \
    -e QA_GATE_SARIF_PATH="${QA_GATE_SARIF_PATH:-}" \
    -e QA_GATE_VERDICT_SHA="${QA_GATE_VERDICT_SHA:-}" \
    -e QA_GATE_EXPORTS="${QA_GATE_EXPORTS:-}" \
    -e QA_GATE_VERDICT="${QA_GATE_VERDICT:-FAIL}" \
    -e QA_GATE_EXIT_CODE="${QA_GATE_EXIT_CODE:-1}" \
    -v "${SCRIPT_DIR}:/qa-core/core:ro" \
    -v "$(pwd):/app" \
    -w /app \
    "${INPUT_PYTHON_IMAGE}" \
    python3 /qa-core/core/sarif_to_ci.py "$@"
}

discover_metrics_paths() {
  COVERAGE_FILE_PATH="${INPUT_COVERAGE_FILE}"
  if [ -z "${COVERAGE_FILE_PATH}" ]; then
    local cand
    for cand in .agents/.cache/coverage/cobertura.xml .agents/.cache/coverage/python.xml .agents/.cache/coverage/bash.xml .agents/.cache/coverage/lcov.info; do
      if [ -s "${cand}" ] && [ ! -L "${cand}" ]; then
        COVERAGE_FILE_PATH="${cand}"
        break
      fi
    done
  fi
  JUNIT_FILE_PATH="${INPUT_JUNIT_FILE}"
  if [ -z "${JUNIT_FILE_PATH}" ] && [ -s ".agents/.cache/coverage/junit.xml" ] && [ ! -L ".agents/.cache/coverage/junit.xml" ]; then
    JUNIT_FILE_PATH=".agents/.cache/coverage/junit.xml"
  fi
  MUTATION_SUMMARY_PATH="${INPUT_MUTATION_SUMMARY_FILE}"
  if [ -z "${MUTATION_SUMMARY_PATH}" ] && [ -s ".agents/.cache/mutation_summary.json" ] && [ ! -L ".agents/.cache/mutation_summary.json" ]; then
    MUTATION_SUMMARY_PATH=".agents/.cache/mutation_summary.json"
  fi
}

export_native_sarif_reports() {
  local provider="$1"
  [ -n "${SARIF_PATH}" ] && [ -s "${SARIF_PATH}" ] || return 0
  [ "${EXPORT_FORMAT}" = "none" ] && return 0

  local extra_args=()
  if [ -n "${INPUT_OPENVEX_FILE}" ]; then
    extra_args+=(--openvex "${INPUT_OPENVEX_FILE}")
  fi
  if [ -n "${COVERAGE_FILE_PATH}" ]; then
    extra_args+=(--coverage "${COVERAGE_FILE_PATH}")
  fi
  if [ -n "${JUNIT_FILE_PATH}" ]; then
    extra_args+=(--junit "${JUNIT_FILE_PATH}")
  fi

  local mode="${EXPORT_FORMAT}"
  if [ "${mode}" = "auto" ]; then
    case "${provider}" in
      gitlab) mode="gitlab" ;;
      bitbucket) mode="bitbucket" ;;
      *) mode="summary" ;;
    esac
  fi

  case "${mode}" in
    gitlab)
      run_sarif_converter --input "${SARIF_PATH}" --format gitlab-sast --output .agents/artifacts/gl-sast-report.json "${extra_args[@]}"
      run_sarif_converter --input "${SARIF_PATH}" --format gitlab-codequality --output .agents/artifacts/gl-code-quality-report.json "${extra_args[@]}"
      EXPORTED_REPORTS=".agents/artifacts/gl-sast-report.json,.agents/artifacts/gl-code-quality-report.json"
      ;;
    bitbucket)
      run_sarif_converter --input "${SARIF_PATH}" --format bitbucket-insights --output .agents/artifacts/bb-code-insights.json "${extra_args[@]}"
      EXPORTED_REPORTS=".agents/artifacts/bb-code-insights.json"
      ;;
    summary)
      run_sarif_converter --input "${SARIF_PATH}" --format summary-md --output .agents/artifacts/sarif-summary.md "${extra_args[@]}"
      EXPORTED_REPORTS=".agents/artifacts/sarif-summary.md"
      ;;
  esac

  if [ "${QA_EMIT_ANNOTATIONS:-true}" != "false" ]; then
    case "${provider}" in
      forgejo | github)
        run_sarif_converter --input "${SARIF_PATH}" --format forgejo-annotations "${extra_args[@]}" || true
        ;;
      azure)
        run_sarif_converter --input "${SARIF_PATH}" --format azure-annotations "${extra_args[@]}" || true
        mkdir -p .agents/artifacts/code-analysis-logs
        cp "${SARIF_PATH}" .agents/artifacts/code-analysis-logs/qa-11x-audit.sarif
        ;;
    esac
  fi
}

resolve_verdict_sha() {
  local sha_out=""
  if [ -f ".agents/artifacts/pr_verdict_attestation.json" ] && [ ! -L ".agents/artifacts/pr_verdict_attestation.json" ]; then
    sha_out="$(run_sarif_converter --verify-attestation .agents/artifacts/pr_verdict_attestation.json 2>/dev/null | head -n 1 || true)"
  elif [ -n "${SARIF_PATH}" ] && [ -s "${SARIF_PATH}" ]; then
    sha_out="$(run_sarif_converter --fallback-attestation "${SARIF_PATH}" 2>/dev/null | head -n 1 || true)"
  fi
  printf '%s' "${sha_out}"
}

write_gate_verdict() {
  local rc=$?
  trap - EXIT
  local verdict="${FINAL_VERDICT}"
  if [ "${rc}" -ne 0 ]; then
    verdict="FAIL"
  elif [ -z "${verdict}" ]; then
    if [ "${SKIPPED_GATES}" -gt 0 ]; then
      verdict="SKIPPED"
    else
      verdict="PASS"
    fi
  fi

  discover_metrics_paths

  if [ "${rc}" -ne 0 ] && [ -n "${SARIF_PATH}" ] && [ -z "${EXPORTED_REPORTS}" ]; then
    export_native_sarif_reports "${PROVIDER}" || true
  fi

  local verdict_sha
  verdict_sha="$(resolve_verdict_sha)"

  mkdir -p .agents/artifacts
  export QA_GATE_PROVIDER="${PROVIDER}"
  export QA_GATE_TIER="${EFFECTIVE_TIER}"
  export QA_GATE_LANG="${EFFECTIVE_LANG}"
  export QA_GATE_BLAST_PLAN_TIER="${BLAST_PLAN_TIER}"
  export QA_GATE_SAVINGS_PCT="${SAVINGS_PCT}"
  export QA_GATE_GRAPH="${GRAPH_STATUS}"
  export QA_GATE_SKIPPED_GATES="${SKIPPED_GATES}"
  export QA_GATE_SARIF_PATH="${SARIF_PATH}"
  export QA_GATE_VERDICT_SHA="${verdict_sha}"
  export QA_GATE_EXPORTS="${EXPORTED_REPORTS}"
  export QA_GATE_VERDICT="${verdict}"
  export QA_GATE_EXIT_CODE="${rc}"

  local metric_args=()
  if [ -n "${COVERAGE_FILE_PATH}" ]; then
    metric_args+=(--coverage "${COVERAGE_FILE_PATH}")
  fi
  if [ -n "${JUNIT_FILE_PATH}" ]; then
    metric_args+=(--junit "${JUNIT_FILE_PATH}")
  fi
  if [ -n "${MUTATION_SUMMARY_PATH}" ]; then
    metric_args+=(--mutation-summary "${MUTATION_SUMMARY_PATH}")
  fi
  run_sarif_converter --emit-ci-result .agents/artifacts/ci_gate_result.json "${metric_args[@]}"
  if [ "${#metric_args[@]}" -gt 0 ] && [ ! -s ".agents/artifacts/sarif-summary.md" ]; then
    run_sarif_converter --metrics-md .agents/artifacts/metrics-summary.md "${metric_args[@]}" || true
  fi

  {
    printf '### QA-11X Verification Gate (%s / %s)\n\n' "${EFFECTIVE_TIER}" "${PROVIDER}"
    printf '| Metric | Value |\n'
    printf '| :--- | :--- |\n'
    printf '| Provider | `%s` |\n' "${PROVIDER}"
    printf '| Tier | `%s` |\n' "${EFFECTIVE_TIER}"
    printf '| Lang | `%s` |\n' "${EFFECTIVE_LANG}"
    printf '| Blast Plan | `%s` |\n' "${BLAST_PLAN_TIER}"
    printf '| Est. Savings | `%s%%` |\n' "${SAVINGS_PCT}"
    printf '| AST Graph | `%s` |\n' "${GRAPH_STATUS}"
    printf '| Skipped Gates | `%s` |\n' "${SKIPPED_GATES}"
    printf '| SARIF | `%s` |\n' "${SARIF_PATH:-none}"
    if [ -n "${verdict_sha}" ]; then
      printf '| PR Verdict SHA-256 | `%s` |\n' "${verdict_sha}"
    fi
    printf '| Verdict | **%s** |\n\n' "${verdict}"
    if [ -s ".agents/artifacts/sarif-summary.md" ]; then
      cat .agents/artifacts/sarif-summary.md
      printf '\n'
    elif [ -s ".agents/artifacts/metrics-summary.md" ]; then
      cat .agents/artifacts/metrics-summary.md
      printf '\n'
    fi
    printf '_Protected by [QA-11X](https://github.com/tecno-consultores/qa-11x) (Verification-Only Rule Zero Docker)_\n'
  } >.agents/artifacts/PR_VERDICT.md

  if [ -n "${GITHUB_STEP_SUMMARY:-}" ]; then
    cat .agents/artifacts/PR_VERDICT.md >>"${GITHUB_STEP_SUMMARY}"
  fi
  if [ -n "${GITHUB_OUTPUT:-}" ]; then
    {
      printf 'provider=%s\n' "${PROVIDER}"
      printf 'tier=%s\n' "${EFFECTIVE_TIER}"
      printf 'lang=%s\n' "${EFFECTIVE_LANG}"
      printf 'blast-plan-tier=%s\n' "${BLAST_PLAN_TIER}"
      printf 'estimated-savings-pct=%s\n' "${SAVINGS_PCT}"
      printf 'graph=%s\n' "${GRAPH_STATUS}"
      printf 'verdict=%s\n' "${verdict}"
      printf 'sarif-path=%s\n' "${SARIF_PATH}"
      printf 'verdict-sha=%s\n' "${verdict_sha}"
    } >>"${GITHUB_OUTPUT}"
  fi

  rm -rf "${GATE_TMP_DIR:-}" 2>/dev/null || true
  exit "${rc}"
}

main() {
  parse_args "$@"
  validate_inputs

  PROVIDER="$(detect_provider)"
  cd "${INPUT_WORKDIR}"
  resolve_effective_config

  export QA_MAX_CONCURRENT_CONTAINERS=1
  export COMPOSE_PARALLEL_LIMIT=1

  NORM_EVENT="$(detect_event_name "${PROVIDER}")"
  GATE_TMP_DIR="$(mktemp -d "${RUNNER_TEMP:-/tmp}/qa-11x-ci.XXXXXX")"
  chmod 0700 "${GATE_TMP_DIR}"
  local pnpm_cache_dir="${GATE_TMP_DIR}/pnpm-store"
  mkdir -p "${pnpm_cache_dir}"

  SKIPPED_GATES=0
  FINAL_VERDICT=""
  SARIF_PATH=""
  EXPORTED_REPORTS=""
  BLAST_PLAN_TIER="pr-targeted"
  SAVINGS_PCT="50"
  GRAPH_STATUS="SKIPPED"
  BLAST_TARGETS=()
  COVERAGE_FILE_PATH=""
  JUNIT_FILE_PATH=""

  trap write_gate_verdict EXIT

  local changed_file="${GATE_TMP_DIR}/qa11x-pr-changed.txt"
  resolve_provider_diff "${PROVIDER}" "${NORM_EVENT}" "${changed_file}"
  compute_blast_plan "${NORM_EVENT}" "${changed_file}" "${GATE_TMP_DIR}"
  discover_metrics_paths

  printf '[QA-11X | Provider: %s | Tier: %s | Path: %s]\n' "${PROVIDER}" "${EFFECTIVE_TIER}" "${BLAST_PLAN_TIER}"

  if [ -f ".qa-11x.json" ]; then
    run_python_ro python3 -c 'import json; json.load(open(".qa-11x.json", encoding="utf-8"))'
  fi

  run_secret_gate

  if [ "${EFFECTIVE_TIER}" = "standard" ] || [ "${EFFECTIVE_TIER}" = "enterprise" ]; then
    if [ "${BLAST_PLAN_TIER}" = "docs-only" ]; then
      printf 'ℹ️ [FAST-PATH] Code gates omitted for docs-only blast plan.\n'
      if [ -f ".agents/scripts/sync_governance.py" ] && [ -f "manifest.json" ]; then
        run_python_ro python3 .agents/scripts/sync_governance.py --check
      fi
      if [ -f ".agents/scripts/verify_docs_invariants.py" ]; then
        run_python_ro python3 .agents/scripts/verify_docs_invariants.py
      fi
      FINAL_VERDICT="PASS"
    else
      run_sarif_audit_gate "${pnpm_cache_dir}"
      run_lint_gate
      run_blast_selected_tests
    fi
  fi

  if [ "${EFFECTIVE_TIER}" = "enterprise" ] && [ "${BLAST_PLAN_TIER}" != "docs-only" ]; then
    run_enterprise_gates "${GATE_TMP_DIR}"
  fi

  if [ -f ".agents/scripts/generate_pr_verdict.py" ] && [ ! -f ".agents/artifacts/pr_verdict_attestation.json" ]; then
    mkdir -p .agents/artifacts
    docker run --rm --restart=no --network none --cap-drop=ALL \
      --security-opt=no-new-privileges:true \
      -u "$(id -u):$(id -g)" \
      -e HOME=/tmp \
      -e PYTHONDONTWRITEBYTECODE=1 \
      -v "$(pwd):/app" \
      -w /app \
      "${INPUT_PYTHON_IMAGE}" \
      python3 .agents/scripts/generate_pr_verdict.py --workspace /app --report-only >/dev/null 2>&1 || true
  fi

  export_native_sarif_reports "${PROVIDER}"

  if [ "${SKIPPED_GATES}" -gt 0 ]; then
    FINAL_VERDICT="SKIPPED"
  else
    FINAL_VERDICT="PASS"
  fi
}

main "$@"
