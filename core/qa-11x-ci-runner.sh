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
MCP_QA_11X_PKG="@sinfallas/mcp-qa-11x@3.24.0"

DOCKER_HARDEN_FLAGS=(--read-only --tmpfs "/tmp:rw,noexec,nosuid,nodev" --cap-drop=ALL --security-opt=no-new-privileges:true --cpus="${QA_CPU_LIMIT:-2.0}" --memory="${QA_MEM_LIMIT:-2g}" --pids-limit="${QA_PIDS_LIMIT:-256}")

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
INPUT_COSIGN_BUNDLE_FILE="${QA11X_COSIGN_BUNDLE:-${QA_COSIGN_BUNDLE_FILE:-}}"
INPUT_HUB_INGEST_SCRIPT="${QA_HUB_INGEST_SCRIPT:-}"
QA_OUTPUT_JSON="${QA_OUTPUT_JSON:-0}"
OUTPUT_JSON="${QA_OUTPUT_JSON}"
JSON_STDOUT_FD=1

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
  --cosign-bundle <relative-path>
  --hub-ingest-script <relative-path>
  --json  (or QA_OUTPUT_JSON=1) Emit compact single-line ANSI-free JSON summary on stdout
  --help

Exit codes:
  0  Verification gates passed (or --help)
  1  Gate failure, invalid input, or security violation

Examples:
  ./core/qa-11x-ci-runner.sh --tier enterprise --export-format summary
  ./core/qa-11x-ci-runner.sh --mutation-summary .agents/.cache/mutation_summary.json
  ./core/qa-11x-ci-runner.sh --tier standard --json
EOF
}

json_escape() {
  printf '%s' "$1" | sed -E $'s|\x1b\\[[0-9;?]*[ -/]*[@-~]||g' | tr '\r\n\t' '   ' | tr -d '\000-\037' | sed -e 's/\\/\\\\/g' -e 's/"/\\"/g'
}

emit_json_summary() {
  local rc="$1"
  local tier_val="$2"
  local ci_result_path="$3"
  local remediation_msg="${4:-}"
  local status_val="PASS"
  local json_body=""
  if [ "${rc}" -ne 0 ]; then
    status_val="FAIL"
  fi
  if [ -n "${ci_result_path}" ]; then
    json_body="\"ci_gate_result_path\":\"$(json_escape "${ci_result_path}")\","
  fi
  json_body="${json_body}\"exit_code\":${rc},\"export_format\":\"$(json_escape "${EXPORT_FORMAT}")\","
  if [ "${rc}" -ne 0 ]; then
    json_body="${json_body}\"remediation\":\"$(json_escape "${remediation_msg:0:512}")\","
  fi
  json_body="${json_body}\"schema_version\":\"1.0.0\",\"status\":\"${status_val}\",\"tier\":\"$(json_escape "${tier_val}")\""
  printf '{%s}\n' "${json_body}" 1>&"${JSON_STDOUT_FD}"
}

fail_input() {
  local msg="$1"
  printf 'ERROR: %s\n' "${msg}" >&2
  if [ "${OUTPUT_JSON}" = "1" ]; then
    emit_json_summary 1 "${INPUT_TIER}" "" "${msg} Run ./core/qa-11x-ci-runner.sh --help for valid options."
  fi
  exit 1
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
      --cosign-bundle)
        INPUT_COSIGN_BUNDLE_FILE="${2:?missing value for --cosign-bundle}"
        shift 2
        ;;
      --hub-ingest-script)
        INPUT_HUB_INGEST_SCRIPT="${2:?missing value for --hub-ingest-script}"
        shift 2
        ;;
      --json)
        OUTPUT_JSON="1"
        shift
        ;;
      --help | -h)
        usage
        exit 0
        ;;
      *)
        fail_input "Unknown option $1"
        ;;
    esac
  done
}

validate_git_ref() {
  local ref="$1"
  [[ "${ref}" =~ ^[A-Za-z0-9._/][A-Za-z0-9._/-]*$ ]] && [[ "${ref}" != *".."* ]]
}

validate_rel_path() {
  local label="$1"
  local val="$2"
  if [[ "${val}" == -* ]] || [[ "${val}" == /* ]] || [[ "${val}" == *".."* ]]; then
    fail_input "Invalid ${label} '${val}' (SEC-PATH-01)."
  fi
}

validate_inputs() {
  case "${INPUT_TIER}" in
    auto | starter | standard | enterprise) ;;
    *)
      fail_input "Unsupported tier '${INPUT_TIER}'. Allowed: auto | starter | standard | enterprise."
      ;;
  esac
  case "${INPUT_LANG}" in
    auto | en | es) ;;
    *)
      fail_input "Unsupported lang '${INPUT_LANG}'. Allowed: auto | en | es."
      ;;
  esac
  case "${EXPORT_FORMAT}" in
    auto | none | gitlab | bitbucket | summary) ;;
    *)
      fail_input "Unsupported export-format '${EXPORT_FORMAT}'."
      ;;
  esac
  if ! validate_git_ref "${INPUT_BASE_REF}"; then
    fail_input "Invalid base-ref '${INPUT_BASE_REF}'."
  fi
  if [[ "${INPUT_WORKDIR}" == -* ]] || [[ "${INPUT_WORKDIR}" == /* ]] || [[ "${INPUT_WORKDIR}" == *".."* ]] || [ ! -d "${INPUT_WORKDIR}" ] || [ -L "${INPUT_WORKDIR}" ]; then
    fail_input "Invalid working-directory '${INPUT_WORKDIR}'."
  fi
  local real_root real_work
  real_root="$(pwd -P)"
  real_work="$(cd "${INPUT_WORKDIR}" && pwd -P)"
  case "${real_work}" in
    "${real_root}" | "${real_root}/"*) ;;
    *)
      fail_input "working-directory escapes workspace root: '${INPUT_WORKDIR}'."
      ;;
  esac
  local image_re='^[a-z0-9][a-z0-9._/-]*(:[A-Za-z0-9_.-]+)?@sha256:[0-9a-f]{64}$'
  if [[ ! "${INPUT_PYTHON_IMAGE}" =~ ${image_re} ]] || [[ ! "${INPUT_NODE_IMAGE}" =~ ${image_re} ]] || [[ ! "${INPUT_GRAPHIFY_IMAGE}" =~ ${image_re} ]]; then
    fail_input "Invalid Docker image specification (expected immutable @sha256:<64-hex> digest)."
  fi
  if [ -n "${INPUT_COSIGN_BUNDLE_FILE}" ]; then
    validate_rel_path "cosign-bundle" "${INPUT_COSIGN_BUNDLE_FILE}"
  fi
  if [ -n "${INPUT_HUB_INGEST_SCRIPT}" ]; then
    validate_rel_path "hub-ingest-script" "${INPUT_HUB_INGEST_SCRIPT}"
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
  elif [ -n "${JENKINS_URL:-}" ]; then
    printf 'jenkins\n'
  elif [ "${CIRCLECI:-}" = "true" ]; then
    printf 'circleci\n'
  elif [ "${BUILDKITE:-}" = "true" ]; then
    printf 'buildkite\n'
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
      jenkins)
        [ -n "${CHANGE_TARGET:-}" ] && ev="pull_request" || ev="push"
        ;;
      circleci)
        [ -n "${CIRCLE_PULL_REQUEST:-}" ] && ev="pull_request" || ev="push"
        ;;
      buildkite)
        if [ -n "${BUILDKITE_PULL_REQUEST:-}" ] && [ "${BUILDKITE_PULL_REQUEST}" != "false" ]; then
          ev="pull_request"
        else
          ev="push"
        fi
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
  EFFECTIVE_LANG="${INPUT_LANG}"
  if [ -f ".qa-11x.json" ] && { [ "${EFFECTIVE_TIER}" = "auto" ] || [ "${EFFECTIVE_LANG}" = "auto" ]; }; then
    local parsed_cfg=""
    parsed_cfg="$(
      run_python_ro python3 -c 'import json,sys
def no_dups(pairs):
  out={}
  for k,v in pairs:
    if k in out: raise ValueError(f"Duplicate JSON key: {k}")
    out[k]=v
  return out
doc=json.loads(open(sys.argv[1],encoding="utf-8").read(),object_pairs_hook=no_dups)
if not isinstance(doc,dict): raise ValueError("Invalid .qa-11x.json root")
t=doc.get("tier","")
l=doc.get("lang","")
t=t if t in ("starter","standard","enterprise") else ""
l=l if l in ("auto","en","es") else ""
print(f"{t}|{l}")' /app/.qa-11x.json
    )" || fail_input "Invalid or duplicate-key .qa-11x.json."
    local cfg_tier="${parsed_cfg%%|*}"
    local cfg_lang="${parsed_cfg#*|}"
    if [ "${EFFECTIVE_TIER}" = "auto" ]; then
      EFFECTIVE_TIER="${cfg_tier:-standard}"
    fi
    if [ "${EFFECTIVE_LANG}" = "auto" ] && [ -n "${cfg_lang}" ]; then
      EFFECTIVE_LANG="${cfg_lang}"
    fi
  elif [ "${EFFECTIVE_TIER}" = "auto" ]; then
    EFFECTIVE_TIER="standard"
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
    jenkins)
      [ -n "${CHANGE_TARGET:-}" ] && diff_against_branch "${CHANGE_TARGET}" "${out_file}"
      ;;
    circleci)
      [ -n "${CIRCLE_BASE_REVISION:-}" ] && diff_between_refs "${CIRCLE_BASE_REVISION}" "${CIRCLE_SHA1:-HEAD}" "${out_file}"
      ;;
    buildkite)
      [ -n "${BUILDKITE_PULL_REQUEST_BASE_BRANCH:-}" ] && diff_against_branch "${BUILDKITE_PULL_REQUEST_BASE_BRANCH}" "${out_file}"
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
  docker run --rm --restart=no --network none \
    "${DOCKER_HARDEN_FLAGS[@]}" \
    -u "$(id -u):$(id -g)" \
    -e HOME=/tmp \
    -e PYTHONDONTWRITEBYTECODE=1 \
    -v "$(pwd):/app:ro" \
    -w /app \
    "${INPUT_PYTHON_IMAGE}" \
    "$@"
}

run_make_sanitized() {
  local target="$1"
  env -u QA11X_COSIGN_KEY -u COSIGN_PASSWORD -u QA11X_ATTESTATION_KEY \
    -u HUB_API_TOKEN -u NPM_TOKEN -u GITHUB_TOKEN -u DOCKERHUB_TOKEN \
    make "${target}"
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
      docker run --rm --restart=no --network none \
        "${DOCKER_HARDEN_FLAGS[@]}" \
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
    docker run --rm --restart=no --network none \
      "${DOCKER_HARDEN_FLAGS[@]}" \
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
      run_make_sanitized "${target}" || target_rc=$?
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
    run_python_ro sh /app/scripts/verificar-secretos.sh
    return 0
  fi
  run_python_ro python3 -c 'import pathlib,re,sys; pat=re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH |DSA )?PRIVATE KEY-----|(?:ghp|gho|ghu|ghs|npm)_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{30,}|glpat-[A-Za-z0-9_-]{20,}|AKIA[0-9A-Z]{16}|sk-(?:proj-|ant-|live-|test-)?[A-Za-z0-9_-]{20,}"); ign=re.compile(r"example|placeholder|dummy|fake|mock|qa-secret-fixture-ok",re.I); skip={".git","node_modules","dist",".venv","venv","graphify-out",".pytest_cache"}; hits=[f"{p}:{i}" for p in pathlib.Path(".").rglob("*") if p.is_file() and not any(s in skip for s in p.parts) for i,l in enumerate(p.read_text(encoding="utf-8",errors="ignore").splitlines(),1) if pat.search(l) and not ign.search(l)]; sys.exit(print("Exposed secrets:",", ".join(hits[:10]),file=sys.stderr) or 1) if hits else print("OK: Zero exposed secrets detected.")'
}

run_sarif_audit_gate() {
  local pnpm_cache_dir="$1"
  if [ -f "mcp-server/dist/index.js" ]; then
    mkdir -p .agents/artifacts
    local audit_rc=0
    docker run --rm --restart=no --network none \
      "${DOCKER_HARDEN_FLAGS[@]}" \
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
  if [ "${QA_OFFLINE:-0}" != "1" ] && docker run --rm --restart=no \
    "${DOCKER_HARDEN_FLAGS[@]}" \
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
    docker run --rm --restart=no \
      "${DOCKER_HARDEN_FLAGS[@]}" \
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
    run_make_sanitized qa-lint
    return 0
  fi
  if command -v make >/dev/null 2>&1 && [ -f "Makefile" ] && grep -q '^lint:' Makefile; then
    run_make_sanitized lint
    return 0
  fi
  if [ -f "package.json" ] && grep -q '"lint"' package.json; then
    local lint_rc=0
    docker run --rm --restart=no --network none \
      "${DOCKER_HARDEN_FLAGS[@]}" \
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
    run_make_sanitized validate-calm
  elif [ -x ".agents/scripts/validate_calm_architecture.sh" ]; then
    run_python_ro sh /app/.agents/scripts/validate_calm_architecture.sh
  fi

  local certify_log="${gate_tmp_dir}/qa11x-certify.log"
  local certify_unavailable=0
  if command -v make >/dev/null 2>&1 && [ -f "Makefile" ] && grep -q '^certify:' Makefile; then
    run_make_sanitized certify 2>&1 | tee "${certify_log}"
  elif [ -x ".agents/scripts/certify_task_completion.sh" ]; then
    run_python_ro sh /app/.agents/scripts/certify_task_completion.sh 2>&1 | tee "${certify_log}"
  elif [ -f "mcp-server/dist/index.js" ]; then
    docker run --rm --restart=no --network none \
      "${DOCKER_HARDEN_FLAGS[@]}" \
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
  docker run --rm --restart=no --network none \
    "${DOCKER_HARDEN_FLAGS[@]}" \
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

resolve_cosign_bundle() {
  local candidate="${INPUT_COSIGN_BUNDLE_FILE}"
  local canonical_rel=".agents/artifacts/pr_verdict_attestation.json.cosign.bundle"
  if [ -z "${candidate}" ]; then
    if [ -e "${canonical_rel}" ] || [ -L "${canonical_rel}" ]; then
      candidate="${canonical_rel}"
    else
      COSIGN_BUNDLE_PATH=""
      COSIGN_BUNDLE_PRESENT="false"
      COSIGN_BUNDLE_SHA=""
      return 0
    fi
  fi
  local verify_args=(--verify-cosign-bundle "${candidate}")
  if [ -f ".agents/artifacts/pr_verdict_attestation.json" ] && [ ! -L ".agents/artifacts/pr_verdict_attestation.json" ]; then
    verify_args+=(--cosign-artifact ".agents/artifacts/pr_verdict_attestation.json")
  fi
  local sha_out
  sha_out="$(run_sarif_converter "${verify_args[@]}")" || return 1
  COSIGN_BUNDLE_SHA="$(printf '%s' "${sha_out}" | head -n 1)"
  COSIGN_BUNDLE_PRESENT="true"
  mkdir -p .agents/artifacts
  if [ "${candidate}" != "${canonical_rel}" ] && [ "${candidate}" != "./${canonical_rel}" ]; then
    if [ -L "${canonical_rel}" ]; then
      printf "ERROR: Symlink forbidden at '%s' (SEC-PATH-01).\n" "${canonical_rel}" >&2
      return 1
    fi
    cp "${candidate}" "${canonical_rel}"
    chmod 0644 "${canonical_rel}"
  fi
  COSIGN_BUNDLE_PATH="${canonical_rel}"
  if [ -n "${EXPORTED_REPORTS}" ]; then
    EXPORTED_REPORTS="${EXPORTED_REPORTS},${COSIGN_BUNDLE_PATH}"
  else
    EXPORTED_REPORTS="${COSIGN_BUNDLE_PATH}"
  fi
}

forward_hub_ingest() {
  if [ -L "${INPUT_HUB_INGEST_SCRIPT}" ] || [ ! -f "${INPUT_HUB_INGEST_SCRIPT}" ]; then
    printf "ERROR: Invalid hub-ingest-script '%s' (SEC-PATH-01).\n" "${INPUT_HUB_INGEST_SCRIPT}" >&2
    return 1
  fi
  if [ -z "${QA_HUB_URL:-}" ] || [ -z "${QA_HUB_REPO_SLUG:-}" ]; then
    printf 'ERROR: QA_HUB_URL and QA_HUB_REPO_SLUG are required with --hub-ingest-script.\n' >&2
    return 1
  fi
  local hub_args=(--hub-url "${QA_HUB_URL}" --repo-slug "${QA_HUB_REPO_SLUG}" --ci-gate ".agents/artifacts/ci_gate_result.json" --strip-snippets)
  if [ -f ".agents/artifacts/pr_verdict_attestation.json" ]; then
    hub_args+=(--attestation ".agents/artifacts/pr_verdict_attestation.json")
  fi
  if [ -n "${SARIF_PATH}" ] && [ -s "${SARIF_PATH}" ]; then
    hub_args+=(--sarif "${SARIF_PATH}")
  fi
  if [ -f ".qa-11x.json" ]; then
    hub_args+=(--metadata ".qa-11x.json")
  fi
  if [ "${COSIGN_BUNDLE_PRESENT}" = "true" ] && [ -n "${COSIGN_BUNDLE_PATH}" ]; then
    hub_args+=(--cosign-bundle "${COSIGN_BUNDLE_PATH}")
  fi
  local uid_gid work_pwd
  uid_gid="$(id -u):$(id -g)"
  work_pwd="$(pwd -P)"
  local docker_args=(run --rm --restart=no "${DOCKER_HARDEN_FLAGS[@]}" -u "${uid_gid}" -e HOME=/tmp -e PYTHONDONTWRITEBYTECODE=1 -e HUB_API_TOKEN="${HUB_API_TOKEN:-}" -v "${work_pwd}:/app:ro" -w /app)
  if [ "${QA_OFFLINE:-0}" = "1" ] || [ "${QA_HUB_DRY_RUN:-0}" = "1" ]; then
    hub_args+=(--dry-run)
    docker_args+=(--network none)
  fi
  if [[ "${INPUT_HUB_INGEST_SCRIPT}" == *.py ]]; then
    docker "${docker_args[@]}" "${INPUT_PYTHON_IMAGE}" python3 "/app/${INPUT_HUB_INGEST_SCRIPT}" "${hub_args[@]}"
  else
    docker "${docker_args[@]}" "${INPUT_PYTHON_IMAGE}" sh "/app/${INPUT_HUB_INGEST_SCRIPT}" "${hub_args[@]}"
  fi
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
    if [ "${COSIGN_BUNDLE_PRESENT}" = "true" ] && [ -n "${COSIGN_BUNDLE_SHA}" ]; then
      printf '| Cosign Sidecar | `present (%s)` |\n' "${COSIGN_BUNDLE_SHA}"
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
      printf 'cosign-bundle-present=%s\n' "${COSIGN_BUNDLE_PRESENT}"
      printf 'cosign-bundle-path=%s\n' "${COSIGN_BUNDLE_PATH}"
      printf 'cosign-bundle-sha=%s\n' "${COSIGN_BUNDLE_SHA}"
    } >>"${GITHUB_OUTPUT}"
  fi

  if [ "${rc}" -eq 0 ] && [ -n "${INPUT_HUB_INGEST_SCRIPT}" ]; then
    forward_hub_ingest || rc=$?
  fi

  if [ "${OUTPUT_JSON}" = "1" ]; then
    local ci_result_path=""
    if [ -f ".agents/artifacts/ci_gate_result.json" ]; then
      ci_result_path=".agents/artifacts/ci_gate_result.json"
    fi
    local remediation_msg=""
    if [ "${rc}" -ne 0 ]; then
      remediation_msg="Inspect stderr logs and .agents/artifacts/PR_VERDICT.md, fix failing QA-11X gate, and re-run ./core/qa-11x-ci-runner.sh."
    fi
    emit_json_summary "${rc}" "${EFFECTIVE_TIER}" "${ci_result_path}" "${remediation_msg}"
  fi

  rm -rf "${GATE_TMP_DIR:-}" 2>/dev/null || true
  exit "${rc}"
}

main() {
  parse_args "$@"
  validate_inputs

  if [ "${OUTPUT_JSON}" = "1" ]; then
    exec {JSON_STDOUT_FD}>&1
    exec 1>&2
  fi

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
  COSIGN_BUNDLE_PATH=""
  COSIGN_BUNDLE_PRESENT="false"
  COSIGN_BUNDLE_SHA=""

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

  if [ -n "${QA11X_COSIGN_KEY:-}" ]; then
    if [ ! -f "${QA11X_COSIGN_KEY}" ] || [ -L "${QA11X_COSIGN_KEY}" ]; then
      printf "ERROR: Invalid QA11X_COSIGN_KEY path (SEC-PATH-01).\n" >&2
      return 1
    fi
    local key_dir_real key_real verdict_pwd_check
    verdict_pwd_check="$(pwd -P)"
    key_dir_real="$(cd "$(dirname "${QA11X_COSIGN_KEY}")" && pwd -P)"
    key_real="${key_dir_real}/$(basename "${QA11X_COSIGN_KEY}")"
    case "${key_dir_real}" in
      "${verdict_pwd_check}" | "${verdict_pwd_check}/"*)
        printf "ERROR: QA11X_COSIGN_KEY inside workspace forbidden (SEC-06).\n" >&2
        return 1
        ;;
    esac
  fi

  if [ -f ".agents/scripts/generate_pr_verdict.py" ] && [ ! -f ".agents/artifacts/pr_verdict_attestation.json" ]; then
    mkdir -p .agents/artifacts
    local verdict_uid verdict_pwd
    verdict_uid="$(id -u):$(id -g)"
    verdict_pwd="$(pwd -P)"
    # Step 1 (PR-controlled script): /app:ro, ZERO signing keys exposed, fail-closed (no || true)
    docker run --rm --restart=no --network none \
      "${DOCKER_HARDEN_FLAGS[@]}" \
      -u "${verdict_uid}" \
      -e HOME=/tmp \
      -e PYTHONDONTWRITEBYTECODE=1 \
      -v "${verdict_pwd}:/app:ro" \
      -v "${verdict_pwd}/.agents/artifacts:/app/.agents/artifacts:rw" \
      -w /app \
      "${INPUT_PYTHON_IMAGE}" \
      python3 .agents/scripts/generate_pr_verdict.py --workspace /app --report-only

    # Step 2 (Trusted immutable adapter code): seal HMAC / sign Cosign sidecar outside PR script
    if [ -f ".agents/artifacts/pr_verdict_attestation.json" ] && { [ -n "${QA11X_COSIGN_KEY:-}" ] || [ -n "${QA11X_ATTESTATION_KEY:-}" ]; }; then
      local sign_docker_args=(
        run --rm --restart=no --network none
        "${DOCKER_HARDEN_FLAGS[@]}"
        -u "${verdict_uid}"
        -e HOME=/tmp
        -e PYTHONDONTWRITEBYTECODE=1
        -e PYTHONPATH=/qa-core
        -e QA11X_ATTESTATION_KEY="${QA11X_ATTESTATION_KEY:-}"
        -v "${SCRIPT_DIR}:/qa-core/core:ro"
        -v "${verdict_pwd}/.agents/artifacts:/app/.agents/artifacts:rw"
        -w /app
      )
      local sign_cli_args=(python3 /qa-core/core/sarif_to_ci.py --sign-attestation /app/.agents/artifacts/pr_verdict_attestation.json)
      if [ -n "${QA11X_COSIGN_KEY:-}" ]; then
        sign_docker_args+=(-e COSIGN_PASSWORD="${COSIGN_PASSWORD:-}" -v "${key_real}:/run/qa11x-cosign.key:ro")
        sign_cli_args+=(--sign-key /run/qa11x-cosign.key)
      fi
      docker "${sign_docker_args[@]}" "${INPUT_PYTHON_IMAGE}" "${sign_cli_args[@]}"
    fi
  fi

  export_native_sarif_reports "${PROVIDER}"
  resolve_cosign_bundle

  if [ "${SKIPPED_GATES}" -gt 0 ]; then
    FINAL_VERDICT="SKIPPED"
  else
    FINAL_VERDICT="PASS"
  fi
}

main "$@"
