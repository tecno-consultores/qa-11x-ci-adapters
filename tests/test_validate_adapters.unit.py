# SPDX-License-Identifier: MIT
# Copyright (C) 2026 Jesus Palencia <sinfallas@gmail.com> (Creado en Tecno Consultores)
"""Unit and negative security tests for core/validate_adapters.py (REQ-001, REQ-005, REQ-007, REQ-008)."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from core.sarif_to_ci import SarifValidationError
from core.validate_adapters import (
    audit_file,
    check_action_ref_pinning,
    check_checkout_persist_credentials,
    check_ci_shell_escape,
    check_docker_hardening,
    check_duplicate_yaml_keys,
    check_fleet_lock_parity,
    check_forbidden_commands,
    check_inline_flow_duplicate_keys,
    check_pinned_images,
    check_pull_request_target,
    check_template_injection,
    check_timeout_present,
    discover_adapter_files,
    load_fleet_lock,
    main,
)

REPO_ROOT = Path(__file__).resolve().parent.parent
PINNED_PY = (
    "sinfallas/base-python-uv:3.15@sha256:"
    "b7b2fe03853e3e26229d3f61bb0a92ccfae3251b450eb402cd5f9c57e0e530f7"
)
PINNED_NODE = (
    "sinfallas/base-node-ionic:26@sha256:"
    "3349056a95914ff0d8ea2373ef21f9519d2350c5fbf14cbc99b5b87b1904ccf9"
)
PINNED_BASH_DIGEST = "sha256:9aa9aff39303b33268917378585f1706cfec079a02aaabc6bf29c8df2cd5059d"
PINNED_BASH = f"sinfallas/base-bash-qa@{PINNED_BASH_DIGEST}"
PINNED_GRAPHIFY = (
    "sinfallas/remote-graphify@sha256:"
    "25519c837d7a772de97928565ea9765ad3b87230a7c2d5160dc3f87e6065692c"
)


def _write_fleet_lock(path: Path, py_digest: str | None = None) -> Path:
    payload = {
        "schema_version": "1.0",
        "manifest_sha256": "sha256:" + "0" * 64,
        "certified_at": "2026-12-14T12:00:00Z",
        "images": [
            {
                "id": "bash-qa",
                "repo": "sinfallas/base-bash-qa",
                "tag": "latest",
                "digest": PINNED_BASH.split("@", 1)[1],
            },
            {
                "id": "node-ionic-26",
                "repo": "sinfallas/base-node-ionic",
                "tag": "26",
                "digest": PINNED_NODE.split("@", 1)[1],
            },
            {
                "id": "python-uv-3.15",
                "repo": "sinfallas/base-python-uv",
                "tag": "3.15",
                "digest": py_digest or PINNED_PY.split("@", 1)[1],
            },
            {
                "id": "remote-graphify",
                "repo": "sinfallas/remote-graphify",
                "tag": "latest",
                "digest": PINNED_GRAPHIFY.split("@", 1)[1],
            },
        ],
    }
    path.write_text(json.dumps(payload, indent=2), encoding="utf-8")
    return path


def test_req_001_req_005_real_repository_adapters_and_fleet_parity(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """REQ-001 / REQ-005: All 4 adapters, ci.yml, and docker-compose.qa.yml pass with 0 findings."""
    files = discover_adapter_files(REPO_ROOT)
    rel_paths = {str(p.relative_to(REPO_ROOT)) for p in files}
    assert {
        "templates/qa-11x-gate/template.yml",
        "azure-pipelines/qa-11x-gate.yml",
        "bitbucket/qa-11x-gate.yml",
        "forgejo/qa-11x-gate/action.yml",
        ".github/workflows/ci.yml",
        "docker-compose.qa.yml",
    }.issubset(rel_paths)

    lock_path = _write_fleet_lock(tmp_path / "fleet.lock.json")
    assert main(["--root", str(REPO_ROOT), "--fleet-lock", str(lock_path)]) == 0
    assert "0 findings" in capsys.readouterr().out

    assert main(["--root", str(REPO_ROOT), "--format", "json"]) == 0
    payload = json.loads(capsys.readouterr().out)
    assert payload == {"status": "PASS", "count": 0, "findings": []}

    azure_text = (REPO_ROOT / "azure-pipelines" / "qa-11x-gate.yml").read_text("utf-8")
    assert "checkout: qa11xAdapters" in azure_text
    assert "CodeAnalysisLogs" in azure_text
    assert "PublishTestResults@2" in azure_text
    assert "PublishCodeCoverageResults@2" in azure_text
    assert "ubuntu-latest" not in azure_text

    gitlab_text = (REPO_ROOT / "templates" / "qa-11x-gate" / "template.yml").read_text("utf-8")
    assert "runner_sha256" in gitlab_text
    assert "checkout --detach" in gitlab_text
    assert "coverage_report:" in gitlab_text


@pytest.mark.parametrize(
    "bad_line",
    [
        "      git push origin main",
        "      npm publish --access public",
        "      pnpm publish --no-git-checks",
        "      wrangler deploy",
        "      kubectl apply -f deploy.yaml",
        "      terraform apply -auto-approve",
        "  contents: write",
        "permissions: write-all",
    ],
)
def test_req_005_blocks_verification_only_mutations(bad_line: str) -> None:
    """REQ-005: Verification-Only policy rejects deploy, push, publish, and write permissions."""
    findings = check_forbidden_commands("bad.yml", [bad_line])
    assert any(f.rule_id == "ADAPTER-VERIFY-ONLY" for f in findings)


@pytest.mark.parametrize(
    "bad_line",
    [
        "      npm run lint",
        "      npm ci",
        "      npx @sinfallas/mcp-qa-11x audit",
    ],
)
def test_req_005_blocks_npm_and_npx_invocations(bad_line: str) -> None:
    """REQ-005: Bans npm and npx inside base-node-ionic templates."""
    findings = check_forbidden_commands("bad.yml", [bad_line])
    assert any(f.rule_id == "ADAPTER-NPM-FORBIDDEN" for f in findings)


def test_req_005_ignores_comments_and_catches_unpinned_images_and_timeout() -> None:
    """REQ-005: Comments are ignored while missing timeouts and unpinned images fail."""
    lines = [
        "# Never run git push or npm run lint or sinfallas/base-python-uv:3.15",
        f"image: {PINNED_PY}",
        "default: $[[ inputs.python_image ]]",
        "default: https://example.org/org/repo:123",
    ]
    assert check_forbidden_commands("ok.yml", lines) == []
    assert check_pinned_images("ok.yml", lines) == []

    no_timeout = check_timeout_present("bad.yml", "jobs:\n  test:\n    runs-on: ubuntu-24.04\n")
    assert len(no_timeout) == 1
    assert no_timeout[0].rule_id == "ADAPTER-TIMEOUT-MISSING"
    assert check_timeout_present("docker-compose.qa.yml", "services:\n  qa:\n") == []

    unpinned = check_pinned_images(
        "bad.yml", ["image: alpine:latest", "default: sinfallas/base-python-uv:3.15"]
    )
    assert [f.rule_id for f in unpinned] == ["ADAPTER-IMAGE-UNPINNED", "ADAPTER-IMAGE-UNPINNED"]


def test_req_005_detects_block_and_inline_flow_duplicate_yaml_keys() -> None:
    """REQ-005: Detects duplicate keys in both block mappings and nested inline flow mappings."""
    valid_yaml = [
        "spec:",
        "  inputs:",
        "    tier:",
        "      default: auto",
        "---",
        "parameters:",
        "  - name: tier",
        "    type: string",
        "  - name: lang",
        "    type: string",
        'env: {a: "k: v", b: [1, 2], c: "${{ inputs.tier }}"} # {a: 1, a: 2}',
        "run: |",
        "  echo '{dup: 1, dup: 2}'",
        "  echo 'key: val'",
    ]
    assert check_duplicate_yaml_keys("ok.yml", valid_yaml) == []

    dup_block = [
        "jobs:",
        "  qa:",
        "    timeout-minutes: 30",
        "    timeout-minutes: 15",
    ]
    block_hits = check_duplicate_yaml_keys("dup.yml", dup_block)
    assert len(block_hits) == 1
    assert block_hits[0].rule_id == "ADAPTER-YAML-DUP-KEY"
    assert block_hits[0].line == 4

    dup_flow = [
        'env: {tier: auto, nested: {"a\\"b": 1, "a\\"b": 2}, tier: enterprise}',
        "empty: { : 1 }",
    ]
    flow_hits = check_inline_flow_duplicate_keys("flow.yml", dup_flow)
    assert len(flow_hits) == 2
    assert all(f.rule_id == "ADAPTER-YAML-DUP-KEY" for f in flow_hits)


def test_req_005_zizmor_action_ref_and_pr_target() -> None:
    """REQ-005: Enforces SEC-CI-ACTION-REF and SEC-CI-PR-TARGET-01."""
    action_lines = [
        "steps:",
        "  - uses: ./local-action",
        f"  - uses: docker://{PINNED_PY}",
        "  - uses: actions/checkout@fbc6f3992d24b796d5a048ff273f7fcc4a7b6c09",
        "  - uses: actions/checkout@v4",
        "  - uses: docker://alpine:latest",
    ]
    action_hits = check_action_ref_pinning("wf.yml", action_lines)
    assert [f.line for f in action_hits] == [5, 6]
    assert [f.rule_id for f in action_hits] == ["SEC-CI-ACTION-REF", "SEC-CI-ACTION-REF"]

    pr_hits = check_pull_request_target(
        "wf.yml",
        ["on:", "  pull_request_target:", "on: [push, pull_request_target]"],
    )
    assert [f.line for f in pr_hits] == [2, 3]
    assert [f.rule_id for f in pr_hits] == ["SEC-CI-PR-TARGET-01", "SEC-CI-PR-TARGET-01"]


def test_req_005_zizmor_artipacked_escape_and_docker_loop() -> None:
    """REQ-005: Enforces SEC-CI-ARTIPACKED-01, QA-CI-ESCAPE-01, and QA-DOCKER-LOOP-01."""
    artipacked_lines = [
        "steps:",
        "  - uses: actions/checkout@fbc6f3992d24b796d5a048ff273f7fcc4a7b6c09",
        "    with:",
        "      persist-credentials: false",
        "  - uses: actions/checkout@fbc6f3992d24b796d5a048ff273f7fcc4a7b6c09",
        "    with:",
        "      fetch-depth: 0",
        "  - checkout: self",
        "    fetchDepth: 0",
        "  - checkout: qa11xAdapters",
        "    persistCredentials: false",
    ]
    art_hits = check_checkout_persist_credentials("wf.yml", artipacked_lines)
    assert [f.line for f in art_hits] == [5, 8]
    assert [f.rule_id for f in art_hits] == ["SEC-CI-ARTIPACKED-01", "SEC-CI-ARTIPACKED-01"]

    esc_lines = [
        "steps:",
        '  - run: echo "$$PID_BUG"',
        "  - script: |",
        "      # comment $$SAFE",
        '      echo "$$LEAK"',
        '      echo "${SAFE}"',
        "  - name: outside",
        '    env: {X: "$$NOT_A_SCRIPT"}',
    ]
    esc_hits = check_ci_shell_escape("wf.yml", esc_lines)
    assert [f.line for f in esc_hits] == [2, 5]
    assert [f.rule_id for f in esc_hits] == ["QA-CI-ESCAPE-01", "QA-CI-ESCAPE-01"]


def test_req_005_docker_compose_hardening_qa_docker_loop_01() -> None:
    """REQ-005: Enforces QA-DOCKER-LOOP-01 restart 'no', resource limits, and zero docker.sock."""
    compose_bad = [
        "version: '3'",
        "services:",
        "  good:",
        '    restart: "no"',
        "    mem_limit: 512m",
        "    cpus: 1.0",
        "    pids_limit: 128",
        "  bad:",
        "    restart: always",
        "    ipc: host",
        "    volumes:",
        "      - /var/run/docker.sock:/var/run/docker.sock",
        "volumes:",
        "  data: {}",
    ]
    docker_hits = check_docker_hardening("docker-compose.qa.yml", compose_bad)
    assert len(docker_hits) == 3
    assert {f.rule_id for f in docker_hits} == {"QA-DOCKER-LOOP-01"}


def test_req_005_detects_sec_ci_inject_01_and_fleet_lock_drift(tmp_path: Path) -> None:
    """REQ-005: Blocks SEC-CI-INJECT-01 and detects fleet.lock.json digest drift offline."""
    bad_yaml = [
        "steps:",
        "  - run: echo ${{ github.event.pull_request.title }}",
        "  - bash: |",
        "      # safe comment ${{ inputs.tier }}",
        "      echo $(System.PullRequest.SourceBranch)",
        "script:",
        '- echo "$[[ inputs.base_ref ]]"',
    ]
    assert [f.rule_id for f in check_template_injection("inject.yml", bad_yaml)] == [
        "SEC-CI-INJECT-01",
        "SEC-CI-INJECT-01",
        "SEC-CI-INJECT-01",
    ]
    safe_yaml = [
        "steps:",
        "  - name: Safe",
        "    env:",
        "      QA_TIER: ${{ inputs.tier }}",
        '    run: echo "${QA_TIER}"',
        "  - run: |",
        '      echo "${{ runner.os }}"',
    ]
    assert check_template_injection("safe.yml", safe_yaml) == []

    drifted_lock = _write_fleet_lock(tmp_path / "drifted.json", py_digest="sha256:" + "f" * 64)
    sample = tmp_path / "sample.yml"
    sample.write_text(
        f"# comment {PINNED_PY}\nimage: {PINNED_PY}\n"
        f"other: sinfallas/unknown:1@sha256:{'a' * 64}\n",
        encoding="utf-8",
    )
    drift_hits = check_fleet_lock_parity(tmp_path, drifted_lock, [sample])
    assert len(drift_hits) == 2
    assert all(f.rule_id == "ADAPTER-FLEET-DRIFT" for f in drift_hits)

    for bad_lock, pattern in (
        ({"schema_version": "2.0", "images": []}, "schema_version"),
        ({"schema_version": "1.0", "images": []}, "non-empty"),
        ({"schema_version": "1.0", "images": ["bad"]}, "JSON object"),
        ({"schema_version": "1.0", "images": [{"repo": "x"}]}, "missing repo"),
        (
            {"schema_version": "1.0", "images": [{"repo": "x", "tag": "1", "digest": "bad"}]},
            "Invalid digest",
        ),
    ):
        lf = tmp_path / "bad_lock.json"
        lf.write_text(json.dumps(bad_lock), encoding="utf-8")
        with pytest.raises(SarifValidationError, match=pattern):
            load_fleet_lock(lf)


def test_req_005_req_007_cli_bad_file_symlink_and_bad_fleet_lock(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """REQ-005 / REQ-007: CLI reports findings, symlink rejections, and bad fleet locks."""
    assert main(["--root", str(tmp_path)]) == 1
    assert "No CI adapter YAML files found" in capsys.readouterr().err

    bad = tmp_path / "bad.yml"
    bad.write_text(
        "jobs:\n  deploy:\n    steps:\n      - run: git push origin main\n      - run: npm run lint\n",
        encoding="utf-8",
    )
    assert main(["--root", str(tmp_path), str(bad)]) == 1
    out = capsys.readouterr().out
    assert "ADAPTER-TIMEOUT-MISSING" in out
    assert "ADAPTER-VERIFY-ONLY" in out
    assert "ADAPTER-NPM-FORBIDDEN" in out

    bad_lock_args = [
        "--root",
        str(tmp_path),
        "--fleet-lock",
        str(tmp_path / "nope.json"),
        str(bad),
    ]
    assert main(bad_lock_args) == 1
    assert "ERROR:" in capsys.readouterr().err

    link = tmp_path / "link.yml"
    link.symlink_to(bad)
    assert audit_file(link, root=tmp_path)[0].rule_id == "ADAPTER-PATH-INVALID"


def test_req_008_enterprise_governance_config_and_calm_model() -> None:
    """REQ-008: Verifies .qa-11x.json enterprise enum, CALM 1.2 model, and zero stale links."""
    cfg = json.loads((REPO_ROOT / ".qa-11x.json").read_text(encoding="utf-8"))
    assert cfg["schemaVersion"] == 3
    assert cfg["tier"] == "enterprise"
    assert cfg["ruleZeroEphemeralDocker"] is True
    assert cfg["roadmapPolicy"] == "living"
    assert cfg["governanceDocs"]["ROADMAP.md"] == "enabled"
    assert set(cfg["governanceDocs"].values()).issubset({"enabled", "declined", "legacy_preserved"})

    calm = json.loads(
        (REPO_ROOT / "architecture" / "qa-11x-ci-adapters.calm.json").read_text(encoding="utf-8")
    )
    assert calm["$schema"] == "https://calm.finos.org/release/1.2/meta/calm.json"
    assert len(calm["nodes"]) >= 5
    assert len(calm["relationships"]) >= 4
    assert "verification-only-boundary" in calm["controls"]


def test_mandate5_compact_bounded_ansi_free_json(capsys: pytest.CaptureFixture[str]) -> None:
    """QA-AI-TOKEN-ECON-01: compact ANSI-free JSON, PASS<=2KB, bounded FAIL<=8KB, --full."""
    from core.validate_adapters import AuditFinding, _format_json_findings

    assert main(["--root", str(REPO_ROOT), "--json"]) == 0
    pass_raw = capsys.readouterr().out.strip()
    assert "\n" not in pass_raw
    assert "\x1b[" not in pass_raw
    assert len(pass_raw.encode("utf-8")) <= 2048

    many = [
        AuditFinding(file=f"w{i}.yml", line=1, rule_id="R1", message="\x1b[31mbad\x1b[0m")
        for i in range(30)
    ]
    raw_fail = _format_json_findings(many, limit=10, full=False).strip()
    assert "\n" not in raw_fail
    assert "\x1b[" not in raw_fail
    assert len(raw_fail.encode("utf-8")) <= 8192
    doc = json.loads(raw_fail)
    assert doc["truncated"] is True
    assert doc["remaining"] == 20
    assert len(doc["findings"]) == 10
    assert doc["findings"][0]["message"] == "bad"

    full_doc = json.loads(_format_json_findings(many, limit=10, full=True))
    assert "truncated" not in full_doc
    assert len(full_doc["findings"]) == 30


def test_c02_runner_pins_3231_and_templates_propagate_cosign_sidecar() -> None:
    """REQ-001 / REQ-002 (C-02): Runner pins @3.24.0 and all 4 templates wire QA11X_COSIGN_BUNDLE."""
    runner_text = (REPO_ROOT / "core" / "qa-11x-ci-runner.sh").read_text(encoding="utf-8")
    assert 'MCP_QA_11X_PKG="@sinfallas/mcp-qa-11x@3.24.0"' in runner_text
    assert "@sinfallas/mcp-qa-11x@3.20.1" not in runner_text

    for rel in (
        "templates/qa-11x-gate/template.yml",
        "azure-pipelines/qa-11x-gate.yml",
        "bitbucket/qa-11x-gate.yml",
        "forgejo/qa-11x-gate/action.yml",
    ):
        text = (REPO_ROOT / rel).read_text(encoding="utf-8")
        assert "QA11X_COSIGN_BUNDLE" in text

    gitlab_text = (REPO_ROOT / "templates" / "qa-11x-gate" / "template.yml").read_text("utf-8")
    assert "pr_verdict_attestation.json.cosign.bundle" in gitlab_text
    bb_text = (REPO_ROOT / "bitbucket" / "qa-11x-gate.yml").read_text("utf-8")
    assert "pr_verdict_attestation.json.cosign.bundle" in bb_text
    forgejo_text = (REPO_ROOT / "forgejo" / "qa-11x-gate" / "action.yml").read_text("utf-8")
    assert "cosign-bundle-present:" in forgejo_text
    assert "cosign-bundle-path:" in forgejo_text


def test_v120_extra_providers_jenkins_circleci_buildkite_audit_and_fail_closed(
    tmp_path: Path,
) -> None:
    """SPEC-CI-V120 REQ-003: Jenkins, CircleCI & Buildkite templates pass; bad Jenkinsfile fails."""
    discovered = {str(p.relative_to(REPO_ROOT)) for p in discover_adapter_files(REPO_ROOT)}
    assert "jenkins/Jenkinsfile.qa-11x" in discovered
    assert "circleci/qa-11x-gate.yml" in discovered
    assert "buildkite/qa-11x-gate.yml" in discovered

    for rel in (
        "jenkins/Jenkinsfile.qa-11x",
        "circleci/qa-11x-gate.yml",
        "buildkite/qa-11x-gate.yml",
    ):
        assert audit_file(REPO_ROOT / rel, root=REPO_ROOT) == []

    bad_jenkins = tmp_path / "Jenkinsfile.bad"
    bad_jenkins.write_text(
        "pipeline {\n  stages {\n    stage('bad') {\n      steps {\n"
        "        sh 'docker run -v /var/run/docker.sock:/var/run/docker.sock sinfallas/base-bash-qa:latest'\n"
        "        sh 'git push origin main'\n"
        "      }\n    }\n  }\n}\n",
        encoding="utf-8",
    )
    bad_rules = {f.rule_id for f in audit_file(bad_jenkins, root=tmp_path)}
    assert "ADAPTER-TIMEOUT-MISSING" in bad_rules
    assert "ADAPTER-IMAGE-UNPINNED" in bad_rules
    assert "ADAPTER-VERIFY-ONLY" in bad_rules
    assert "QA-DOCKER-LOOP-01" in bad_rules
