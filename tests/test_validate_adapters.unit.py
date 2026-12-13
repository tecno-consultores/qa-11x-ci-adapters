# SPDX-License-Identifier: MIT
# Copyright (C) 2026 Jesus Palencia <sinfallas@gmail.com> (Creado en Tecno Consultores)
"""Unit and negative security tests for core/validate_adapters.py."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from validate_adapters import (
    audit_file,
    check_duplicate_yaml_keys,
    check_forbidden_commands,
    check_pinned_images,
    check_template_injection,
    check_timeout_present,
    discover_adapter_files,
    main,
)

REPO_ROOT = Path(__file__).resolve().parent.parent
PINNED_PY = (
    "sinfallas/base-python-uv:3.15@sha256:"
    "af07117bff4fe45e86f38e474ad16b45c8fd7e20b07952d1ec6d9d8a85b78653"
)


def test_real_repository_adapters_pass_with_zero_findings(
    capsys: pytest.CaptureFixture[str],
) -> None:
    """All 4 platform adapters and .github/workflows/ci.yml pass static auditing."""
    files = discover_adapter_files(REPO_ROOT)
    rel_paths = {str(p.relative_to(REPO_ROOT)) for p in files}
    assert {
        "templates/qa-11x-gate/template.yml",
        "azure-pipelines/qa-11x-gate.yml",
        "bitbucket/qa-11x-gate.yml",
        "forgejo/qa-11x-gate/action.yml",
        ".github/workflows/ci.yml",
    }.issubset(rel_paths)

    assert main(["--root", str(REPO_ROOT)]) == 0
    assert "0 findings" in capsys.readouterr().out

    assert main(["--root", str(REPO_ROOT), "--format", "json"]) == 0
    payload = json.loads(capsys.readouterr().out)
    assert payload == {"status": "PASS", "count": 0, "findings": []}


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
def test_blocks_verification_only_mutations(bad_line: str) -> None:
    """Verification-Only policy rejects deploy, push, publish, and write permissions."""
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
def test_blocks_npm_and_npx_invocations(bad_line: str) -> None:
    """Bans npm and npx inside base-node-ionic templates."""
    findings = check_forbidden_commands("bad.yml", [bad_line])
    assert any(f.rule_id == "ADAPTER-NPM-FORBIDDEN" for f in findings)


def test_ignores_comments_for_commands_and_images() -> None:
    """Comments documenting rules do not trigger false positives."""
    lines = [
        "# Never run git push or npm run lint or sinfallas/base-python-uv:3.15",
        f"image: {PINNED_PY}",
        "default: $[[ inputs.python_image ]]",
        "default: https://example.org/org/repo:123",
    ]
    assert check_forbidden_commands("ok.yml", lines) == []
    assert check_pinned_images("ok.yml", lines) == []


def test_detects_missing_timeout_and_unpinned_images() -> None:
    """Missing timeouts and unpinned image tags are flagged."""
    no_timeout = check_timeout_present("bad.yml", "jobs:\n  test:\n    runs-on: ubuntu-latest\n")
    assert len(no_timeout) == 1
    assert no_timeout[0].rule_id == "ADAPTER-TIMEOUT-MISSING"

    unpinned = check_pinned_images(
        "bad.yml",
        [
            "image: alpine:latest",
            "default: sinfallas/base-python-uv:3.15",
        ],
    )
    assert [f.rule_id for f in unpinned] == ["ADAPTER-IMAGE-UNPINNED", "ADAPTER-IMAGE-UNPINNED"]


def test_detects_duplicate_yaml_keys_while_ignoring_block_scalars_and_lists() -> None:
    """Detects duplicate keys per scope while ignoring block scalars, multi-doc, and list items."""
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
        "run: |",
        "  echo 'key: val'",
        "  echo 'key: val'",
    ]
    assert check_duplicate_yaml_keys("ok.yml", valid_yaml) == []

    dup_yaml = [
        "jobs:",
        "  qa:",
        "    timeout-minutes: 30",
        "    timeout-minutes: 15",
    ]
    findings = check_duplicate_yaml_keys("dup.yml", dup_yaml)
    assert len(findings) == 1
    assert findings[0].rule_id == "ADAPTER-YAML-DUP-KEY"
    assert findings[0].line == 4


def test_detects_sec_ci_inject_01_across_platforms() -> None:
    """Blocks untrusted template expressions inside run/script/bash blocks."""
    bad_yaml = [
        "steps:",
        "  - run: echo ${{ github.event.pull_request.title }}",
        "  - bash: |",
        "      # safe comment ${{ inputs.tier }}",
        "      echo $(System.PullRequest.SourceBranch)",
        "script:",
        '- echo "$[[ inputs.base_ref ]]"',
    ]
    findings = check_template_injection("inject.yml", bad_yaml)
    assert [f.rule_id for f in findings] == [
        "SEC-CI-INJECT-01",
        "SEC-CI-INJECT-01",
        "SEC-CI-INJECT-01",
    ]

    safe_yaml = [
        "steps:",
        "  - name: Safe step",
        "    env:",
        "      QA_TIER: ${{ inputs.tier }}",
        '    run: echo "${QA_TIER}"',
        "  - run: |",
        '      echo "${{ runner.os }}"',
        "    shell: bash",
    ]
    assert check_template_injection("safe.yml", safe_yaml) == []


def test_cli_explicit_bad_file_symlink_and_empty_root(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """CLI reports violations with exit 1, handles symlinks, and fails on empty roots."""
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

    link = tmp_path / "link.yml"
    link.symlink_to(bad)
    link_findings = audit_file(link, root=tmp_path)
    assert link_findings[0].rule_id == "ADAPTER-PATH-INVALID"
