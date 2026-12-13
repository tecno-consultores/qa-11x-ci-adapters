# SPDX-License-Identifier: MIT
# Copyright (C) 2026 Jesus Palencia <sinfallas@gmail.com> (Creado en Tecno Consultores)
"""Static security, schema, and Verification-Only auditor for QA-11X CI adapters (stdlib only)."""

from __future__ import annotations

import argparse
import json
import re
import sys
from collections.abc import Sequence
from dataclasses import asdict, dataclass
from pathlib import Path

ADAPTER_GLOBS: tuple[str, ...] = (
    "templates/**/*.yml",
    "templates/**/*.yaml",
    "azure-pipelines/**/*.yml",
    "azure-pipelines/**/*.yaml",
    "bitbucket/**/*.yml",
    "bitbucket/**/*.yaml",
    "forgejo/**/*.yml",
    "forgejo/**/*.yaml",
    ".github/workflows/**/*.yml",
    ".github/workflows/**/*.yaml",
)

KEY_LINE_RE = re.compile(
    r"^(?P<indent> *)(?P<dash>- )?(?P<key>[A-Za-z0-9_.-]+)[ \t]*:(?P<rest>.*)$"
)
BLOCK_SCALAR_RE = re.compile(r"^[ \t]*[|>][+-]?[0-9]*[ \t]*(?:#.*)?$")
TIMEOUT_RE = re.compile(
    r"^\s*(?:-\s*)?(?:timeout|timeoutInMinutes|max-time|timeout-minutes)\s*:",
    re.MULTILINE,
)
IMAGE_FIELD_RE = re.compile(
    r"""^\s*(?:-\s*)?(?:image|name|default)\s*:\s*["']?(?P<ref>[^\s"'#]+)["']?"""
)
KNOWN_REGISTRY_RE = re.compile(
    r"""(?P<ref>(?:sinfallas|rhysd|aquasec|grafana|prom|eqalpha|ghcr\.io|registry\.gitlab\.com|docker\.io)/[a-z0-9._/@:-]+)"""
)
PINNED_DIGEST_RE = re.compile(r"@sha256:[0-9a-f]{64}$")
NPM_NPX_RE = re.compile(
    r"(?:^|[;&|(\s])(?:npm|npx)\s+(?:run|ci|install|test|exec|publish|dlx|-y|@)"
)
FORBIDDEN_MUTATION_RE = re.compile(
    r"\b(?:git\s+push|(?:npm|pnpm|yarn|uv)\s+publish|twine\s+upload|"
    r"wrangler\s+(?:pages\s+)?deploy|kubectl\s+apply|helm\s+(?:upgrade|install)|"
    r"(?:terraform|tofu)\s+apply|pulumi\s+up|docker\s+push|gh\s+release\s+create)\b"
)
WRITE_PERMISSION_RE = re.compile(
    r"^\s*(?:contents|packages|deployments|actions|id-token|security-events)\s*:\s*write\b|"
    r"^\s*permissions\s*:\s*write-all\b"
)
SCRIPT_KEY_RE = re.compile(r"^(?P<indent> *)(?P<dash>- )?(?:run|script|bash|pwsh)\s*:(?P<rest>.*)$")
UNSAFE_EXPR_RE = re.compile(
    r"\$\{\{(?!\s*(?:runner\.|matrix\.|strategy\.))[^}]+\}\}|"
    r"\$\[\[\s*inputs\.[^\]]+\]\]|"
    r"\$\(\s*(?:System\.PullRequest|Build\.SourceBranchName|Build\.SourceVersionMessage)[^)]*\)"
)


@dataclass(frozen=True)
class AuditFinding:
    """Single static violation detected in a CI adapter or workflow YAML file."""

    file: str
    line: int
    rule_id: str
    message: str


@dataclass
class _YamlFrame:
    indent: int
    keys: set[str]


def _pop_frames(stack: list[_YamlFrame], indent: int, is_list_item: bool) -> _YamlFrame:
    while stack and (stack[-1].indent > indent or (is_list_item and stack[-1].indent == indent)):
        stack.pop()
    if not stack or stack[-1].indent < indent:
        stack.append(_YamlFrame(indent=indent, keys=set()))
    return stack[-1]


def _effective_key_indent(match: re.Match[str]) -> tuple[int, bool]:
    base_indent = len(match.group("indent"))
    is_list_item = match.group("dash") is not None
    return (base_indent + 2 if is_list_item else base_indent), is_list_item


@dataclass
class _YamlScanState:
    stack: list[_YamlFrame]
    block_indent: int | None = None


def _process_yaml_key_line(
    file_label: str, lineno: int, raw: str, state: _YamlScanState
) -> AuditFinding | None:
    match = KEY_LINE_RE.match(raw)
    if not match:
        return None
    key_indent, is_list_item = _effective_key_indent(match)
    frame = _pop_frames(state.stack, key_indent, is_list_item)
    key = match.group("key")
    finding = (
        AuditFinding(file_label, lineno, "ADAPTER-YAML-DUP-KEY", f"Duplicate key '{key}'.")
        if key in frame.keys
        else None
    )
    frame.keys.add(key)
    if BLOCK_SCALAR_RE.match(match.group("rest")):
        state.block_indent = key_indent
    return finding


def _should_skip_yaml_line(raw: str, state: _YamlScanState) -> bool:
    stripped = raw.strip()
    if not stripped or stripped.startswith("#"):
        return True
    indent = len(raw) - len(raw.lstrip(" "))
    if state.block_indent is not None:
        if indent > state.block_indent:
            return True
        state.block_indent = None
    if stripped in ("---", "..."):
        state.stack.clear()
        return True
    return False


def check_duplicate_yaml_keys(file_label: str, lines: Sequence[str]) -> list[AuditFinding]:
    """Detect duplicate mapping keys per YAML indentation scope while ignoring block scalars."""
    findings: list[AuditFinding] = []
    state = _YamlScanState(stack=[])
    for lineno, raw in enumerate(lines, start=1):
        if _should_skip_yaml_line(raw, state):
            continue
        hit = _process_yaml_key_line(file_label, lineno, raw, state)
        if hit is not None:
            findings.append(hit)
    return findings


def check_timeout_present(file_label: str, text: str) -> list[AuditFinding]:
    """Verify every CI template or workflow declares an explicit execution timeout."""
    if TIMEOUT_RE.search(text):
        return []
    return [
        AuditFinding(
            file=file_label,
            line=1,
            rule_id="ADAPTER-TIMEOUT-MISSING",
            message="Missing explicit job/step timeout (timeout, timeoutInMinutes, max-time, or timeout-minutes).",
        )
    ]


def _is_dynamic_ref(ref: str) -> bool:
    return any(tok in ref for tok in ("$", "{", "}", "[", "]"))


def _is_unpinned_concrete_ref(ref: str) -> bool:
    if _is_dynamic_ref(ref) or ref.startswith(("http://", "https://")):
        return False
    return PINNED_DIGEST_RE.search(ref) is None


def _extract_image_refs(raw: str) -> list[str]:
    refs: list[str] = []
    field_match = IMAGE_FIELD_RE.match(raw)
    if field_match:
        key_name = raw.lstrip().removeprefix("-").lstrip().split(":", 1)[0].strip()
        candidate = field_match.group("ref").rstrip(",;")
        is_tagged_path = "/" in candidate and (":" in candidate or "@sha256:" in candidate)
        if key_name == "image" or is_tagged_path:
            refs.append(candidate)
    for match in KNOWN_REGISTRY_RE.finditer(raw):
        ref = match.group("ref").rstrip(",;\"'")
        if ref not in refs:
            refs.append(ref)
    return refs


def check_pinned_images(file_label: str, lines: Sequence[str]) -> list[AuditFinding]:
    """Ensure every concrete container image reference is pinned by @sha256:<64-hex>."""
    findings: list[AuditFinding] = []
    for lineno, raw in enumerate(lines, start=1):
        if raw.lstrip().startswith("#"):
            continue
        for ref in _extract_image_refs(raw):
            if _is_unpinned_concrete_ref(ref):
                findings.append(
                    AuditFinding(
                        file=file_label,
                        line=lineno,
                        rule_id="ADAPTER-IMAGE-UNPINNED",
                        message=f"Container image '{ref}' is not pinned by @sha256 digest.",
                    )
                )
    return findings


def check_forbidden_commands(file_label: str, lines: Sequence[str]) -> list[AuditFinding]:
    """Enforce Verification-Only policy and pnpm-only rule inside adapters."""
    findings: list[AuditFinding] = []
    for lineno, raw in enumerate(lines, start=1):
        stripped = raw.lstrip()
        if stripped.startswith("#"):
            continue
        if NPM_NPX_RE.search(raw):
            findings.append(
                AuditFinding(
                    file=file_label,
                    line=lineno,
                    rule_id="ADAPTER-NPM-FORBIDDEN",
                    message="Forbidden npm/npx invocation; use pnpm / pnpm dlx exclusively.",
                )
            )
        if FORBIDDEN_MUTATION_RE.search(raw) or WRITE_PERMISSION_RE.search(raw):
            findings.append(
                AuditFinding(
                    file=file_label,
                    line=lineno,
                    rule_id="ADAPTER-VERIFY-ONLY",
                    message="Verification-Only violation: deploy, publish, push, or write permission detected.",
                )
            )
    return findings


def _scan_script_line(file_label: str, lineno: int, content: str) -> AuditFinding | None:
    if content.lstrip().startswith("#"):
        return None
    if UNSAFE_EXPR_RE.search(content):
        return AuditFinding(
            file=file_label,
            line=lineno,
            rule_id="SEC-CI-INJECT-01",
            message="Untrusted CI expression interpolated directly in script/run; bind via env/variables.",
        )
    return None


def _in_script_block(indent: int, script_indent: int, stripped: str) -> bool:
    return indent > script_indent or (indent == script_indent and stripped.startswith("- "))


def _check_script_header(
    file_label: str, lineno: int, raw: str
) -> tuple[int | None, AuditFinding | None]:
    match = SCRIPT_KEY_RE.match(raw)
    if not match:
        return None, None
    rest = match.group("rest").strip()
    if not rest or BLOCK_SCALAR_RE.match(rest):
        key_indent, _ = _effective_key_indent(match)
        return key_indent, None
    return None, _scan_script_line(file_label, lineno, rest)


def _step_script_block(
    file_label: str, lineno: int, raw: str, script_indent: int | None
) -> tuple[int | None, AuditFinding | None]:
    stripped = raw.strip()
    indent = len(raw) - len(raw.lstrip(" "))
    if script_indent is not None and _in_script_block(indent, script_indent, stripped):
        return script_indent, _scan_script_line(file_label, lineno, raw)
    return _check_script_header(file_label, lineno, raw)


def check_template_injection(file_label: str, lines: Sequence[str]) -> list[AuditFinding]:
    """Detect SEC-CI-INJECT-01 unsafe expression interpolation inside run/script/bash blocks."""
    findings: list[AuditFinding] = []
    script_indent: int | None = None
    for lineno, raw in enumerate(lines, start=1):
        if not raw.strip():
            continue
        script_indent, hit = _step_script_block(file_label, lineno, raw, script_indent)
        if hit is not None:
            findings.append(hit)
    return findings


def audit_file(path: Path, root: Path | None = None) -> list[AuditFinding]:
    """Run all static CI adapter checks against a single YAML file."""
    if path.is_symlink() or not path.is_file():
        return [
            AuditFinding(
                file=str(path),
                line=1,
                rule_id="ADAPTER-PATH-INVALID",
                message="Target adapter path must be a regular non-symlink file.",
            )
        ]
    label = str(path.relative_to(root)) if root and path.is_relative_to(root) else str(path)
    text = path.read_text(encoding="utf-8")
    lines = text.splitlines()
    findings: list[AuditFinding] = []
    findings.extend(check_duplicate_yaml_keys(label, lines))
    findings.extend(check_timeout_present(label, text))
    findings.extend(check_pinned_images(label, lines))
    findings.extend(check_forbidden_commands(label, lines))
    findings.extend(check_template_injection(label, lines))
    return findings


def discover_adapter_files(root: Path) -> list[Path]:
    """Find all CI adapter and workflow YAML files under the repository root."""
    discovered: list[Path] = []
    for pattern in ADAPTER_GLOBS:
        discovered.extend(sorted(root.glob(pattern)))
    return sorted(set(discovered))


def _format_findings(findings: Sequence[AuditFinding], output_format: str) -> str:
    if output_format == "json":
        payload = {
            "status": "FAIL" if findings else "PASS",
            "count": len(findings),
            "findings": [asdict(item) for item in findings],
        }
        return json.dumps(payload, indent=2) + "\n"
    if not findings:
        return "✔ [validate_adapters] All CI adapters passed Verification-Only & security checks (0 findings).\n"
    rows = [f"{item.file}:{item.line} [{item.rule_id}] {item.message}" for item in findings]
    return "\n".join(rows) + "\n"


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Audit QA-11X CI adapters for security, schema integrity, and Verification-Only compliance."
    )
    parser.add_argument("--root", default=".", help="Repository root directory to scan.")
    parser.add_argument(
        "--format",
        choices=("text", "json"),
        default="text",
        help="Output format (text or json).",
    )
    parser.add_argument("files", nargs="*", help="Optional explicit adapter YAML paths to audit.")
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    """CLI entrypoint returning 0 if all adapters pass, 1 otherwise."""
    args = _build_parser().parse_args(argv)
    root = Path(args.root).resolve()
    targets = (
        [Path(item).resolve() for item in args.files]
        if args.files
        else discover_adapter_files(root)
    )
    if not targets:
        sys.stderr.write(f"ERROR: No CI adapter YAML files found under '{root}'.\n")
        return 1
    findings: list[AuditFinding] = []
    for target in targets:
        findings.extend(audit_file(target, root=root))
    sys.stdout.write(_format_findings(findings, args.format))
    return 1 if findings else 0


if __name__ == "__main__":
    raise SystemExit(main())
