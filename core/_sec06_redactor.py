# SPDX-License-Identifier: MIT
# Copyright (C) 2026 Jesus Palencia <sinfallas@gmail.com> (Creado en Tecno Consultores)
"""Pure-stdlib SEC-06 secret redactor for SARIF findings and CI report outputs."""

from __future__ import annotations

import re

_REDACTION_RULES: tuple[tuple[re.Pattern[str], str], ...] = (
    (
        re.compile(
            r"-----BEGIN [A-Z0-9 ]{0,32}PRIVATE KEY-----[\s\S]*?"
            r"-----END [A-Z0-9 ]{0,32}PRIVATE KEY-----"
        ),
        "[REDACTED]",
    ),
    (
        re.compile(r"-----BEGIN [A-Z0-9 ]{0,32}PRIVATE KEY-----"),
        "[REDACTED]",
    ),
    (
        re.compile(
            r"""\b(Authorization["']?[ \t]*:[ \t]*["']?)"""
            r"""(?:(?:Bearer|Basic|Token|ApiKey|Digest)[ \t]+)?[^\s"',;)}]+""",
            re.IGNORECASE,
        ),
        r"\1[REDACTED]",
    ),
    (
        re.compile(r"""\b(Bearer)[ \t]+[^\s"',;)}]+""", re.IGNORECASE),
        r"\1 [REDACTED]",
    ),
    (
        re.compile(r"""([a-zA-Z][a-zA-Z0-9+.-]*://)[^/\s:@"']*:[^/\s@"']+(@)"""),
        r"\1[REDACTED]\2",
    ),
    (
        re.compile(r"\beyJ[A-Za-z0-9_-]{4,}\.[A-Za-z0-9_-]{4,}\.[A-Za-z0-9_-]{4,}\b"),
        "[REDACTED]",
    ),
    (
        re.compile(
            r"\b(?:(?:AKIA|ASIA)[0-9A-Z]{12,}"
            r"|(?:ghp|gho|ghu|ghs|ghr|github_pat|npm)_[A-Za-z0-9_-]{8,}"
            r"|glpat-[A-Za-z0-9_-]{8,}"
            r"|sk-[A-Za-z0-9_-]{12,}"
            r"|xox[baprs]-[A-Za-z0-9_-]{10,}"
            r"|AIza[A-Za-z0-9_-]{16,})\b"
        ),
        "[REDACTED]",
    ),
    (
        re.compile(
            r"""\b(token|access_token|api_key|apikey|secret|password|passwd)=[^\s"'&;,)}]+""",
            re.IGNORECASE,
        ),
        r"\1=[REDACTED]",
    ),
)


def redact_secrets(text: str) -> str:
    """Redact credentials, tokens, JWTs, PEM private keys, and DB URI secrets (SEC-06)."""
    cleaned = text
    for pattern, replacement in _REDACTION_RULES:
        cleaned = pattern.sub(replacement, cleaned)
    return cleaned
