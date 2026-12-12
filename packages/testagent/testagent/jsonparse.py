"""Zero-content structural JSON parser for LLM responses."""

from __future__ import annotations

import hashlib
import json
import re
from typing import Any, Sequence

from testagent.contracts import JsonDiagnostic

_THINK_BLOCK_RE = re.compile(r"<think>[\s\S]*?</think>", re.IGNORECASE)
_FENCE_BLOCK_RE = re.compile(r"```(?:json)?\s*([\s\S]*?)\s*```", re.IGNORECASE)


def _sha256_16(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8", errors="replace")).hexdigest()[:16]


def _iter_balanced_json_objects(text: str) -> list[str]:
    """Scan `text` for all top-level balanced `{...}` spans respecting JSON string literals."""
    found: list[str] = []
    pos = 0
    n = len(text)
    while pos < n:
        start = text.find("{", pos)
        if start == -1:
            break
        depth = 0
        in_string = False
        escape = False
        closed = False
        for idx in range(start, n):
            ch = text[idx]
            if in_string:
                if escape:
                    escape = False
                elif ch == "\\":
                    escape = True
                elif ch == '"':
                    in_string = False
                continue
            if ch == '"':
                in_string = True
            elif ch == "{":
                depth += 1
            elif ch == "}":
                depth -= 1
                if depth == 0:
                    found.append(text[start : idx + 1])
                    pos = idx + 1
                    closed = True
                    break
        if not closed:
            pos = start + 1
    return found


def parse_json_with_diagnostic(
    raw_text: str,
    required_keys: Sequence[str] = (),
) -> tuple[dict[str, Any] | None, JsonDiagnostic]:
    """Parse JSON object from model output without ever echoing raw text in diagnostics."""
    char_count = len(raw_text)
    raw_hash = _sha256_16(raw_text)
    had_think = "<think>" in raw_text.lower()
    stripped = raw_text.strip()
    had_fence = "```" in stripped

    if not stripped:
        return None, JsonDiagnostic(
            ok=False,
            failure_kind="empty_response",
            char_count=char_count,
            raw_sha256_16=raw_hash,
            had_think_tag=had_think,
            had_code_fence=had_fence,
        )

    if had_think and "</think>" not in stripped.lower():
        return None, JsonDiagnostic(
            ok=False,
            failure_kind="truncated_think_tag",
            char_count=char_count,
            raw_sha256_16=raw_hash,
            had_think_tag=True,
            had_code_fence=had_fence,
        )

    cleaned = _THINK_BLOCK_RE.sub("", stripped).strip()
    candidates: list[str] = []
    seen: set[str] = set()
    for match in _FENCE_BLOCK_RE.finditer(cleaned):
        had_fence = True
        for obj in _iter_balanced_json_objects(match.group(1).strip()):
            if obj not in seen:
                seen.add(obj)
                candidates.append(obj)
    for obj in _iter_balanced_json_objects(cleaned):
        if obj not in seen:
            seen.add(obj)
            candidates.append(obj)

    if not candidates:
        return None, JsonDiagnostic(
            ok=False,
            failure_kind="no_json_object",
            char_count=char_count,
            raw_sha256_16=raw_hash,
            had_think_tag=had_think,
            had_code_fence=had_fence,
        )

    best_prio = 0
    best_kind = "json_decode_error"
    best_missing: list[str] = []
    for cand in candidates:
        try:
            parsed = json.loads(cand)
        except json.JSONDecodeError:
            if best_prio < 1:
                best_prio = 1
                best_kind = "json_decode_error"
            continue

        if not isinstance(parsed, dict):
            if best_prio < 2:
                best_prio = 2
                best_kind = "not_json_object"
            continue

        missing = [k for k in required_keys if k not in parsed]
        if not missing:
            return parsed, JsonDiagnostic(
                ok=True,
                failure_kind="",
                char_count=char_count,
                raw_sha256_16=raw_hash,
                had_think_tag=had_think,
                had_code_fence=had_fence,
            )
        if best_prio < 3:
            best_prio = 3
            best_kind = "missing_required_keys"
            best_missing = missing

    return None, JsonDiagnostic(
        ok=False,
        failure_kind=best_kind,
        char_count=char_count,
        raw_sha256_16=raw_hash,
        had_think_tag=had_think,
        had_code_fence=had_fence,
        missing_keys=best_missing,
    )
