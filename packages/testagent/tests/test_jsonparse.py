"""Tests for zero-content JSON parsing and structural diagnostics."""

from __future__ import annotations

from testagent.jsonparse import parse_json_with_diagnostic


def test_strips_think_and_code_fence_and_extracts_object() -> None:
    raw = '<think>internal chain of thought</think>\n```json\n{"status": "ok", "score": 0.9}\n```'
    obj, diag = parse_json_with_diagnostic(raw, required_keys=("status", "score"))
    assert diag.ok is True
    assert diag.had_think_tag is True
    assert diag.had_code_fence is True
    assert obj == {"status": "ok", "score": 0.9}


def test_failure_diagnostic_contains_no_raw_canary_text() -> None:
    canary = "SECRET_CANARY_DO_NOT_ECHO"
    raw = f"<think>{canary} never closed"
    obj, diag = parse_json_with_diagnostic(raw, required_keys=("verdict",))
    assert obj is None
    assert diag.ok is False
    assert diag.failure_kind == "truncated_think_tag"
    assert canary not in diag.model_dump_json()

    raw2 = f"not json at all {canary}"
    obj2, diag2 = parse_json_with_diagnostic(raw2, required_keys=("verdict",))
    assert obj2 is None
    assert diag2.failure_kind == "no_json_object"
    assert canary not in diag2.model_dump_json()

    raw3 = f'{{"other": "{canary}"}}'
    obj3, diag3 = parse_json_with_diagnostic(raw3, required_keys=("verdict",))
    assert obj3 is None
    assert diag3.failure_kind == "missing_required_keys"
    assert diag3.missing_keys == ["verdict"]
    assert canary not in diag3.model_dump_json()


def test_extracts_fenced_json_after_prose_and_unrelated_braces() -> None:
    raw = (
        'Look at `{non_json}` and dict {"note": "ignore"} first:\n'
        '```json\n{"findings": [{"id": 1}]}\n```\n'
        "End of note."
    )
    obj, diag = parse_json_with_diagnostic(raw, required_keys=("findings",))
    assert diag.ok is True
    assert diag.had_code_fence is True
    assert obj == {"findings": [{"id": 1}]}

    raw_multi = '{"meta": 1}\n{"diff": "--- a/x", "explanation": "fix"}'
    obj2, diag2 = parse_json_with_diagnostic(raw_multi, required_keys=("diff",))
    assert diag2.ok is True
    assert obj2 == {"diff": "--- a/x", "explanation": "fix"}
