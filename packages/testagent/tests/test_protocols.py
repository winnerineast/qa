"""Tests for stdlib SARIF 2.1.0, compiler diagnostics, JUnit XML, and `go test -json` parsers."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from testagent.protocols import (
    parse_compiler_diagnostics,
    parse_go_test_json,
    parse_junit_xml,
    parse_sarif,
)


def test_parse_sarif_normalizes_windows_uris_and_levels(tmp_path: Path) -> None:
    exec_dir = tmp_path / "sb"
    exec_dir.mkdir()
    win_uri = (exec_dir / "pkg" / "worker.ts").resolve().as_uri()
    sarif_doc = {
        "version": "2.1.0",
        "runs": [
            {
                "tool": {"driver": {"name": "eslint"}},
                "results": [
                    {
                        "ruleId": "no-undef",
                        "level": "error",
                        "message": {"text": "Undefined symbol foo"},
                        "locations": [
                            {
                                "physicalLocation": {
                                    "artifactLocation": {"uri": win_uri},
                                    "region": {"startLine": 12, "endLine": 14},
                                }
                            }
                        ],
                    },
                    {
                        "ruleId": "prefer-const",
                        "level": "warning",
                        "message": {"text": "Use const instead of let"},
                        "locations": [
                            {
                                "physicalLocation": {
                                    "artifactLocation": {"uri": "web/app.js"},
                                    "region": {"startLine": 5},
                                }
                            }
                        ],
                    },
                    {
                        "ruleId": "style-note",
                        "level": "note",
                        "message": {"text": "Consider renaming"},
                        "locations": [
                            {
                                "physicalLocation": {
                                    "artifactLocation": {"uri": "web/app.js"},
                                    "region": {"startLine": 9},
                                }
                            }
                        ],
                    },
                ],
            }
        ],
    }
    diags = parse_sarif(json.dumps(sarif_doc), exec_dir)
    assert len(diags) == 3
    assert diags[0].path == "pkg/worker.ts"
    assert diags[0].line_start == 12
    assert diags[0].line_end == 14
    assert diags[0].severity == "high"
    assert diags[0].category == "bug"
    assert diags[0].tool == "eslint"
    assert diags[1].severity == "medium"
    assert diags[1].category == "rule_violation"
    assert diags[2].severity == "low"


def test_parse_compiler_diagnostics_go_vet_and_tsc(tmp_path: Path) -> None:
    raw = (
        "# example.com/agent_rm/internal/review\n"
        "internal/review/gate.go:42:10: printf: Sprintf format %d has arg of wrong type string\n"
        "cmd/cli/main.go:88:2: undefined: missingHelper\n"
        "web/panel.ts(15,4): error TS2304: Cannot find name 'PanelState'.\n"
    )
    diags = parse_compiler_diagnostics(raw, tmp_path, tool="go_vet")
    assert len(diags) == 3
    assert diags[0].path == "internal/review/gate.go"
    assert diags[0].line_start == 42
    assert diags[0].severity == "medium"
    assert diags[1].path == "cmd/cli/main.go"
    assert diags[1].severity == "high"
    assert diags[1].category == "bug"
    assert diags[2].path == "web/panel.ts"
    assert diags[2].rule_id == "TS2304"
    assert diags[2].severity == "high"


def test_parse_junit_xml_handles_suites_failures_and_skips() -> None:
    xml_text = """<?xml version="1.0" encoding="utf-8"?>
<testsuites>
  <testsuite name="unit" tests="3" failures="1" errors="0" skipped="1">
    <testcase classname="pkg.calc" name="test_add" time="0.01"/>
    <testcase classname="pkg.calc" name="test_div" file="tests/test_calc.py" line="18">
      <failure message="ZeroDivisionError">Traceback line 18</failure>
    </testcase>
    <testcase classname="pkg.calc" name="test_skip">
      <skipped message="optional"/>
    </testcase>
  </testsuite>
</testsuites>
"""
    res = parse_junit_xml(xml_text)
    assert res.protocol == "junit_xml"
    assert res.passed == 1
    assert res.failed == 1
    assert res.skipped == 1
    assert len(res.failures) == 1
    assert res.failures[0].test_id == "tests/test_calc.py::test_div"
    assert "ZeroDivisionError" in res.failures[0].detail

    with pytest.raises(ValueError):
        parse_junit_xml("")


def test_parse_go_test_json_extracts_counts_and_failures() -> None:
    events = [
        {"Action": "run", "Package": "example.com/app/internal/core", "Test": "TestPass"},
        {"Action": "pass", "Package": "example.com/app/internal/core", "Test": "TestPass"},
        {"Action": "run", "Package": "example.com/app/internal/core", "Test": "TestSkip"},
        {"Action": "skip", "Package": "example.com/app/internal/core", "Test": "TestSkip"},
        {"Action": "run", "Package": "example.com/app/internal/core", "Test": "TestBroken"},
        {
            "Action": "output",
            "Package": "example.com/app/internal/core",
            "Test": "TestBroken",
            "Output": "    core_test.go:19: expected 2, got 1\n",
        },
        {"Action": "fail", "Package": "example.com/app/internal/core", "Test": "TestBroken"},
        {"Action": "fail", "Package": "example.com/app/internal/core"},
    ]
    res = parse_go_test_json("\n".join(json.dumps(e) for e in events))
    assert res.protocol == "go_test_json"
    assert res.passed == 1
    assert res.failed == 1
    assert res.skipped == 1
    assert len(res.failures) == 1
    assert res.failures[0].test_id == "example.com/app/internal/core::TestBroken"
    assert res.failures[0].package == "example.com/app/internal/core"
    assert res.failures[0].name == "TestBroken"
    assert "expected 2, got 1" in res.failures[0].detail
