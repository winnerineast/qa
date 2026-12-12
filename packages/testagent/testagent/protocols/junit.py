"""Stdlib JUnit XML and Go `go test -json` test-result parsers."""

from __future__ import annotations

import json
from typing import Literal
import xml.etree.ElementTree as ET

from pydantic import BaseModel, ConfigDict, Field


class FailedTestCase(BaseModel):
    """Normalized failed test case extracted from JUnit XML or `go test -json`."""

    model_config = ConfigDict(extra="forbid")

    test_id: str
    name: str
    package: str = ""
    path: str | None = None
    line: int | None = None
    detail: str = ""


class ParsedTestRun(BaseModel):
    """Aggregate pass/fail counts and failure details from a structured test report."""

    model_config = ConfigDict(extra="forbid")

    passed: int
    failed: int
    skipped: int = 0
    failures: list[FailedTestCase] = Field(default_factory=list)
    protocol: Literal["junit_xml", "go_test_json"]


def _attr_int(elem: ET.Element, key: str, default: int = 0) -> int:
    val = elem.attrib.get(key, "").strip()
    return int(val) if val.isdigit() else default


def parse_junit_xml(xml_text: str) -> ParsedTestRun:
    """Parse JUnit XML (`<testsuites>` or `<testsuite>`) into normalized test results."""
    stripped = xml_text.strip()
    if not stripped:
        raise ValueError("Empty JUnit XML payload")
    root = ET.fromstring(stripped)

    if root.tag == "testsuite":
        suites = [root]
    elif root.tag == "testsuites":
        suites = list(root.findall(".//testsuite"))
        if not suites and root.findall("testcase"):
            suites = [root]
    else:
        raise ValueError(f"Unexpected JUnit XML root element: <{root.tag}>")

    passed = 0
    failed = 0
    skipped = 0
    failures: list[FailedTestCase] = []
    seen_cases = False

    for suite in suites:
        suite_name = suite.attrib.get("name", "").strip()
        cases = suite.findall("testcase")
        if not cases:
            total = _attr_int(suite, "tests")
            s_fail = _attr_int(suite, "failures") + _attr_int(suite, "errors")
            s_skip = _attr_int(suite, "skipped")
            failed += s_fail
            skipped += s_skip
            passed += max(0, total - s_fail - s_skip)
            continue

        seen_cases = True
        for tc in cases:
            name = tc.attrib.get("name", "").strip() or "unnamed_test"
            classname = tc.attrib.get("classname", "").strip() or suite_name
            file_attr = tc.attrib.get("file", "").strip() or None
            line_raw = tc.attrib.get("line", "").strip()
            line_no = int(line_raw) if line_raw.isdigit() else None

            fail_elem = tc.find("failure")
            if fail_elem is None:
                fail_elem = tc.find("error")
            if fail_elem is not None:
                failed += 1
                msg_part = fail_elem.attrib.get("message", "").strip()
                body_part = (fail_elem.text or "").strip()
                detail = "\n".join(p for p in (msg_part, body_part) if p).strip()[-2048:]
                test_id = f"{file_attr}::{name}" if file_attr and "::" not in name else (
                    f"{classname}::{name}" if classname and "::" not in name else name
                )
                failures.append(
                    FailedTestCase(
                        test_id=test_id,
                        name=name,
                        package=classname,
                        path=file_attr,
                        line=line_no,
                        detail=detail,
                    )
                )
            elif tc.find("skipped") is not None:
                skipped += 1
            else:
                passed += 1

    if not suites and not seen_cases:
        raise ValueError("JUnit XML contained no <testsuite> elements")

    return ParsedTestRun(
        passed=passed,
        failed=failed,
        skipped=skipped,
        failures=failures,
        protocol="junit_xml",
    )


def parse_go_test_json(jsonl_text: str) -> ParsedTestRun:
    """Parse Go `go test -json` NDJSON event stream into normalized test results."""
    events_seen = 0
    passed = 0
    failed = 0
    skipped = 0
    test_outputs: dict[tuple[str, str], list[str]] = {}
    pkg_outputs: dict[str, list[str]] = {}
    test_failures: list[FailedTestCase] = []
    failed_pkgs_with_test: set[str] = set()
    failed_pkgs_all: list[str] = []

    for raw_ln in jsonl_text.splitlines():
        ln = raw_ln.strip()
        if not ln or not ln.startswith("{"):
            continue
        try:
            ev = json.loads(ln)
        except ValueError:
            continue
        if not isinstance(ev, dict) or "Action" not in ev:
            continue
        events_seen += 1

        action = str(ev.get("Action") or "").strip().lower()
        pkg = str(ev.get("Package") or "").strip()
        test = str(ev.get("Test") or "").strip()
        out_line = str(ev.get("Output") or "")

        if action in ("output", "build-output") and out_line:
            if test:
                buf = test_outputs.setdefault((pkg, test), [])
                buf.append(out_line)
                if len(buf) > 80:
                    del buf[0]
            else:
                buf = pkg_outputs.setdefault(pkg, [])
                buf.append(out_line)
                if len(buf) > 80:
                    del buf[0]
            continue

        if test:
            if action == "pass":
                passed += 1
            elif action == "skip":
                skipped += 1
            elif action == "fail":
                failed += 1
                if pkg:
                    failed_pkgs_with_test.add(pkg)
                detail = "".join(test_outputs.get((pkg, test), [])).strip()[-2048:]
                test_id = f"{pkg}::{test}" if pkg else test
                test_failures.append(
                    FailedTestCase(
                        test_id=test_id,
                        name=test,
                        package=pkg,
                        detail=detail,
                    )
                )
        elif action in ("fail", "build-fail") and pkg and pkg not in failed_pkgs_all:
            failed_pkgs_all.append(pkg)

    if events_seen == 0:
        raise ValueError("Expected go test -json event stream")

    for pkg in failed_pkgs_all:
        if pkg not in failed_pkgs_with_test:
            failed += 1
            detail = "".join(pkg_outputs.get(pkg, [])).strip()[-2048:]
            test_failures.append(
                FailedTestCase(
                    test_id=f"{pkg}::build",
                    name="",
                    package=pkg,
                    detail=detail,
                )
            )

    return ParsedTestRun(
        passed=passed,
        failed=failed,
        skipped=skipped,
        failures=test_failures,
        protocol="go_test_json",
    )
