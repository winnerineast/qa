"""Protocol-driven test-suite execution probe (`JUnit XML`, `go test -json`, or adapter stdout)."""

from __future__ import annotations

from pathlib import Path
import re
from typing import Sequence
import uuid

from testagent.contracts import Evidence, Finding, Repro, TargetProfile
from testagent.probes.base import ProbeContext, ProbeOutcome, make_fingerprint
from testagent.protocols import FailedTestCase, ParsedTestRun, parse_go_test_json, parse_junit_xml
from testagent.sandbox.runner import RunResult, run
from testagent.targets import get_target_adapter

_PYTEST_PASSED_RE = re.compile(r"\b(\d+)\s+passed\b")
_PYTEST_FAILED_RE = re.compile(r"\b(\d+)\s+failed\b")
_PYTEST_ERROR_RE = re.compile(r"\b(\d+)\s+errors?\b")
_FAILED_NODE_RE = re.compile(r"^(?:FAILED|ERROR)\s+(\S+)", re.MULTILINE)


def parse_suite_counts(output: str) -> tuple[int, int] | None:
    """Parse `(passed, failed)` from standard pytest summary output."""
    m_pass = list(_PYTEST_PASSED_RE.finditer(output))
    m_fail = list(_PYTEST_FAILED_RE.finditer(output))
    m_err = list(_PYTEST_ERROR_RE.finditer(output))
    if not (m_pass or m_fail or m_err):
        return None
    passed = int(m_pass[-1].group(1)) if m_pass else 0
    failed = int(m_fail[-1].group(1)) if m_fail else 0
    errors = int(m_err[-1].group(1)) if m_err else 0
    return passed, failed + errors


def extract_failed_nodeids(output: str) -> list[str]:
    """Extract unique pytest node IDs from FAILED/ERROR lines in execution order."""
    seen: set[str] = set()
    out: list[str] = []
    for m in _FAILED_NODE_RE.finditer(output):
        nodeid = m.group(1).strip().rstrip(":,")
        if nodeid and nodeid not in seen:
            seen.add(nodeid)
            out.append(nodeid)
    return out


def _render_cmd(
    template: Sequence[str],
    *,
    junit_path: Path | None = None,
    test_id: str | None = None,
    pkg: str = "",
    test_name: str = "",
) -> tuple[list[str], bool]:
    """Substitute `{junit_out}`, `{test_id}`, `{pkg}`, `{test_name}` in a command template."""
    used_test_placeholder = any(
        any(ph in tok for ph in ("{test_id}", "{pkg}", "{test_name}")) for tok in template
    )
    rendered: list[str] = []
    for tok in template:
        val = tok
        if junit_path is not None:
            val = val.replace("{junit_out}", str(junit_path))
        if test_id is not None:
            val = (
                val.replace("{test_id}", test_id)
                .replace("{pkg}", pkg)
                .replace("{test_name}", test_name or test_id)
            )
        rendered.append(val)
    if test_id is not None and not used_test_placeholder:
        rendered.append(test_id)
    return rendered, used_test_placeholder


def _run_suite_cmd(
    template: Sequence[str],
    *,
    exec_dir: Path,
    profile: TargetProfile,
    timeout_s: float,
    adapter: object,
    test_id: str | None = None,
    pkg: str = "",
    test_name: str = "",
) -> tuple[list[str], RunResult, ParsedTestRun | None, tuple[int, int] | None, str]:
    uses_junit = any("{junit_out}" in tok for tok in template)
    junit_path = exec_dir.parent / f".ta_junit_{uuid.uuid4().hex[:8]}.xml" if uses_junit else None
    cmd, _ = _render_cmd(
        template,
        junit_path=junit_path,
        test_id=test_id,
        pkg=pkg,
        test_name=test_name,
    )
    uses_go_json = "-json" in cmd
    max_bytes = 16 * 1024 * 1024 if uses_go_json else 2 * 1024 * 1024
    try:
        res = run(cmd, cwd=exec_dir, profile=profile, timeout_s=timeout_s, max_bytes=max_bytes)
        combined = f"{res.stdout_tail}\n{res.stderr_tail}"
        if junit_path is not None and junit_path.is_file():
            raw_xml = junit_path.read_text(encoding="utf-8", errors="replace")
            if raw_xml.strip():
                parsed = parse_junit_xml(raw_xml)
                return cmd, res, parsed, (parsed.passed, parsed.failed), "junit_xml"
        if uses_go_json and res.stdout_tail.strip():
            try:
                parsed = parse_go_test_json(res.stdout_tail)
                return cmd, res, parsed, (parsed.passed, parsed.failed), "go_test_json"
            except ValueError:
                pass
        adapter_counts = adapter.parse_test_output(combined)  # type: ignore[attr-defined]
        if adapter_counts is not None:
            return cmd, res, None, adapter_counts, "adapter_stdout"
        stdout_counts = parse_suite_counts(combined)
        return cmd, res, None, stdout_counts, "pytest_stdout"
    finally:
        if junit_path is not None and junit_path.exists():
            junit_path.unlink()


class TestSuiteProbe:
    """Runs the target's test suite via JUnit XML, `go test -json`, or adapter stdout."""

    __test__ = False
    name = "test_suite"

    def __init__(self, *, flaky_reruns: int = 2) -> None:
        self.flaky_reruns = max(1, flaky_reruns)

    def run(self, ctx: ProbeContext) -> ProbeOutcome:
        adapter = get_target_adapter(ctx.profile)
        cmd, res, parsed, counts, protocol = _run_suite_cmd(
            ctx.profile.commands.full_suite,
            exec_dir=ctx.exec_dir,
            profile=ctx.profile,
            timeout_s=2400.0,
            adapter=adapter,
        )
        if counts is None:
            return ProbeOutcome(
                probe=self.name,
                status="error",
                findings=[],
                summary={
                    "reason": "unparsed_output",
                    "protocol": protocol,
                    "exit_code": res.exit_code,
                    "timed_out": res.timed_out,
                    "duration_s": res.duration_s,
                },
            )

        passed, failed = counts
        prev_baseline = ctx.store.last_baseline()
        ctx.store.record_baseline(ctx.target_sha, passed, failed)

        combined = f"{res.stdout_tail}\n{res.stderr_tail}"
        if parsed is not None:
            failures: list[FailedTestCase] = list(parsed.failures)
        else:
            nodeids = extract_failed_nodeids(combined)
            failures = [
                FailedTestCase(
                    test_id=nid,
                    name=nid,
                    path=nid.split("::", 1)[0].replace("\\", "/"),
                )
                for nid in nodeids
            ]

        findings: list[Finding] = []
        flaky_cnt = 0
        hard_cnt = 0
        targeted_tpl = list(ctx.profile.commands.targeted)

        for fc in failures:
            file_part = fc.path or (fc.test_id.split("::", 1)[0].replace("\\", "/") if "::" in fc.test_id else None)
            repro_cmd, _ = _render_cmd(
                targeted_tpl,
                test_id=fc.test_id,
                pkg=fc.package,
                test_name=fc.name,
            )
            passed_attempt: int | None = None
            last_rerun: RunResult | None = None
            last_rerun_cmd: list[str] = repro_cmd

            if targeted_tpl and fc.name:
                for attempt in range(1, self.flaky_reruns + 1):
                    r_cmd, r_res, r_parsed, _, _ = _run_suite_cmd(
                        targeted_tpl,
                        exec_dir=ctx.exec_dir,
                        profile=ctx.profile,
                        timeout_s=600.0,
                        adapter=adapter,
                        test_id=fc.test_id,
                        pkg=fc.package,
                        test_name=fc.name,
                    )
                    last_rerun = r_res
                    last_rerun_cmd = r_cmd
                    ok = (
                        (r_parsed.failed == 0 and r_res.exit_code == 0 and not r_res.timed_out)
                        if r_parsed is not None
                        else (r_res.exit_code == 0 and not r_res.timed_out)
                    )
                    if ok:
                        passed_attempt = attempt
                        break
            else:
                last_rerun = res

            assert last_rerun is not None
            if passed_attempt is not None:
                flaky_cnt += 1
                findings.append(
                    Finding(
                        fingerprint=make_fingerprint(self.name, "flaky_test", file_part, fc.test_id),
                        probe=self.name,
                        category="flaky",
                        severity="low",
                        title=f"Flaky test passed on targeted re-run: {fc.test_id}",
                        path=file_part,
                        line_start=fc.line,
                        symbol=fc.test_id,
                        rule_id="flaky_test",
                        evidence=[
                            Evidence(
                                kind="command_output",
                                detail=f"Failed in full_suite then passed on targeted re-run {passed_attempt}/{self.flaky_reruns}",
                                command=last_rerun_cmd,
                                exit_code=0,
                            )
                        ],
                        repro=Repro(command=last_rerun_cmd),
                        status="proven",
                        sources=[self.name],
                        target_sha=ctx.target_sha,
                    )
                )
            else:
                hard_cnt += 1
                is_reg = prev_baseline is not None and prev_baseline[2] == 0
                cat = "regression" if is_reg else "test_failure"
                tail = fc.detail or f"{last_rerun.stdout_tail}\n{last_rerun.stderr_tail}".strip()[-2048:]
                findings.append(
                    Finding(
                        fingerprint=make_fingerprint(self.name, "test_failure", file_part, fc.test_id),
                        probe=self.name,
                        category=cat,
                        severity="high",
                        title=f"Test failure: {fc.test_id}",
                        path=file_part,
                        line_start=fc.line,
                        symbol=fc.test_id,
                        rule_id="test_failure",
                        evidence=[
                            Evidence(
                                kind="command_output",
                                detail=tail or f"exit_code={last_rerun.exit_code}",
                                command=last_rerun_cmd,
                                exit_code=last_rerun.exit_code,
                            )
                        ],
                        repro=Repro(command=last_rerun_cmd),
                        status="proven",
                        sources=[self.name],
                        target_sha=ctx.target_sha,
                    )
                )

        if (failed > 0 or res.exit_code != 0) and not failures:
            hard_cnt += 1
            is_reg = prev_baseline is not None and prev_baseline[2] == 0
            cat = "regression" if is_reg else "test_failure"
            tail = combined.strip()[-2048:]
            findings.append(
                Finding(
                    fingerprint=make_fingerprint(self.name, "suite_failure", None, None),
                    probe=self.name,
                    category=cat,
                    severity="high",
                    title=f"Test suite failed (exit={res.exit_code}, failed={failed})",
                    rule_id="suite_failure",
                    evidence=[
                        Evidence(
                            kind="command_output",
                            detail=tail or f"exit_code={res.exit_code}",
                            command=cmd,
                            exit_code=res.exit_code,
                        )
                    ],
                    repro=Repro(command=cmd),
                    status="proven",
                    sources=[self.name],
                    target_sha=ctx.target_sha,
                )
            )

        return ProbeOutcome(
            probe=self.name,
            status="ok",
            findings=findings,
            summary={
                "protocol": protocol,
                "passed": passed,
                "failed": failed,
                "flaky": flaky_cnt,
                "flaky_reruns": self.flaky_reruns,
                "hard_failed": hard_cnt,
                "prev_baseline": list(prev_baseline) if prev_baseline is not None else None,
                "duration_s": res.duration_s,
            },
        )
