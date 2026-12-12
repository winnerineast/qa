"""Protocol-driven static lint and syntax-check probe (SARIF 2.1.0, compiler diagnostics, or ruff)."""

from __future__ import annotations

import ast
import json
from pathlib import Path
import re
import subprocess
import sys
import uuid

from testagent.contracts import Evidence, Finding, Repro, Severity
from testagent.languages import is_annotation_only_f821
from testagent.privacy.classify import match_glob, normalize_relpath
from testagent.probes.base import ProbeContext, ProbeOutcome, make_fingerprint
from testagent.protocols import NormalizedDiagnostic, parse_compiler_diagnostics, parse_sarif
from testagent.sandbox.runner import run

_HIGH_RUFF_CODES: frozenset[str] = frozenset({"E999", "F821", "F822", "F823", "F831"})
_MEDIUM_RUFF_CODES: frozenset[str] = frozenset({"F811", "E722", "S110", "S112", "B006", "B023", "BLE001"})
_DIFF_HUNK_RE = re.compile(r"^@@ -\d+(?:,\d+)? \+(\d+)(?:,(\d+))? @@")


def _ruff_severity(code: str) -> Severity:
    """Classify ruff rule codes by runtime bug and policy impact."""
    if code in _HIGH_RUFF_CODES or code.startswith("PLE"):
        return "high"
    if code in _MEDIUM_RUFF_CODES:
        return "medium"
    return "low"


def _changed_lines_for_diff(exec_dir: Path, diff_range: str | None) -> tuple[dict[str, set[int]] | None, str]:
    """Return `{relpath: {changed_1based_lines...}}` for `diff_range` or `HEAD~1..HEAD`."""
    eff_range = diff_range
    if not eff_range:
        chk = subprocess.run(
            ["git", "-C", str(exec_dir), "rev-parse", "--verify", "HEAD~1"],
            cwd=str(exec_dir.parent),
            capture_output=True,
            text=True,
            check=False,
        )
        if chk.returncode != 0:
            return None, "no_parent_commit"
        eff_range = "HEAD~1..HEAD"

    diff = subprocess.run(
        ["git", "-C", str(exec_dir), "diff", "-U0", eff_range],
        cwd=str(exec_dir.parent),
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        check=False,
    )
    if diff.returncode != 0:
        return None, eff_range

    changed: dict[str, set[int]] = {}
    cur_rel: str | None = None
    for ln in diff.stdout.splitlines():
        if ln.startswith("+++ b/"):
            cur_rel = normalize_relpath(ln[6:].strip())
            changed.setdefault(cur_rel, set())
        elif ln.startswith("+++ "):
            cur_rel = None
        elif ln.startswith("@@ ") and cur_rel is not None:
            m = _DIFF_HUNK_RE.match(ln)
            if m:
                start = max(1, int(m.group(1)))
                cnt = int(m.group(2)) if m.group(2) is not None else 1
                if cnt <= 0:
                    changed[cur_rel].add(start)
                else:
                    changed[cur_rel].update(range(start, start + cnt))
    return changed, eff_range


def _has_python_files(exec_dir: Path) -> bool:
    for p in exec_dir.rglob("*.py"):
        if ".git" not in p.parts:
            return True
    return False


class StaticLintProbe:
    """Runs SARIF/compiler diagnostics/ruff lint and syntax checks inside ExecSandbox."""

    name = "static_lint"

    def run(self, ctx: ProbeContext) -> ProbeOutcome:
        exec_resolved = ctx.exec_dir.resolve()
        has_py = _has_python_files(ctx.exec_dir)
        cmds = ctx.profile.commands

        protocol = "none"
        lint_cmd: list[str] = []
        diagnostics: list[NormalizedDiagnostic] = []
        duration_s = 0.0

        if cmds.lint_sarif:
            protocol = "sarif"
            uses_out = any("{sarif_out}" in tok for tok in cmds.lint_sarif)
            sarif_path = (
                ctx.exec_dir.parent / f".ta_sarif_{uuid.uuid4().hex[:8]}.sarif" if uses_out else None
            )
            lint_cmd = [
                tok.replace("{sarif_out}", str(sarif_path)) if sarif_path is not None else tok
                for tok in cmds.lint_sarif
            ]
            try:
                lint_res = run(
                    lint_cmd,
                    cwd=ctx.exec_dir,
                    profile=ctx.profile,
                    timeout_s=300.0,
                    max_bytes=16 * 1024 * 1024,
                )
                duration_s += lint_res.duration_s
                raw_sarif = (
                    sarif_path.read_text(encoding="utf-8", errors="replace")
                    if (sarif_path is not None and sarif_path.is_file())
                    else lint_res.stdout_tail
                )
                if not raw_sarif.strip():
                    if lint_res.exit_code != 0:
                        return ProbeOutcome(
                            probe=self.name,
                            status="tool_unavailable",
                            findings=[],
                            summary={"reason": "sarif_tool_unavailable", "exit_code": lint_res.exit_code},
                        )
                    diagnostics = []
                else:
                    try:
                        diagnostics = parse_sarif(raw_sarif, exec_resolved)
                    except Exception as exc:
                        return ProbeOutcome(
                            probe=self.name,
                            status="error",
                            findings=[],
                            summary={"reason": f"sarif_parse_error:{type(exc).__name__}"},
                        )
            finally:
                if sarif_path is not None and sarif_path.exists():
                    sarif_path.unlink()

        elif cmds.lint_diagnostics:
            protocol = "compiler_diagnostics"
            lint_cmd = list(cmds.lint_diagnostics)
            lint_res = run(
                lint_cmd,
                cwd=ctx.exec_dir,
                profile=ctx.profile,
                timeout_s=300.0,
                max_bytes=16 * 1024 * 1024,
            )
            duration_s += lint_res.duration_s
            combined_diag = f"{lint_res.stdout_tail}\n{lint_res.stderr_tail}"
            diagnostics = parse_compiler_diagnostics(combined_diag, exec_resolved, tool=lint_cmd[0])
            if lint_res.exit_code != 0 and not diagnostics and "not found" in combined_diag.lower():
                return ProbeOutcome(
                    probe=self.name,
                    status="tool_unavailable",
                    findings=[],
                    summary={"reason": "diagnostics_tool_unavailable", "exit_code": lint_res.exit_code},
                )

        elif has_py:
            protocol = "ruff_json"
            lint_cmd = [sys.executable, "-m", "ruff", "check", "--output-format", "json", "--exit-zero", "."]
            ruff_res = run(
                lint_cmd,
                cwd=ctx.exec_dir,
                profile=ctx.profile,
                timeout_s=300.0,
                max_bytes=16 * 1024 * 1024,
            )
            duration_s += ruff_res.duration_s
            if "No module named ruff" in ruff_res.stderr_tail or (
                ruff_res.exit_code != 0 and not ruff_res.stdout_tail.strip().startswith("[")
            ):
                return ProbeOutcome(
                    probe=self.name,
                    status="tool_unavailable",
                    findings=[],
                    summary={"reason": "ruff_unavailable", "exit_code": ruff_res.exit_code},
                )
            try:
                raw_list = json.loads(ruff_res.stdout_tail or "[]")
                if not isinstance(raw_list, list):
                    raise ValueError("Expected JSON list from ruff")
            except Exception as exc:
                return ProbeOutcome(
                    probe=self.name,
                    status="error",
                    findings=[],
                    summary={"reason": f"ruff_json_error:{type(exc).__name__}"},
                )
            for item in raw_list:
                if not isinstance(item, dict):
                    continue
                raw_file = str(item.get("filename") or "")
                try:
                    rel = normalize_relpath(str(Path(raw_file).resolve().relative_to(exec_resolved)))
                except ValueError:
                    rel = normalize_relpath(raw_file)
                code = str(item.get("code") or "ruff")
                msg = str(item.get("message") or "")
                loc = item.get("location") or {}
                end_loc = item.get("end_location") or {}
                ls = int(loc.get("row", 1))
                le = max(ls, int(end_loc.get("row", ls)))
                sev = _ruff_severity(code)
                cat = "bug" if sev == "high" else "rule_violation"
                diagnostics.append(
                    NormalizedDiagnostic(
                        path=rel,
                        line_start=ls,
                        line_end=le,
                        rule_id=code,
                        severity=sev,
                        category=cat,
                        message=msg,
                        tool="ruff",
                    )
                )

        elif not cmds.syntax_check:
            return ProbeOutcome(
                probe=self.name,
                status="skipped_by_policy",
                findings=[],
                summary={"reason": "no_lint_command_configured"},
            )

        diff_lines_map: dict[str, set[int]] | None = None
        eff_diff_range = ctx.diff_range or ""
        if ctx.diff_only:
            diff_lines_map, eff_diff_range = _changed_lines_for_diff(ctx.exec_dir, ctx.diff_range)

        findings: list[Finding] = []
        by_severity: dict[str, int] = {"high": 0, "medium": 0, "low": 0}
        ast_cache: dict[Path, tuple[bool, ast.AST | None]] = {}
        f821_runtime = 0
        f821_annotation_only = 0
        filtered_baseline = 0

        for diag in diagnostics:
            rel = diag.path
            if any(match_glob(rel, pat) for pat in ctx.profile.files.ignore_review):
                continue

            if ctx.diff_only and diff_lines_map is not None:
                changed_set = diff_lines_map.get(rel)
                if not changed_set or not any(
                    ln in changed_set for ln in range(diag.line_start, max(diag.line_start, diag.line_end) + 1)
                ):
                    filtered_baseline += 1
                    continue

            code = diag.rule_id
            msg = diag.message
            if code == "F821" and is_annotation_only_f821(exec_resolved / rel, diag.line_start, msg, ast_cache):
                sev: Severity = "medium"
                category = "rule_violation"
                title = f"{code} [annotation-only]: {msg}"
                f821_annotation_only += 1
            else:
                sev = diag.severity
                category = diag.category
                title = f"{code}: {msg}"
                if code == "F821":
                    f821_runtime += 1

            by_severity[sev] = by_severity.get(sev, 0) + 1
            findings.append(
                Finding(
                    fingerprint=make_fingerprint(self.name, code, rel, f"L{diag.line_start}"),
                    probe=self.name,
                    category=category,
                    severity=sev,
                    title=title,
                    path=rel,
                    line_start=diag.line_start,
                    line_end=diag.line_end,
                    rule_id=code,
                    evidence=[
                        Evidence(
                            kind="code_location",
                            detail=f"{rel}:{diag.line_start} {code} {msg}",
                            command=lint_cmd,
                            exit_code=0,
                        )
                    ],
                    status="proven",
                    sources=[self.name, diag.tool],
                    target_sha=ctx.target_sha,
                )
            )

        syntax_cmd: list[str] = []
        syntax_ok = True
        if cmds.syntax_check:
            syntax_cmd = list(cmds.syntax_check)
        elif has_py:
            syntax_cmd = [
                sys.executable,
                "-m",
                "compileall",
                "-q",
                "-x",
                r"[\\/]\.git[\\/]|static[\\/]vendor",
                ".",
            ]

        if syntax_cmd:
            comp_res = run(syntax_cmd, cwd=ctx.exec_dir, profile=ctx.profile, timeout_s=300.0)
            duration_s += comp_res.duration_s
            syntax_ok = comp_res.exit_code == 0 and not comp_res.timed_out
            if not syntax_ok:
                tail = f"{comp_res.stdout_tail}\n{comp_res.stderr_tail}".strip()[-2048:]
                rule_name = "compileall" if protocol == "ruff_json" else "syntax_check"
                findings.append(
                    Finding(
                        fingerprint=make_fingerprint(self.name, rule_name, None, None),
                        probe=self.name,
                        category="bug",
                        severity="high",
                        title=f"{rule_name} failed (exit={comp_res.exit_code})",
                        rule_id=rule_name,
                        evidence=[
                            Evidence(
                                kind="command_output",
                                detail=tail or f"exit_code={comp_res.exit_code}",
                                command=syntax_cmd,
                                exit_code=comp_res.exit_code,
                            )
                        ],
                        repro=Repro(command=syntax_cmd),
                        status="proven",
                        sources=[self.name, rule_name],
                        target_sha=ctx.target_sha,
                    )
                )

        return ProbeOutcome(
            probe=self.name,
            status="ok",
            findings=findings,
            summary={
                "protocol": protocol,
                "ruff_findings": sum(1 for f in findings if f.rule_id not in {"compileall", "syntax_check"}),
                "lint_findings": sum(1 for f in findings if f.rule_id not in {"compileall", "syntax_check"}),
                "by_severity": by_severity,
                "f821_runtime": f821_runtime,
                "f821_annotation_only": f821_annotation_only,
                "diff_only": ctx.diff_only,
                "diff_range": eff_diff_range,
                "filtered_baseline_findings": filtered_baseline,
                "compileall_ok": syntax_ok,
                "syntax_ok": syntax_ok,
                "duration_s": round(duration_s, 3),
            },
        )
