"""Targeted failing-repro test generation probe (`test_gap`)."""

from __future__ import annotations

import ast
import difflib
from pathlib import Path
import posixpath
import re
from typing import Any

from testagent.contracts import (
    AuditBlocked,
    BudgetExceeded,
    EgressDenied,
    Evidence,
    Finding,
    ModelGatewayError,
    ModelTask,
    PolicySkip,
    Repro,
)
from testagent.jsonparse import parse_json_with_diagnostic
from testagent.languages import LanguageSpec, detect_code_language, get_language_spec
from testagent.privacy.classify import normalize_relpath
from testagent.probes.base import ProbeContext, ProbeOutcome, make_fingerprint
from testagent.sandbox.runner import run

_SEV_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}
_BAD_TEST_MARKERS = (
    "SyntaxError",
    "IndentationError",
    "ERROR collecting",
    "INTERNALERROR",
    "[build failed]",
    "[setup failed]",
    "cannot find module",
)
_GO_PKG_RE = re.compile(r"^\s*package\s+([A-Za-z_][A-Za-z0-9_]*)\b", re.MULTILINE)


def _unified_new_file_patch(relpath: str, content: str) -> str:
    lines = content.splitlines(keepends=True)
    return "".join(
        difflib.unified_diff([], lines, fromfile="/dev/null", tofile=f"b/{relpath}", n=0)
    )


def _snippet_around(exec_dir: Path, relpath: str, line_start: int | None, radius: int = 40) -> str:
    lines = (exec_dir / relpath).read_text(encoding="utf-8", errors="replace").splitlines()
    if not lines:
        return ""
    center = max(1, line_start or 1)
    lo = max(1, center - radius)
    hi = min(len(lines), center + radius)
    return "\n".join(f"L{idx}: {lines[idx - 1]}" for idx in range(lo, hi + 1))


def _is_static_source_inspection_only(test_code: str, target_relpath: str) -> bool:
    """Return True if `test_code` relies on static source parsing without importing/executing the target module."""
    try:
        tree = ast.parse(test_code)
    except SyntaxError:
        return False

    norm = target_relpath.replace("\\", "/").lstrip("./")
    no_ext = norm[:-3] if norm.endswith(".py") else norm
    dotted = no_ext.replace("/", ".")
    stem = Path(norm).stem
    parent_pkg = dotted.rsplit(".", 1)[0] if "." in dotted else ""

    imports_target = False
    imports_static_tool = False
    reads_py_file = False

    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                name = alias.name
                if name in {"ast", "tokenize"}:
                    imports_static_tool = True
                if name == dotted or name == stem or name.endswith(f".{stem}"):
                    imports_target = True
        elif isinstance(node, ast.ImportFrom):
            mod = node.module or ""
            if mod in {"ast", "tokenize"}:
                imports_static_tool = True
            if (
                mod == dotted
                or mod == stem
                or mod.endswith(f".{stem}")
                or (parent_pkg and mod == parent_pkg and any(a.name == stem for a in node.names))
            ):
                imports_target = True
        elif isinstance(node, ast.Call):
            fn = node.func
            fn_name = fn.id if isinstance(fn, ast.Name) else (fn.attr if isinstance(fn, ast.Attribute) else "")
            if fn_name in {"import_module", "run_path", "run_module", "spec_from_file_location", "exec"}:
                imports_target = True
            elif fn_name in {"open", "read_text", "parse"}:
                for arg in node.args:
                    if isinstance(arg, ast.Constant) and isinstance(arg.value, str) and arg.value.endswith(".py"):
                        reads_py_file = True
        elif isinstance(node, ast.Constant) and isinstance(node.value, str):
            val = node.value.replace("\\", "/")
            if val.endswith(f"{stem}.py") or val == norm:
                reads_py_file = True

    return (not imports_target) and (imports_static_tool or reads_py_file)


def _is_non_python_static_inspection_only(test_code: str, target_relpath: str, spec: LanguageSpec) -> bool:
    """Return True if a non-Python test reads the target source via static/FS APIs instead of running it."""
    if not spec.static_only_imports:
        return False
    norm = normalize_relpath(target_relpath)
    basename = Path(norm).name
    imports_static = any(
        re.search(rf"""['"`]{re.escape(imp)}['"`]""", test_code) for imp in spec.static_only_imports
    )
    return imports_static and (basename in test_code or norm in test_code)


def _extract_go_package(exec_dir: Path, relpath: str) -> str:
    try:
        src = (exec_dir / relpath).read_text(encoding="utf-8", errors="replace")
    except OSError:
        return "main"
    m = _GO_PKG_RE.search(src)
    return m.group(1) if m else "main"


def _build_repro_prompt(
    *,
    spec: LanguageSpec,
    cand: Finding,
    focus_ln: int,
    ev_desc: str,
    exec_dir: Path,
    idx: int,
    targeted_cmd: list[str],
) -> tuple[str, str]:
    joined_cmd = " ".join(targeted_cmd)
    if spec.name == "python":
        system = "You write minimal executable pytest reproduction tests. Return JSON only."
        rules = (
            "Write a minimal, standalone pytest test that reproduces the bug below and FAILS (exit code 1) "
            "ONLY because of this defect.\n"
            "Rules: pure Python stdlib/local project imports only; no network calls; no live LLM calls; "
            "do NOT use ast.parse, tokenize, or reading .py source text as a substitute for execution; "
            "import the target module and call the buggy code path at runtime (mocking external services); "
            "do NOT invent missing attributes cleanly handled elsewhere; define `def test_repro_bug():`.\n"
        )
    elif spec.name == "go":
        pkg = _extract_go_package(exec_dir, cand.path or "")
        system = "You write minimal executable Go testing.T reproduction tests. Return JSON only."
        rules = (
            "Write a minimal standalone Go test that reproduces the bug below and FAILS (non-zero exit code) "
            "ONLY because of this defect.\n"
            f"Rules: use `package {pkg}`; import `testing`; define `func TestTestAgentRepro{idx}(t *testing.T)`; "
            "do NOT inspect source files with go/ast or go/parser as a substitute for execution; "
            "call the buggy function or method directly at runtime and fail with `t.Fatalf(...)`.\n"
        )
    elif spec.name in ("javascript", "typescript"):
        runner_hint = "vitest" if "vitest" in joined_cmd else ("jest" if "jest" in joined_cmd else "node:test")
        system = f"You write minimal executable {spec.name} ({runner_hint}) reproduction tests. Return JSON only."
        rules = (
            f"Write a minimal standalone {spec.name} test using `{runner_hint}` that reproduces the bug below and FAILS "
            "(non-zero exit code) ONLY because of this defect.\n"
            "Rules: do NOT use fs/node:fs or AST parsers to inspect source text as a substitute for execution; "
            "import the target module and call the buggy code path at runtime.\n"
        )
    else:
        system = f"You write minimal executable {spec.name} reproduction tests. Return JSON only."
        rules = (
            f"Write a minimal standalone {spec.name} test that reproduces the bug below and fails at runtime "
            "ONLY because of this defect.\n"
        )

    prompt = (
        f"{rules}"
        f"File: {cand.path}:{focus_ln}\n"
        f"Bug Title: {cand.title}\n"
        f"Evidence: {ev_desc}\n\n"
        "See attached filtered source file window centered on the reported line.\n\n"
        'Respond strictly with JSON: {"test_code": "test source code...", '
        '"explanation": "how this test reproduces the bug"}'
    )
    return system, prompt


def _format_repro_cmd(targeted_tpl: list[str], *, repro_rel: str, cand_dir: str, test_name: str, idx: int) -> list[str]:
    placeholders = ("{test_file}", "{test_id}", "{pkg}", "{test_name}")
    has_placeholder = any(ph in tok for tok in targeted_tpl for ph in placeholders)
    if not has_placeholder:
        return [*targeted_tpl, repro_rel]
    pkg_arg = "./" if cand_dir == "." else f"./{cand_dir}"
    rendered: list[str] = []
    for tok in targeted_tpl:
        t = (
            tok.replace("{test_file}", repro_rel)
            .replace("{test_id}", f"repro_{idx}")
            .replace("{pkg}", pkg_arg)
            .replace("{test_name}", test_name)
        )
        rendered.append(t)
    return rendered


class TestGapProbe:
    """Attempts to prove candidate bugs by writing and executing failing repro tests across languages."""

    __test__ = False
    name = "test_gap"

    def __init__(self, *, max_candidates: int = 5) -> None:
        self.max_candidates = max_candidates

    def _select_candidates(self, ctx: ProbeContext) -> list[Finding]:
        seen: set[tuple[str, int]] = set()
        valid: list[Finding] = []
        ordered = sorted(
            ctx.candidate_findings,
            key=lambda f: (_SEV_ORDER.get(f.severity, 9), f.path or "", f.line_start or 0),
        )
        for cand in ordered:
            if not cand.path or not (ctx.exec_dir / cand.path).is_file():
                continue
            key = (cand.path, cand.line_start or 0)
            if key in seen:
                continue
            seen.add(key)
            valid.append(cand)
            if len(valid) >= self.max_candidates:
                break
        return valid

    def run(self, ctx: ProbeContext) -> ProbeOutcome:
        if ctx.router is None or not ctx.router.candidates("author", min_tier=ctx.min_tier, max_tier=ctx.max_tier):
            return ProbeOutcome(
                probe=self.name,
                status="skipped_by_policy",
                findings=[],
                summary={"reason": "no_author_endpoint_within_tier"},
            )

        if not ctx.profile.commands.targeted:
            return ProbeOutcome(
                probe=self.name,
                status="skipped_by_policy",
                findings=[],
                summary={"reason": "no_targeted_test_command"},
            )

        selected = self._select_candidates(ctx)
        if not selected:
            return ProbeOutcome(
                probe=self.name,
                status="ok",
                findings=[],
                summary={"candidates": 0, "proven": 0},
            )

        proven_findings: list[Finding] = []
        refuted = 0
        invalid_repro = 0
        rejected_static_only = 0
        skipped_unsupported = 0
        parse_failures = 0
        json_diagnostics: list[dict[str, Any]] = []
        errors: list[str] = []

        for idx, cand in enumerate(selected, start=1):
            assert cand.path is not None
            lang = detect_code_language(cand.path)
            spec = get_language_spec(lang) if lang is not None else None
            if spec is None:
                skipped_unsupported += 1
                continue

            ev_desc = "; ".join(ev.detail for ev in cand.evidence[:2])
            focus_ln = cand.line_start or 1
            sys_prompt, prompt = _build_repro_prompt(
                spec=spec,
                cand=cand,
                focus_ln=focus_ln,
                ev_desc=ev_desc,
                exec_dir=ctx.exec_dir,
                idx=idx,
                targeted_cmd=list(ctx.profile.commands.targeted),
            )
            task = ModelTask(
                role="author",
                system=sys_prompt,
                prompt=prompt,
                payload_files=[cand.path],
                json_schema={"type": "object"},
                min_tier=ctx.min_tier,
                max_file_chars=6000,
                focus_lines={cand.path: focus_ln},
            )
            try:
                res = ctx.router.invoke(task, max_tier=ctx.max_tier)
            except (PolicySkip, EgressDenied, AuditBlocked, BudgetExceeded, ModelGatewayError) as exc:
                errors.append(f"{cand.path}:{type(exc).__name__}")
                continue

            parsed, diag = parse_json_with_diagnostic(res.text, required_keys=("test_code", "explanation"))
            if not diag.ok or parsed is None:
                parse_failures += 1
                json_diagnostics.append(
                    {
                        "endpoint_id": res.endpoint_id,
                        "failure_kind": diag.failure_kind,
                        "char_count": diag.char_count,
                        "had_code_fence": diag.had_code_fence,
                        "missing_keys": list(diag.missing_keys),
                    }
                )
                continue

            test_code = str(parsed.get("test_code") or "").strip()
            explanation = str(parsed.get("explanation") or "Generated failing repro test").strip()
            if ctx.rehydrator is not None:
                re_code = ctx.rehydrator.text(test_code)
                re_exp = ctx.rehydrator.text(explanation)
                if re_code.unresolved_tokens or re_exp.unresolved_tokens:
                    invalid_repro += 1
                    continue
                test_code = re_code.text
                explanation = re_exp.text

            if spec.name == "python":
                try:
                    ast.parse(test_code)
                except SyntaxError:
                    invalid_repro += 1
                    continue
            else:
                tree = spec.parse_tree(test_code.encode("utf-8"))
                if tree is None or tree.root_node.has_error or tree.root_node.type == "ERROR":
                    invalid_repro += 1
                    continue

            if cand.category == "bug" and "[annotation-only]" not in cand.title:
                static_only = (
                    _is_static_source_inspection_only(test_code, cand.path)
                    if spec.name == "python"
                    else _is_non_python_static_inspection_only(test_code, cand.path, spec)
                )
                if static_only:
                    invalid_repro += 1
                    rejected_static_only += 1
                    continue

            cand_dir = posixpath.dirname(normalize_relpath(cand.path)) or "."
            repro_rel = spec.repro_filename_template.format(idx=idx, dir=cand_dir)
            if repro_rel.startswith("./"):
                repro_rel = repro_rel[2:]
            repro_path = ctx.exec_dir / repro_rel
            repro_path.parent.mkdir(parents=True, exist_ok=True)
            test_name = f"TestTestAgentRepro{idx}" if spec.name == "go" else "test_repro_bug"
            cmd = _format_repro_cmd(
                list(ctx.profile.commands.targeted),
                repro_rel=repro_rel,
                cand_dir=cand_dir,
                test_name=test_name,
                idx=idx,
            )
            try:
                repro_path.write_text(test_code.rstrip() + "\n", encoding="utf-8")
                exec_res = run(cmd, cwd=ctx.exec_dir, profile=ctx.profile, timeout_s=120.0)
            finally:
                if repro_path.exists():
                    repro_path.unlink()

            combined = f"{exec_res.stdout_tail}\n{exec_res.stderr_tail}"
            if exec_res.timed_out:
                invalid_repro += 1
                continue
            if exec_res.exit_code == 0:
                refuted += 1
                continue
            valid_fail = (exec_res.exit_code == 1) if spec.name == "python" else (exec_res.exit_code != 0)
            if (not valid_fail) or any(m in combined for m in _BAD_TEST_MARKERS):
                invalid_repro += 1
                continue

            out_excerpt = combined.strip()[-800:]
            patch_text = _unified_new_file_patch(repro_rel, test_code.rstrip() + "\n")
            proven_findings.append(
                Finding(
                    fingerprint=make_fingerprint(self.name, cand.rule_id or cand.category, cand.path, f"L{cand.line_start or 1}"),
                    probe=self.name,
                    category="security" if cand.category == "security" else "bug",
                    severity="high" if cand.severity == "info" else cand.severity,
                    title=f"Repro confirmed: {cand.title}",
                    path=cand.path,
                    line_start=cand.line_start,
                    line_end=cand.line_end,
                    symbol=cand.symbol,
                    rule_id=cand.rule_id or "repro_confirmed",
                    evidence=[
                        *cand.evidence,
                        Evidence(
                            kind="repro_test",
                            detail=f"{explanation}\n{out_excerpt}".strip(),
                            command=cmd,
                            exit_code=exec_res.exit_code,
                            endpoint_id=res.endpoint_id,
                        ),
                    ],
                    repro=Repro(command=cmd, test_patch=patch_text),
                    status="proven",
                    sources=list(dict.fromkeys([*cand.sources, self.name, res.endpoint_id])),
                    target_sha=ctx.target_sha,
                )
            )

        if skipped_unsupported == len(selected) and not (proven_findings or refuted or invalid_repro or errors):
            return ProbeOutcome(
                probe=self.name,
                status="skipped_by_policy",
                findings=[],
                summary={
                    "reason": "unsupported_language",
                    "candidates": len(selected),
                    "skipped_unsupported": skipped_unsupported,
                },
            )

        return ProbeOutcome(
            probe=self.name,
            status="ok",
            findings=proven_findings,
            summary={
                "candidates": len(selected),
                "proven": len(proven_findings),
                "refuted": refuted,
                "invalid_repro": invalid_repro,
                "rejected_static_only": rejected_static_only,
                "skipped_unsupported": skipped_unsupported,
                "json_parse_failures": parse_failures,
                "json_diagnostics": json_diagnostics,
                "errors": errors,
            },
        )
