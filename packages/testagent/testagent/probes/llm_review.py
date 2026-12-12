"""Multi-model diff-scoped review probe with triage, rehydration, and EvidenceGate."""

from __future__ import annotations

from pathlib import Path
import re
import subprocess
from typing import Any

from testagent.contracts import (
    AuditBlocked,
    BudgetExceeded,
    EgressDenied,
    Evidence,
    Finding,
    FindingCategory,
    ModelGatewayError,
    ModelTask,
    PolicySkip,
    Severity,
)
from testagent.evidence import EvidenceGate, verify_location
from testagent.jsonparse import parse_json_with_diagnostic
from testagent.languages import CODE_LANGUAGES
from testagent.privacy.classify import detect_language, match_glob, normalize_relpath
from testagent.probes.base import ProbeContext, ProbeOutcome, make_fingerprint

_ALLOWED_CATS: frozenset[str] = frozenset(
    {"bug", "test_failure", "regression", "security", "rule_violation", "claim_mismatch", "test_gap", "flaky", "perf"}
)
_ALLOWED_SEVS: frozenset[str] = frozenset({"critical", "high", "medium", "low", "info"})
_CODE_LANGS: frozenset[str] = CODE_LANGUAGES


def _is_reviewable_code(relpath: str, ctx: ProbeContext) -> bool:
    norm = normalize_relpath(relpath)
    if norm.startswith("tests/") or "/tests/" in norm:
        return False
    prof = ctx.profile
    for pats in (prof.files.ignore_review, prof.files.secret_file, prof.files.client_data, prof.files.public_oss):
        if any(match_glob(norm, pat) for pat in pats):
            return False
    lang, _ = detect_language(norm)
    return lang in _CODE_LANGS


def _collect_diff_candidates(ctx: ProbeContext) -> tuple[list[tuple[str, int]], str]:
    """Return `[(relpath, churn), ...]` and the effective diff range label."""
    exec_dir = ctx.exec_dir
    rng = ctx.diff_range
    if not rng:
        check_prev = subprocess.run(
            ["git", "-C", str(exec_dir), "rev-parse", "--verify", "HEAD~5"],
            cwd=str(exec_dir.parent),
            capture_output=True,
            text=True,
            check=False,
        )
        rng = "HEAD~5..HEAD" if check_prev.returncode == 0 else ""

    if rng:
        ns = subprocess.run(
            ["git", "-C", str(exec_dir), "diff", "--numstat", rng],
            cwd=str(exec_dir.parent),
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            check=False,
        )
        if ns.returncode == 0 and ns.stdout.strip():
            ranked: list[tuple[str, int]] = []
            for ln in ns.stdout.splitlines():
                parts = ln.split("\t")
                if len(parts) < 3:
                    continue
                add_s, del_s, raw_p = parts[0], parts[1], parts[2]
                rel = normalize_relpath(raw_p.strip())
                if not (exec_dir / rel).is_file() or not _is_reviewable_code(rel, ctx):
                    continue
                churn = (int(add_s) if add_s.isdigit() else 0) + (int(del_s) if del_s.isdigit() else 0)
                ranked.append((rel, churn))
            ranked.sort(key=lambda x: (-x[1], x[0]))
            return ranked, rng

    ls = subprocess.run(
        ["git", "-C", str(exec_dir), "ls-files"],
        cwd=str(exec_dir.parent),
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        check=False,
    )
    items: list[tuple[str, int]] = []
    for ln in ls.stdout.splitlines():
        rel = normalize_relpath(ln.strip())
        if rel and (exec_dir / rel).is_file() and _is_reviewable_code(rel, ctx):
            try:
                loc = len((exec_dir / rel).read_text(encoding="utf-8", errors="replace").splitlines())
            except OSError:
                loc = 0
            items.append((rel, loc))
    items.sort(key=lambda x: (-x[1], x[0]))
    return items, rng or "HEAD"


def _select_files_with_triage(
    ranked: list[tuple[str, int]],
    ctx: ProbeContext,
) -> tuple[list[str], str]:
    if len(ranked) <= ctx.max_files:
        return [p for p, _ in ranked], "direct"

    top_default = [p for p, _ in ranked[: ctx.max_files]]
    if ctx.router is None or not ctx.router.candidates("triage", min_tier=ctx.min_tier, max_tier=ctx.max_tier):
        return top_default, "churn_top_n"

    listing = "\n".join(f"- {p} (churn={c})" for p, c in ranked[:40])
    prompt = (
        f"Select up to {ctx.max_files} files most likely to contain runtime bugs, security flaws, or logic regressions.\n"
        f"Candidates:\n{listing}\n\n"
        'Respond strictly with JSON: {"files": ["path/to/file.py", ...]}'
    )
    try:
        res = ctx.router.invoke(
            ModelTask(
                role="triage",
                system="Select highest-risk files. Return JSON only.",
                prompt=prompt,
                json_schema={"type": "object"},
                min_tier=ctx.min_tier,
            ),
            max_tier=ctx.max_tier,
        )
        parsed, diag = parse_json_with_diagnostic(res.text, required_keys=("files",))
        if diag.ok and parsed and isinstance(parsed.get("files"), list):
            allowed = {p for p, _ in ranked}
            chosen: list[str] = []
            for raw in parsed["files"]:
                s = str(raw).strip()
                if ctx.rehydrator is not None:
                    s = ctx.rehydrator.text(s).text
                s = normalize_relpath(s)
                if s in allowed and s not in chosen:
                    chosen.append(s)
            if chosen:
                return chosen[: ctx.max_files], "triage_model"
    except (PolicySkip, EgressDenied, AuditBlocked, BudgetExceeded, ModelGatewayError):
        pass
    return top_default, "churn_fallback"


def _first_changed_line(hunk: str) -> int:
    m = re.search(r"^@@ -\d+(?:,\d+)? \+(\d+)", hunk, re.MULTILINE)
    return max(1, int(m.group(1))) if m else 1


def _changed_line_ranges(hunk: str) -> str:
    """Format git unified-diff `@@` headers into concise changed line spans."""
    spans: list[str] = []
    for m in re.finditer(r"^@@ -\d+(?:,\d+)? \+(\d+)(?:,(\d+))? @@", hunk, re.MULTILINE):
        start = max(1, int(m.group(1)))
        cnt = int(m.group(2)) if m.group(2) is not None else 1
        end = start + max(0, cnt - 1)
        spans.append(f"L{start}" if end <= start else f"L{start}-L{end}")
    return ", ".join(spans[:12]) if spans else "full file window"


def _file_hunk_or_head(exec_dir: Path, relpath: str, rng: str) -> str:
    if ".." in rng:
        diff = subprocess.run(
            ["git", "-C", str(exec_dir), "diff", "-U3", rng, "--", relpath],
            cwd=str(exec_dir.parent),
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            check=False,
        )
        if diff.returncode == 0 and diff.stdout.strip():
            return diff.stdout[:4000]
    lines = (exec_dir / relpath).read_text(encoding="utf-8", errors="replace").splitlines()
    return "\n".join(f"L{idx}: {ln}" for idx, ln in enumerate(lines[:120], start=1))[:4000]


def _read_rules_excerpt(exec_dir: Path, rules_file: str) -> str:
    p = exec_dir / normalize_relpath(rules_file)
    if not p.is_file():
        return ""
    return p.read_text(encoding="utf-8", errors="replace")[:1500]


def _coerce_category(raw: Any) -> FindingCategory:
    val = str(raw or "bug").strip().lower()
    return val if val in _ALLOWED_CATS else "bug"  # type: ignore[return-value]


def _coerce_severity(raw: Any) -> Severity:
    val = str(raw or "medium").strip().lower()
    return val if val in _ALLOWED_SEVS else "medium"  # type: ignore[return-value]


class LlmReviewProbe:
    """Hunk-scoped multi-model code review gated by location, rehydration, and EvidenceGate."""

    name = "llm_review"

    def run(self, ctx: ProbeContext) -> ProbeOutcome:
        if ctx.router is None or not ctx.router.candidates("review", min_tier=ctx.min_tier, max_tier=ctx.max_tier):
            return ProbeOutcome(
                probe=self.name,
                status="skipped_by_policy",
                findings=[],
                summary={"reason": "no_review_endpoint_within_tier"},
            )

        ranked, effective_range = _collect_diff_candidates(ctx)
        if not ranked:
            return ProbeOutcome(
                probe=self.name,
                status="ok",
                findings=[],
                summary={"diff_range": effective_range, "files_reviewed": 0, "raw_hypotheses": 0},
            )

        selected_files, triage_mode = _select_files_with_triage(ranked, ctx)
        rules_excerpt = _read_rules_excerpt(ctx.exec_dir, ctx.profile.conventions.rules_file)

        raw_hypotheses: list[Finding] = []
        errors: list[str] = []
        json_failures = 0
        json_diagnostics: list[dict[str, Any]] = []
        unresolved_skips = 0
        files_reviewed = 0

        for rel in selected_files:
            hunk = _file_hunk_or_head(ctx.exec_dir, rel, effective_range)
            focus_line = _first_changed_line(hunk)
            changed_ranges = _changed_line_ranges(hunk)
            line_cnt = len((ctx.exec_dir / rel).read_text(encoding="utf-8", errors="replace").splitlines())
            prompt = (
                "Review the attached filtered source file around its changed lines for genuine runtime bugs, "
                "security flaws, or strict rule violations.\n"
                "Report ONLY concrete defects directly visible in the attached code. "
                "Do not invent speculative style suggestions.\n"
                f"Target File: {rel} (total_lines={line_cnt})\n"
                f"Changed line ranges ({effective_range}): {changed_ranges}\n"
                + (f"\nProject Rules Excerpt:\n{rules_excerpt}\n" if rules_excerpt else "")
                + "\n"
                'Respond strictly with JSON: {"findings": [{"category": "bug"|"security"|"rule_violation", '
                '"severity": "high"|"medium"|"low", "line_start": 1, "line_end": 1, '
                '"symbol": "fn_or_cls", "title": "short summary", "explanation": "concrete failure path"}]}'
            )
            task = ModelTask(
                role="review",
                system="You are a strict software defect reviewer. Return valid JSON only.",
                prompt=prompt,
                payload_files=[rel],
                json_schema={"type": "object"},
                min_tier=ctx.min_tier,
                max_file_chars=5000,
                focus_lines={rel: focus_line},
            )
            try:
                res = ctx.router.invoke(task, max_tier=ctx.max_tier)
                files_reviewed += 1
            except (PolicySkip, EgressDenied, AuditBlocked, BudgetExceeded, ModelGatewayError) as exc:
                errors.append(f"{rel}:{type(exc).__name__}")
                continue

            parsed, diag = parse_json_with_diagnostic(res.text, required_keys=("findings",))
            if not diag.ok or parsed is None or not isinstance(parsed.get("findings"), list):
                json_failures += 1
                json_diagnostics.append(
                    {
                        "endpoint_id": res.endpoint_id,
                        "failure_kind": diag.failure_kind or "invalid_findings_type",
                        "char_count": diag.char_count,
                        "had_code_fence": diag.had_code_fence,
                        "missing_keys": list(diag.missing_keys),
                    }
                )
                continue

            for item in parsed["findings"]:
                if not isinstance(item, dict):
                    continue
                item_dict = dict(item)
                if ctx.rehydrator is not None:
                    item_dict, unres = ctx.rehydrator.finding(item_dict)
                    if item_dict.get("path"):
                        re_path = ctx.rehydrator.text(str(item_dict["path"]))
                        item_dict["path"] = re_path.text
                        unres = sorted(set(unres) | set(re_path.unresolved_tokens))
                    if unres:
                        unresolved_skips += 1
                        continue

                try:
                    ls_val = int(item_dict.get("line_start") or 1)
                except (TypeError, ValueError):
                    ls_val = 1
                try:
                    le_val = int(item_dict.get("line_end") or ls_val)
                except (TypeError, ValueError):
                    le_val = ls_val
                if le_val < ls_val:
                    le_val = ls_val

                title = str(item_dict.get("title") or "Potential defect").strip()[:160]
                detail = str(item_dict.get("explanation") or title).strip()[:1000]
                sym = str(item_dict.get("symbol") or "").strip() or None
                cat = _coerce_category(item_dict.get("category"))
                sev = _coerce_severity(item_dict.get("severity"))
                f_path = normalize_relpath(str(item_dict.get("path") or rel))

                cand = Finding(
                    fingerprint=make_fingerprint(self.name, cat, f_path, f"{sym or ''}:L{ls_val}"),
                    probe=self.name,
                    category=cat,
                    severity=sev,
                    title=title,
                    path=f_path,
                    line_start=ls_val,
                    line_end=le_val,
                    symbol=sym,
                    rule_id=cat,
                    evidence=[Evidence(kind="model_opinion", detail=detail, endpoint_id=res.endpoint_id)],
                    status="unconfirmed",
                    sources=[self.name, res.endpoint_id],
                    target_sha=ctx.target_sha,
                )
                if verify_location(cand, ctx.exec_dir):
                    raw_hypotheses.append(cand)
                    ctx.candidate_findings.append(cand)

        source_families: dict[str, str] = {}
        for ep_id, ep in getattr(ctx.router, "_endpoints", {}).items():
            source_families[ep_id] = ep.family

        accepted, gate_sum = EvidenceGate().evaluate(
            raw_hypotheses,
            exec_dir=ctx.exec_dir,
            router=ctx.router,
            min_tier=ctx.min_tier,
            max_tier=ctx.max_tier,
            source_families=source_families,
            rehydrator=ctx.rehydrator,
        )

        return ProbeOutcome(
            probe=self.name,
            status="ok",
            findings=accepted,
            summary={
                "diff_range": effective_range,
                "triage_mode": triage_mode,
                "files_selected": len(selected_files),
                "files_reviewed": files_reviewed,
                "raw_hypotheses": len(raw_hypotheses),
                "json_parse_failures": json_failures,
                "json_diagnostics": json_diagnostics,
                "unresolved_token_skips": unresolved_skips,
                "errors": errors,
                "gate": gate_sum.model_dump(),
            },
        )
