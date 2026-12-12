"""Closed FixLoop generating rehydrated, sandbox-tested, guardrail-verified patches (Phase 7)."""

from __future__ import annotations

import hashlib
import re
import subprocess
from pathlib import Path
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field

from testagent.contracts import (
    AuditBlocked,
    BudgetExceeded,
    EgressDenied,
    Finding,
    ModelGatewayError,
    ModelTask,
    PolicySkip,
    TargetProfile,
    Tier,
    UnresolvedTokens,
)
from testagent.gateway.router import TieredRouter
from testagent.jsonparse import parse_json_with_diagnostic
from testagent.privacy.rehydrate import Rehydrator
from testagent.sandbox import runner
from testagent.sandbox.workspace import restore_sandbox
from testagent.store import FindingsStore, compute_context_hash, compute_hypothesis_hash

FixStatus = Literal[
    "fix_verified_in_sandbox",
    "skipped_by_policy",
    "invalid_json",
    "unresolved_tokens",
    "patch_apply_failed",
    "repro_still_failing",
    "guardrails_failed",
    "escalated_budget_exhausted",
    "model_error",
]

_DEAD_END_STATUS_MAP: dict[str, FixStatus] = {
    "patch_apply_failed": "patch_apply_failed",
    "repro_still_failing": "repro_still_failing",
    "guardrails_failed": "guardrails_failed",
}


_HUNK_HDR_RE = re.compile(r"^@@ -(\d+)(?:,(\d+))? \+(\d+)(?:,(\d+))? @@")


def annealed_patch_limits(
    attempt: int,
    total_attempts: int,
    *,
    max_files_start: int = 3,
    max_changed_lines_start: int = 120,
) -> tuple[int, int]:
    """Compute monotonically tightening `(max_files, max_changed_lines)` L0 edit caps across retries."""
    start_f = max(1, int(max_files_start))
    start_l = max(1, int(max_changed_lines_start))
    if total_attempts <= 1:
        return start_f, start_l
    end_f = min(start_f, 1)
    end_l = min(start_l, 40)
    progress = min(1.0, max(0.0, (max(1, int(attempt)) - 1) / (total_attempts - 1)))
    max_f = max(end_f, round(start_f - progress * (start_f - end_f)))
    max_l = max(end_l, round(start_l - progress * (start_l - end_l)))
    return max_f, max_l


def _apply_header_line(raw: str, pending_old: str | None, touched: set[str]) -> tuple[bool, str | None]:
    if raw.startswith("--- "):
        cand = raw[4:].split("\t", 1)[0].strip()
        return True, None if cand == "/dev/null" else cand.removeprefix("a/")
    if raw.startswith("+++ "):
        cand = raw[4:].split("\t", 1)[0].strip()
        if cand == "/dev/null":
            if pending_old:
                touched.add(pending_old)
        else:
            touched.add(cand.removeprefix("b/"))
        return True, None
    return False, pending_old


def count_diff_surface(unified_diff: str) -> tuple[int, int]:
    """Count distinct touched files and changed content lines in a unified diff (hunk-aware)."""
    touched: set[str] = set()
    changed_lines = 0
    pending_old: str | None = None
    rem_old = 0
    rem_new = 0
    for raw in unified_diff.splitlines():
        if rem_old > 0 or rem_new > 0:
            if raw.startswith("\\ "):
                continue
            if raw.startswith("+"):
                changed_lines += 1
                rem_new = max(0, rem_new - 1)
            elif raw.startswith("-"):
                changed_lines += 1
                rem_old = max(0, rem_old - 1)
            else:
                rem_old = max(0, rem_old - 1)
                rem_new = max(0, rem_new - 1)
            continue

        hunk_m = _HUNK_HDR_RE.match(raw)
        if hunk_m is not None:
            rem_old = 1 if hunk_m.group(2) is None else int(hunk_m.group(2))
            rem_new = 1 if hunk_m.group(4) is None else int(hunk_m.group(4))
            continue

        handled, pending_old = _apply_header_line(raw, pending_old, touched)
        if handled or raw.startswith(("diff --git ", "index ", "\\ ")):
            continue
        if raw.startswith(("+", "-")):
            changed_lines += 1
    return len(touched), changed_lines


def _record_fix_causal_memory(
    store: FindingsStore,
    *,
    finding: Finding,
    result: FixAttemptResult,
    action_signature_hash: str,
    target_file_count: int,
    diff_files: int,
    diff_lines: int,
    actual_tier: Tier,
    actual_model: str,
    run_id: str,
) -> None:
    if result.status == "fix_verified_in_sandbox":
        outcome = "helped"
    elif result.status == "guardrails_failed":
        outcome = "regressed"
    else:
        outcome = "dead_end"
    sig = action_signature_hash or hashlib.sha256(f"{finding.fingerprint}:{result.status}".encode()).hexdigest()[:24]
    store.record_causal_memory(
        root_cause_taxonomy=finding.category,
        action_kind="fix_loop_patch",
        action_signature_hash=sig,
        scope_predicates={"path_count": target_file_count, "severity": finding.severity},
        predicted_effect="fix_verified_in_sandbox",
        observed_effect=result.status,
        observed_delta={
            "attempts": result.attempts,
            "diff_files": diff_files,
            "diff_lines": diff_lines,
        },
        outcome_class=outcome,
        model_tier=int(actual_tier),
        model_id=actual_model or result.endpoint_id or "unknown",
        commit_sha=finding.target_sha or "HEAD",
        run_id=run_id,
    )


class FixAttemptResult(BaseModel):
    """Structured outcome of an automated FixLoop patch attempt."""

    model_config = ConfigDict(extra="forbid")

    fingerprint: str
    status: FixStatus
    patch_path: str | None = None
    endpoint_id: str | None = None
    attempts: int = 1
    new_symbols: list[str] = Field(default_factory=list)
    detail: str = ""


def _resolve_target_files(finding: Finding, profile: TargetProfile, exec_dir: Path) -> list[str]:
    """Resolve existing workspace text/code file paths for `FixLoop` context and diff rehydration."""
    if finding.path and not finding.path.startswith("/"):
        fp = exec_dir / finding.path
        if fp.is_file():
            return [finding.path]
    if finding.repro is not None and finding.repro.requires_ui_server:
        exec_res = exec_dir.resolve()
        candidates: list[str] = []
        for tok in profile.ui.start_cmd:
            raw_tok = tok.strip()
            if not raw_tok or raw_tok.startswith("-") or "{" in raw_tok or Path(raw_tok).is_absolute():
                continue
            cand = (exec_dir / raw_tok.lstrip("./")).resolve()
            if cand.is_file() and exec_res in cand.parents:
                rel = cand.relative_to(exec_res).as_posix()
                if not rel.lower().endswith((".exe", ".dll", ".pyd", ".so", ".bin")):
                    candidates.append(rel)
        for fallback in ("app.py", "main.py", "server.py", "src/App.tsx", "src/App.jsx", "src/App.svelte", "index.html"):
            if (exec_dir / fallback).is_file() and fallback not in candidates:
                candidates.append(fallback)
        return candidates[:4]
    return []


def run_fix_loop(
    finding: Finding,
    *,
    profile: TargetProfile,
    exec_dir: Path,
    output_dir: Path,
    router: TieredRouter,
    rehydrator: Rehydrator | None,
    store: FindingsStore,
    run_id: str,
    min_tier: Tier = Tier.T0_LOCAL,
    max_tier: Tier = Tier.T0_LOCAL,
    max_attempts: int = 3,
    anneal_budget: bool = True,
    max_files_start: int = 3,
    max_changed_lines_start: int = 120,
) -> FixAttemptResult:
    """Invoke a `coder` model iteratively, rehydrate diffs, verify repro+guardrails, and emit `.fix.patch`."""
    target_files = _resolve_target_files(finding, profile, exec_dir)
    if not target_files:
        return FixAttemptResult(fingerprint=finding.fingerprint, status="skipped_by_policy", detail="missing finding path")
    if not router.candidates("coder", min_tier=min_tier, max_tier=max_tier):
        return FixAttemptResult(
            fingerprint=finding.fingerprint,
            status="skipped_by_policy",
            detail="no_coder_endpoint_within_tier",
        )

    ev_text = "; ".join(ev.detail for ev in finding.evidence[:2])
    repro_block = ""
    if finding.repro is not None and finding.repro.test_patch:
        repro_excerpt = finding.repro.test_patch.strip()[:2500]
        repro_block = f"\nRepro Test Patch to Satisfy:\n{repro_excerpt}\n"

    total_attempts = max(1, int(max_attempts))
    prior_feedback: list[str] = []
    last_result: FixAttemptResult | None = None
    last_hyp_hash = ""
    last_diff_files = 0
    last_diff_lines = 0
    last_tier = min_tier
    last_model = "unknown"

    for attempt in range(1, total_attempts + 1):
        max_f, max_l = annealed_patch_limits(
            attempt,
            total_attempts,
            max_files_start=max_files_start,
            max_changed_lines_start=max_changed_lines_start,
        )
        budget_line = f"Patch budget for this attempt: <= {max_f} file(s), <= {max_l} changed line(s).\n" if anneal_budget else ""
        feedback_block = ""
        if prior_feedback:
            joined = "\n".join(prior_feedback)[-1200:]
            feedback_block = f"\nPrevious Attempt Failures (fix these):\n{joined}\n"

        primary_path = target_files[0]
        prompt = (
            "Produce a minimal unified git diff fixing the defect below without breaking existing behavior.\n"
            f"File: {primary_path}:{finding.line_start or 1}\n"
            f"Title: {finding.title}\n"
            f"Evidence: {ev_text}\n"
            f"{budget_line}"
            f"{repro_block}"
            f"{feedback_block}\n"
            'Respond strictly with JSON: {"diff": "--- a/...\\n+++ b/...\\n@@ ...", "explanation": "short reason"}'
        )
        task = ModelTask(
            role="coder",
            system="You generate minimal, valid unified git diffs. Return JSON only.",
            prompt=prompt,
            payload_files=target_files,
            json_schema={"type": "object"},
            min_tier=min_tier,
            max_file_chars=6000,
            focus_lines={primary_path: finding.line_start or 1},
        )
        try:
            res = router.invoke(task, max_tier=max_tier)
        except (PolicySkip, EgressDenied, AuditBlocked, BudgetExceeded, ModelGatewayError) as exc:
            st: FixStatus = "skipped_by_policy" if isinstance(exc, PolicySkip) else "model_error"
            return FixAttemptResult(
                fingerprint=finding.fingerprint,
                status=st,
                attempts=attempt,
                detail=type(exc).__name__,
            )
        last_tier = res.tier
        last_model = res.model or res.endpoint_id or "unknown"

        parsed, diag = parse_json_with_diagnostic(res.text, required_keys=("diff",))
        if not diag.ok or parsed is None:
            last_result = FixAttemptResult(
                fingerprint=finding.fingerprint,
                status="invalid_json",
                endpoint_id=res.endpoint_id,
                attempts=attempt,
                detail=diag.failure_kind,
            )
            prior_feedback.append(f"Attempt {attempt}: invalid_json ({diag.failure_kind})")
            continue

        raw_diff = str(parsed.get("diff") or "")
        new_symbols: list[str] = []
        final_diff = raw_diff
        if rehydrator is not None:
            orig_files = {
                tf: (exec_dir / tf).read_text(encoding="utf-8", errors="replace")
                for tf in target_files
                if (exec_dir / tf).is_file()
            }
            try:
                re_res = rehydrator.patch(raw_diff, original_files=orig_files)
            except UnresolvedTokens as exc:
                last_result = FixAttemptResult(
                    fingerprint=finding.fingerprint,
                    status="unresolved_tokens",
                    endpoint_id=res.endpoint_id,
                    attempts=attempt,
                    detail=f"unresolved={len(exc.tokens)}",
                )
                prior_feedback.append(f"Attempt {attempt}: unresolved_tokens ({len(exc.tokens)})")
                continue
            final_diff = re_res.diff
            new_symbols = list(re_res.new_symbols)

        if final_diff and not final_diff.endswith("\n"):
            final_diff += "\n"

        diff_files, diff_lines = count_diff_surface(final_diff)
        last_diff_files = diff_files
        last_diff_lines = diff_lines

        oracle_cmd = repr(finding.repro.command) if finding.repro is not None else "guardrails"
        oracle_id = hashlib.sha256(oracle_cmd.encode("utf-8")).hexdigest()[:16]
        hyp_hash = compute_hypothesis_hash([primary_path, finding.symbol or ""], final_diff, oracle_id)
        last_hyp_hash = hyp_hash
        if anneal_budget and (diff_files > max_f or diff_lines > max_l):
            last_result = FixAttemptResult(
                fingerprint=finding.fingerprint,
                status="escalated_budget_exhausted",
                endpoint_id=res.endpoint_id,
                attempts=attempt,
                new_symbols=new_symbols,
                detail=f"annealed_cap_exceeded: files={diff_files}/{max_f} lines={diff_lines}/{max_l}",
            )
            prior_feedback.append(
                f"Attempt {attempt}: diff surface files={diff_files}/{max_f} lines={diff_lines}/{max_l} exceeds annealed L0 cap; shrink patch."
            )
            continue

        file_hashes = {
            tf: hashlib.sha256((exec_dir / tf).read_bytes()).hexdigest()[:16]
            for tf in target_files
            if (exec_dir / tf).is_file()
        }
        ctx_hash = compute_context_hash(file_hashes, oracle_id)
        seen_runs = store.count_runs()
        dead_check = store.check_dead_end(
            finding_fingerprint=finding.fingerprint,
            hypothesis_hash=hyp_hash,
            current_context_hash=ctx_hash,
            current_run_index=seen_runs,
        )
        if dead_check.status == "active_match":
            skipped_status = _DEAD_END_STATUS_MAP.get(dead_check.failure_taxonomy or "", "repro_still_failing")
            last_result = FixAttemptResult(
                fingerprint=finding.fingerprint,
                status=skipped_status,
                endpoint_id=res.endpoint_id,
                attempts=attempt,
                new_symbols=new_symbols,
                detail=f"dead_end_skipped:{hyp_hash[:8]}",
            )
            prior_feedback.append(
                f"Attempt {attempt}: dead_end_skipped ({hyp_hash[:8]}, {dead_check.failure_taxonomy})"
            )
            continue

        attempt_taxonomy: str | None = None
        try:
            app = subprocess.run(
                ["git", "-C", str(exec_dir), "apply", "--whitespace=nowarn", "-"],
                cwd=str(exec_dir.parent),
                input=final_diff.encode("utf-8"),
                capture_output=True,
                check=False,
            )
            if app.returncode != 0:
                err_txt = app.stderr.decode("utf-8", errors="replace").strip()[-300:]
                attempt_taxonomy = "patch_apply_failed"
                last_result = FixAttemptResult(
                    fingerprint=finding.fingerprint,
                    status="patch_apply_failed",
                    endpoint_id=res.endpoint_id,
                    attempts=attempt,
                    new_symbols=new_symbols,
                    detail=err_txt or f"rc={app.returncode}",
                )
                prior_feedback.append(f"Attempt {attempt}: git apply failed: {last_result.detail}")
                continue

            if finding.repro is not None and finding.repro.command:
                if finding.repro.test_patch:
                    t_app = subprocess.run(
                        ["git", "-C", str(exec_dir), "apply", "--whitespace=nowarn", "-"],
                        cwd=str(exec_dir.parent),
                        input=finding.repro.test_patch.encode("utf-8"),
                        capture_output=True,
                        check=False,
                    )
                    if t_app.returncode != 0:
                        attempt_taxonomy = "repro_still_failing"
                        last_result = FixAttemptResult(
                            fingerprint=finding.fingerprint,
                            status="repro_still_failing",
                            endpoint_id=res.endpoint_id,
                            attempts=attempt,
                            new_symbols=new_symbols,
                            detail="repro test_patch apply failed",
                        )
                        prior_feedback.append(f"Attempt {attempt}: repro test_patch apply failed")
                        continue
                if finding.repro.requires_ui_server:
                    from testagent.ui.replay import build_ui_subprocess_env
                    from testagent.ui.server import SandboxAppServer

                    try:
                        with SandboxAppServer(profile, exec_dir) as ui_base_url:
                            rep_res = runner.run(
                                list(finding.repro.command),
                                cwd=exec_dir,
                                profile=profile,
                                timeout_s=180.0,
                                extra_env=build_ui_subprocess_env(ui_base_url),
                            )
                    except (RuntimeError, TimeoutError, ValueError) as exc:
                        attempt_taxonomy = "repro_still_failing"
                        last_result = FixAttemptResult(
                            fingerprint=finding.fingerprint,
                            status="repro_still_failing",
                            endpoint_id=res.endpoint_id,
                            attempts=attempt,
                            new_symbols=new_symbols,
                            detail=f"ui_server_error:{type(exc).__name__}",
                        )
                        prior_feedback.append(f"Attempt {attempt}: UI server failed to boot: {exc}")
                        continue
                else:
                    rep_res = runner.run(list(finding.repro.command), cwd=exec_dir, profile=profile, timeout_s=180.0)
                if rep_res.exit_code != 0 or rep_res.timed_out:
                    rep_tail = f"{rep_res.stdout_tail}\n{rep_res.stderr_tail}".strip()[-400:]
                    attempt_taxonomy = "repro_still_failing"
                    last_result = FixAttemptResult(
                        fingerprint=finding.fingerprint,
                        status="repro_still_failing",
                        endpoint_id=res.endpoint_id,
                        attempts=attempt,
                        new_symbols=new_symbols,
                        detail=f"repro exit={rep_res.exit_code}",
                    )
                    prior_feedback.append(f"Attempt {attempt}: repro failed (exit={rep_res.exit_code}): {rep_tail}")
                    continue

            if profile.commands.guardrails:
                gr_res = runner.run(list(profile.commands.guardrails), cwd=exec_dir, profile=profile, timeout_s=180.0)
                if gr_res.exit_code != 0 or gr_res.timed_out:
                    gr_tail = f"{gr_res.stdout_tail}\n{gr_res.stderr_tail}".strip()[-400:]
                    attempt_taxonomy = "guardrails_failed"
                    last_result = FixAttemptResult(
                        fingerprint=finding.fingerprint,
                        status="guardrails_failed",
                        endpoint_id=res.endpoint_id,
                        attempts=attempt,
                        new_symbols=new_symbols,
                        detail=f"guardrails exit={gr_res.exit_code}",
                    )
                    prior_feedback.append(
                        f"Attempt {attempt}: guardrails failed (exit={gr_res.exit_code}): {gr_tail}"
                    )
                    continue

            output_dir.mkdir(parents=True, exist_ok=True)
            patch_path = output_dir / f"{finding.fingerprint}.fix.patch"
            patch_path.write_bytes(final_diff.encode("utf-8"))
            store.set_lifecycle(
                finding.fingerprint,
                "fix_claimed",
                run_id,
                f"endpoint={res.endpoint_id} attempts={attempt}",
            )
            verified_res = FixAttemptResult(
                fingerprint=finding.fingerprint,
                status="fix_verified_in_sandbox",
                patch_path=str(patch_path),
                endpoint_id=res.endpoint_id,
                attempts=attempt,
                new_symbols=new_symbols,
            )
            _record_fix_causal_memory(
                store,
                finding=finding,
                result=verified_res,
                action_signature_hash=hyp_hash,
                target_file_count=len(target_files),
                diff_files=diff_files,
                diff_lines=diff_lines,
                actual_tier=last_tier,
                actual_model=last_model,
                run_id=run_id,
            )
            return verified_res
        finally:
            restore_sandbox(exec_dir, finding.target_sha)
            if attempt_taxonomy is not None:
                store.record_dead_end(
                    finding_fingerprint=finding.fingerprint,
                    hypothesis_hash=hyp_hash,
                    context_hash=ctx_hash,
                    oracle_id=oracle_id,
                    failure_taxonomy=attempt_taxonomy,
                    commit_sha=finding.target_sha or "HEAD",
                    run_id=run_id,
                    seen_run_index=seen_runs,
                )

    assert last_result is not None
    _record_fix_causal_memory(
        store,
        finding=finding,
        result=last_result,
        action_signature_hash=last_hyp_hash,
        target_file_count=len(target_files),
        diff_files=last_diff_files,
        diff_lines=last_diff_lines,
        actual_tier=last_tier,
        actual_model=last_model,
        run_id=run_id,
    )
    return last_result
