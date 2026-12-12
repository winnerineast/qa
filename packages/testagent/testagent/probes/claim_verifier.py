"""Claim verification probe (C1 git ancestry, C2 scope, C3 tests, C4 revert proof)."""

from __future__ import annotations

from collections import Counter
from pathlib import Path
import subprocess
import time
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field

from testagent.contracts import Evidence, Finding, Repro
from testagent.privacy.classify import normalize_relpath
from testagent.probes.base import ProbeContext, ProbeOutcome, make_fingerprint
from testagent.sandbox.runner import run
from testagent.targets import TrackedClaim, get_target_adapter

ClaimVerdict = Literal["evidence_supports", "evidence_contradicts", "inconclusive"]


class ClaimCheckResult(BaseModel):
    """Per-claim independent verification breakdown (never emits 'Verified')."""

    model_config = ConfigDict(extra="forbid")

    claim_id: str
    verdict: ClaimVerdict
    c1_git: Literal["pass", "fail"]
    c2_scope: Literal["pass", "warn", "fail"]
    c3_tests: Literal["pass", "fail", "inconclusive"]
    c4_revert: Literal["pass", "fail", "inconclusive", "skipped"]
    commits: list[str] = Field(default_factory=list)
    shared_commit: bool = False
    notes: list[str] = Field(default_factory=list)
    duration_s: float = 0.0


def _assert_sandbox_dir(exec_dir: Path, profile_repo: Path) -> None:
    exec_res = exec_dir.resolve()
    repo_res = profile_repo.resolve()
    if exec_res == repo_res or repo_res in exec_res.parents:
        raise ValueError(f"Refusing to run claim verifier git command inside target repo '{repo_res}'")


def _git_bytes(exec_dir: Path, *args: str, input_bytes: bytes | None = None) -> subprocess.CompletedProcess[bytes]:
    return subprocess.run(
        ["git", "-C", str(exec_dir), *args],
        cwd=str(exec_dir.parent),
        capture_output=True,
        input=input_bytes,
        check=False,
    )


def _git_text(exec_dir: Path, *args: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        ["git", "-C", str(exec_dir), *args],
        cwd=str(exec_dir.parent),
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        check=False,
    )


def _is_test_path(relpath: str) -> bool:
    norm = normalize_relpath(relpath)
    name = Path(norm).name
    return (norm.startswith("tests/") or "/tests/" in norm) and (
        name.startswith("test_") or name == "conftest.py" or name == "ui_source.py"
    )


def _is_doc_path(relpath: str) -> bool:
    norm = normalize_relpath(relpath)
    return norm.startswith("docs/") or norm.lower().endswith(".md")


def _restore_sandbox(exec_dir: Path, target_sha: str) -> None:
    _git_text(exec_dir, "checkout", "--force", target_sha)
    _git_text(exec_dir, "clean", "-fd")


class ClaimVerifierProbe:
    """Independently audits unverified claims via C1-C4 checks in an isolated sandbox."""

    name = "claim_verifier"

    def __init__(self, *, item_filter: str | None = None, skip_revert_proof: bool = False) -> None:
        self.item_filter = item_filter
        self.skip_revert_proof = skip_revert_proof

    def _verify_single_claim(
        self,
        claim: TrackedClaim,
        *,
        ctx: ProbeContext,
        shared_commit: bool,
    ) -> tuple[ClaimCheckResult, Finding | None]:
        t0 = time.perf_counter()
        notes: list[str] = []
        exec_dir = ctx.exec_dir

        # C1: Commit existence & ancestry under target_sha.
        valid_commits: list[str] = []
        c1_git: Literal["pass", "fail"] = "pass"
        if not claim.commits:
            c1_git = "fail"
            notes.append("no_commits_cited")
        else:
            for c in claim.commits:
                p_ver = _git_text(exec_dir, "rev-parse", "--verify", f"{c}^{{commit}}")
                if p_ver.returncode != 0:
                    c1_git = "fail"
                    notes.append(f"unknown_commit:{c}")
                    continue
                canon = p_ver.stdout.strip()
                p_anc = _git_text(exec_dir, "merge-base", "--is-ancestor", canon, ctx.target_sha)
                if p_anc.returncode != 0:
                    c1_git = "fail"
                    notes.append(f"not_ancestor:{c}")
                    continue
                if canon not in valid_commits:
                    valid_commits.append(canon)

        # C2: Declared scope vs commit diff and HEAD existence.
        c2_scope: Literal["pass", "warn", "fail"] = "pass"
        per_commit_files: dict[str, set[str]] = {}
        commit_files: set[str] = set()
        for c in valid_commits:
            dt = _git_text(exec_dir, "diff-tree", "--no-commit-id", "--name-only", "-r", "-m", "--root", c)
            c_files = {normalize_relpath(line.strip()) for line in dt.stdout.splitlines() if line.strip()}
            per_commit_files[c] = c_files
            commit_files.update(c_files)

        all_declared = [*claim.declared_files, *claim.declared_tests]
        for rel in all_declared:
            if not (exec_dir / rel).exists():
                c2_scope = "fail"
                notes.append(f"missing_at_head:{rel}")

        if valid_commits:
            declared_nondoc = [rel for rel in all_declared if not _is_doc_path(rel)]
            for rel in declared_nondoc:
                if rel not in commit_files:
                    if c2_scope == "pass":
                        c2_scope = "warn"
                    notes.append(f"not_in_cited_commits:{rel}")

            if not shared_commit:
                declared_set = set(all_declared)
                undeclared_prod = sorted(
                    p
                    for p in commit_files
                    if p not in declared_set and not _is_test_path(p) and not _is_doc_path(p)
                )
                if undeclared_prod:
                    if c2_scope == "pass":
                        c2_scope = "warn"
                    sample = ", ".join(undeclared_prod[:3])
                    suffix = f" (+{len(undeclared_prod) - 3} more)" if len(undeclared_prod) > 3 else ""
                    notes.append(f"undeclared_prod_files:{sample}{suffix}")

        # C3: Named tests pass at HEAD.
        c3_tests: Literal["pass", "fail", "inconclusive"]
        last_cmd: list[str] = []
        last_exit: int | None = None
        if not claim.declared_tests:
            c3_tests = "inconclusive"
            notes.append("no_declared_tests")
        elif any(not (exec_dir / t).exists() for t in claim.declared_tests):
            c3_tests = "fail"
            notes.append("missing_declared_test")
        else:
            cmd = [*ctx.profile.commands.targeted, *claim.declared_tests]
            last_cmd = cmd
            c3_res = run(cmd, cwd=exec_dir, profile=ctx.profile, timeout_s=300.0)
            last_exit = c3_res.exit_code
            if c3_res.exit_code == 0 and not c3_res.timed_out:
                c3_tests = "pass"
            else:
                c3_tests = "fail"
                kind = "timeout" if c3_res.timed_out else f"exit={c3_res.exit_code}"
                notes.append(f"head_tests_failed:{kind}")

        # C4: Revert-proof replay on production files.
        c4_revert: Literal["pass", "fail", "inconclusive", "skipped"]
        if self.skip_revert_proof:
            c4_revert = "skipped"
        elif c1_git != "pass" or c3_tests != "pass":
            c4_revert = "inconclusive"
            notes.append("c4_skipped_prior_failure")
        else:
            prod_files = [
                p
                for p in claim.declared_files
                if p in commit_files and not _is_test_path(p) and not _is_doc_path(p)
            ]
            if not prod_files and not shared_commit:
                prod_files = sorted(
                    p for p in commit_files if not _is_test_path(p) and not _is_doc_path(p)
                )

            if not prod_files:
                c4_revert = "inconclusive"
                notes.append("no_prod_files_to_revert")
            else:
                c4_revert = "inconclusive"
                try:
                    if len(valid_commits) > 1:
                        valid_set = set(valid_commits)
                        order_res = _git_text(exec_dir, "rev-list", ctx.target_sha)
                        ordered_commits = [
                            ln.strip() for ln in order_res.stdout.splitlines() if ln.strip() in valid_set
                        ]
                        if len(ordered_commits) != len(valid_commits):
                            ordered_commits = list(reversed(valid_commits))
                    else:
                        ordered_commits = list(valid_commits)

                    prod_set = set(prod_files)
                    apply_ok = True
                    for c in ordered_commits:
                        short_c = c[:7]
                        has_parent = _git_text(exec_dir, "rev-parse", "--verify", f"{c}^")
                        if has_parent.returncode != 0:
                            c4_revert = "inconclusive"
                            notes.append(f"root_commit:{short_c}")
                            apply_ok = False
                            break
                        files_in_c = sorted(prod_set & per_commit_files.get(c, set()))
                        if not files_in_c:
                            continue
                        diff_res = _git_bytes(
                            exec_dir, "diff", "--binary", f"{c}^", c, "--", *files_in_c
                        )
                        if diff_res.returncode != 0:
                            c4_revert = "inconclusive"
                            notes.append(f"diff_failed:{short_c}")
                            apply_ok = False
                            break
                        if not diff_res.stdout:
                            continue
                        app_res = _git_bytes(
                            exec_dir,
                            "apply",
                            "-R",
                            "--whitespace=nowarn",
                            "-",
                            input_bytes=diff_res.stdout,
                        )
                        if app_res.returncode != 0:
                            c4_revert = "inconclusive"
                            notes.append(f"revert_patch_conflict_with_head:{short_c}")
                            apply_ok = False
                            break

                    if apply_ok:
                        st_res = _git_text(exec_dir, "status", "--porcelain")
                        if not st_res.stdout.strip():
                            c4_revert = "inconclusive"
                            notes.append("empty_revert_diff")
                        else:
                            cmd = [*ctx.profile.commands.targeted, *claim.declared_tests]
                            last_cmd = cmd
                            rerun = run(cmd, cwd=exec_dir, profile=ctx.profile, timeout_s=300.0)
                            last_exit = rerun.exit_code
                            if rerun.timed_out:
                                c4_revert = "inconclusive"
                                notes.append("revert_test_timed_out")
                            elif rerun.exit_code != 0:
                                c4_revert = "pass"
                            else:
                                c4_revert = "fail"
                                notes.append("tests_passed_after_prod_revert")
                finally:
                    _restore_sandbox(exec_dir, ctx.target_sha)

        # Verdict (never writes "Verified").
        if c1_git == "fail" or c2_scope == "fail" or c3_tests == "fail" or c4_revert == "fail":
            verdict: ClaimVerdict = "evidence_contradicts"
        elif c1_git == "pass" and c3_tests == "pass" and c4_revert == "pass":
            verdict = "evidence_supports"
        else:
            verdict = "inconclusive"

        finding: Finding | None = None
        if verdict == "evidence_contradicts":
            target_path = claim.brief_path or normalize_relpath(ctx.profile.conventions.tracker)
            detail_notes = "; ".join(notes) if notes else "claim verification failed"
            finding = Finding(
                fingerprint=make_fingerprint(self.name, "claim_mismatch", target_path, claim.claim_id),
                probe=self.name,
                category="claim_mismatch",
                severity="high",
                title=f"{claim.claim_id}: claim contradicted ({', '.join(notes[:3])})",
                path=target_path,
                symbol=claim.claim_id,
                rule_id="claim_mismatch",
                evidence=[
                    Evidence(
                        kind="command_output" if last_cmd else "code_location",
                        detail=detail_notes,
                        command=last_cmd or None,
                        exit_code=last_exit,
                    )
                ],
                repro=Repro(command=last_cmd) if last_cmd else None,
                status="proven",
                sources=[self.name],
                target_sha=ctx.target_sha,
            )

        res = ClaimCheckResult(
            claim_id=claim.claim_id,
            verdict=verdict,
            c1_git=c1_git,
            c2_scope=c2_scope,
            c3_tests=c3_tests,
            c4_revert=c4_revert,
            commits=claim.commits,
            shared_commit=shared_commit,
            notes=notes,
            duration_s=round(time.perf_counter() - t0, 3),
        )
        return res, finding

    def run(self, ctx: ProbeContext) -> ProbeOutcome:
        _assert_sandbox_dir(ctx.exec_dir, Path(ctx.profile.repo))
        adapter = get_target_adapter(ctx.profile)
        claims = adapter.load_unverified_claims(ctx.exec_dir, ctx.profile, rev=ctx.target_sha)

        commit_counts: Counter[str] = Counter(c for cl in claims for c in cl.commits)
        if self.item_filter:
            want = self.item_filter.strip().upper()
            claims = [cl for cl in claims if cl.claim_id.upper() == want]
            if not claims:
                return ProbeOutcome(
                    probe=self.name,
                    status="error",
                    findings=[],
                    summary={"reason": f"claim_not_found:{self.item_filter}"},
                )

        results: list[ClaimCheckResult] = []
        findings: list[Finding] = []
        for cl in claims:
            is_shared = any(commit_counts[c] > 1 for c in cl.commits)
            res, finding = self._verify_single_claim(cl, ctx=ctx, shared_commit=is_shared)
            results.append(res)
            if finding is not None:
                findings.append(finding)

        return ProbeOutcome(
            probe=self.name,
            status="ok",
            findings=findings,
            summary={
                "total_claims": len(results),
                "evidence_supports": sum(1 for r in results if r.verdict == "evidence_supports"),
                "evidence_contradicts": sum(1 for r in results if r.verdict == "evidence_contradicts"),
                "inconclusive": sum(1 for r in results if r.verdict == "inconclusive"),
                "claims": [r.model_dump() for r in results],
            },
        )
