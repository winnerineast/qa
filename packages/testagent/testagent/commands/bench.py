"""Benchmark factory CLI: `testagent bench init | validate | run | report | compare` (DESIGN.md section 51).

The target repo is only read. Drafts are written under TESTAGENT_HOME, and
results are written only to the path given with --out.

Exit codes:
- ``run``: 0 passed, 1 flagged, 2 gate failed.
- ``validate``: 0 all gates pass, 2 a gate failed.
- ``compare``: 0 comparison written/printed, 2 mismatch or input error.
- ``init``: 0 a draft was written, 1 no candidate benchmark was found.
- Input errors (bad spec, unknown recipe, missing repo or spec): 2, with the reason on stderr.
"""

from __future__ import annotations

import argparse
import json
import re
import sys
from collections.abc import Callable
from pathlib import Path
from typing import Any

from testagent.bench.adapters import AdapterError
from testagent.bench.compare import (
    CompareError,
    compare_result_files,
    record_bench_compare_to_target,
    render_compare_markdown,
    resolve_compare_gate_config,
)
from testagent.bench.discover import discover_project
from testagent.bench.draft import write_draft
from testagent.bench.gates import run_preflight
from testagent.bench.plan import plan_benchmarks
from testagent.bench.recipes.registry import RecipeVersionError
from testagent.bench.report import render_json, render_markdown, result_document
from testagent.bench.runner import STATUS_FLAGGED, STATUS_GATE_FAILED, run_benchmark
from testagent.bench.spec import SpecError, load_spec, resolve_spec_path
from testagent.paths import get_testagent_home

EXIT_OK = 0
EXIT_FLAGGED = 1
EXIT_NO_CANDIDATE = 1
EXIT_INPUT = 2

_NAME_CHARS = re.compile(r"[^A-Za-z0-9._-]+")


class BenchInputError(ValueError):
    """A user-facing input problem; the message is printed as-is."""


def _repo(path_text: str) -> Path:
    repo = Path(path_text).resolve()
    if not repo.is_dir():
        raise BenchInputError(f"repo is not a directory: {path_text}")
    return repo


def _spec_path(repo: Path, explicit: str | None) -> Path:
    return resolve_spec_path(repo, explicit)


def _target_name(repo: Path, explicit: str | None) -> str:
    raw = explicit if explicit else repo.name
    cleaned = _NAME_CHARS.sub("-", raw).strip("-._")
    if not cleaned:
        raise BenchInputError("could not derive a target name; pass --name")
    return cleaned


def _describe(candidate: Any) -> str:
    lines = [
        f"  dataset {candidate.dataset}",
        f"    recipe: {candidate.recipe}",
        f"    query column: {candidate.query_column}",
        f"    label column: {candidate.gold_column}",
        f"    corpus: {candidate.corpus or 'none'}",
    ]
    return "\n".join(lines)


def _qualified(candidate: Any) -> str:
    """The dataset path with its recipe name, for a dataset that matches several recipes."""
    return f"{candidate.dataset}@{candidate.recipe.partition('@')[0]}"


def _choose(candidates: list[Any], confirm_paths: list[str]) -> list[Any]:
    """Only a person accepts a candidate: by answering in a terminal, or by naming it with --confirm."""
    if confirm_paths:
        chosen_by_token: list[Any] = []
        for token in dict.fromkeys(confirm_paths):
            matches = [c for c in candidates if token in (c.dataset, _qualified(c))]
            if not matches:
                raise BenchInputError(f"not a proposed candidate: {token}")
            if len(matches) > 1:
                names = ", ".join(_qualified(c) for c in matches)
                raise BenchInputError(f"{token} matches several recipes; confirm one of: {names}")
            chosen_by_token.append(matches[0])
        return chosen_by_token
    if sys.stdin.isatty():
        chosen: list[Any] = []
        try:
            for candidate in candidates:
                print(_describe(candidate))
                answer = input("  Confirm this candidate? [y/N] ").strip().lower()
                if answer in ("y", "yes"):
                    chosen.append(candidate)
        except EOFError as exc:
            raise BenchInputError(
                "confirmation required: input ended before every candidate was answered; no draft written"
            ) from exc
        return chosen
    print("Proposed candidates:")
    for candidate in candidates:
        print(_describe(candidate))
    raise BenchInputError(
        "confirmation required: a non-interactive run writes no draft; "
        "rerun with --confirm <dataset path> for each candidate you accept"
    )


def _cmd_init(args: argparse.Namespace) -> int:
    repo = _repo(args.repo)
    name = _target_name(repo, args.name)
    plan = plan_benchmarks(discover_project(repo))
    if plan.abstain is not None:
        print(f"No benchmark candidate found: {plan.abstain.reason}")
        for signal in plan.abstain.signals_checked:
            print(f"  checked: {signal}")
        return EXIT_NO_CANDIDATE
    chosen = _choose(list(plan.candidates), list(args.confirm or []))
    draft = write_draft(chosen, name, get_testagent_home())
    if draft is None:
        print("No candidate was confirmed; no draft written.")
        return EXIT_NO_CANDIDATE
    print(f"Draft written: {draft}")
    print(f"Confirmed {len(chosen)} candidate(s). Review the draft before use.")
    return EXIT_OK


def _cmd_validate(args: argparse.Namespace) -> int:
    repo = _repo(args.repo)
    spec = load_spec(_spec_path(repo, args.spec))
    outcomes = run_preflight(spec, repo)
    print(f"spec hash: {spec.spec_hash()}")
    for outcome in outcomes:
        verdict = "pass" if outcome.passed else "FAIL"
        print(f"{verdict}  {outcome.name}: {outcome.detail}")
    return EXIT_OK if all(o.passed for o in outcomes) else EXIT_INPUT


def _cmd_run(args: argparse.Namespace) -> int:
    repo = _repo(args.repo)
    spec_file = _spec_path(repo, args.spec)
    spec = load_spec(spec_file)
    result = run_benchmark(spec_file, repo, arm=getattr(args, "arm", None))
    document = result_document(result, spec.spec_hash())
    if args.out:
        out = Path(args.out).resolve()
        out.parent.mkdir(parents=True, exist_ok=True)
        out.write_text(render_json(document), encoding="utf-8", newline="\n")
        print(f"Result written: {out}")
    print(render_markdown(document), end="")
    if result.status == STATUS_GATE_FAILED:
        return EXIT_INPUT
    if result.status == STATUS_FLAGGED:
        return EXIT_FLAGGED
    return EXIT_OK


def _cmd_report(args: argparse.Namespace) -> int:
    result_path = Path(args.result)
    if not result_path.is_file():
        raise BenchInputError(f"result file not found: {result_path}")
    document: dict[str, Any] = json.loads(result_path.read_text(encoding="utf-8"))
    text = render_json(document) if args.format == "json" else render_markdown(document)
    print(text, end="")
    return EXIT_OK


def _cmd_compare(args: argparse.Namespace) -> int:
    baseline_path = Path(args.baseline)
    candidate_path = Path(args.candidate)
    if not baseline_path.is_file():
        raise BenchInputError(f"baseline result file not found: {baseline_path}")
    if not candidate_path.is_file():
        raise BenchInputError(f"candidate result file not found: {candidate_path}")
    spec_path = Path(args.spec).resolve() if getattr(args, "spec", None) else None
    if spec_path is not None and not spec_path.is_file():
        raise BenchInputError(f"spec file not found: {args.spec}")
    gate_cfg = resolve_compare_gate_config(
        spec_path=spec_path,
        gate_mode=getattr(args, "gate_mode", None),
        noise_floor=getattr(args, "noise_floor", None),
        control_groups=getattr(args, "control_groups", None),
        token_budget_base=getattr(args, "token_budget_base", None),
        token_budget_slope=getattr(args, "token_budget_slope", None),
        latency_p95_budget_base_ms=getattr(args, "latency_p95_budget_base_ms", None),
        latency_p95_budget_slope_ms=getattr(args, "latency_p95_budget_slope_ms", None),
    )
    diff = compare_result_files(
        baseline_path,
        candidate_path,
        arm_baseline=getattr(args, "arm_baseline", None),
        arm_candidate=getattr(args, "arm_candidate", None),
        gate_config=gate_cfg,
    )
    target = str(getattr(args, "target", None) or "").strip()
    if target:
        record_bench_compare_to_target(
            target,
            diff,
            model_id=str(getattr(args, "model_id", None) or "unknown"),
        )
    if args.out:
        out = Path(args.out).resolve()
        out.parent.mkdir(parents=True, exist_ok=True)
        out.write_text(render_json(diff), encoding="utf-8", newline="\n")
        print(f"Diff written: {out}")
    print(render_compare_markdown(diff), end="")
    overall_gate = diff.get("overall_gate") or {}
    if overall_gate.get("mode", "none") != "none" and not overall_gate.get("passed", True):
        return EXIT_FLAGGED
    return EXIT_OK


def _guarded(handler: Callable[[argparse.Namespace], int]) -> Callable[[argparse.Namespace], int]:
    """Turn expected input errors into a stderr message and exit code 2."""

    def run(args: argparse.Namespace) -> int:
        try:
            return int(handler(args))
        except (BenchInputError, CompareError, SpecError, RecipeVersionError, AdapterError, ValueError, OSError) as exc:
            print(f"error: {exc}", file=sys.stderr)
            return EXIT_INPUT

    return run


def register_bench_commands(sub: argparse._SubParsersAction[Any]) -> None:
    """Register the `bench` command group."""
    p_bench = sub.add_parser("bench", help="Construct, validate, run, report, and compare data-driven benchmarks")
    bench_sub = p_bench.add_subparsers(dest="bench_cmd", required=True)

    p_init = bench_sub.add_parser("init", help="Draft a benchmark spec for a repo (written under TESTAGENT_HOME)")
    p_init.add_argument("--repo", required=True)
    p_init.add_argument("--name", default=None, help="draft name; defaults to the repo folder name")
    p_init.add_argument("--confirm", action="append", default=[], metavar="DATASET_PATH",
                        help="accept one proposed candidate by dataset path, or DATASET_PATH@RECIPE "
                             "when the dataset matches several recipes (repeatable)")
    p_init.set_defaults(func=_guarded(_cmd_init))

    p_validate = bench_sub.add_parser("validate", help="Parse a spec and run preflight gates, without scoring")
    p_validate.add_argument("--repo", required=True)
    p_validate.add_argument("--spec", default=None)
    p_validate.set_defaults(func=_guarded(_cmd_validate))

    p_run = bench_sub.add_parser("run", help="Run a benchmark against a repo and print the report")
    p_run.add_argument("--repo", required=True)
    p_run.add_argument("--spec", default=None)
    p_run.add_argument("--arm", default=None, help="run only this declared arm")
    p_run.add_argument("--out", default=None, help="write the JSON result document to this path")
    p_run.set_defaults(func=_guarded(_cmd_run))

    p_report = bench_sub.add_parser("report", help="Render a saved result document")
    p_report.add_argument("--result", required=True)
    p_report.add_argument("--format", choices=("md", "json"), default="md")
    p_report.set_defaults(func=_guarded(_cmd_report))

    p_cmp = bench_sub.add_parser("compare", help="Compare two saved benchmark result documents (paired CI & diff)")
    p_cmp.add_argument("baseline")
    p_cmp.add_argument("candidate")
    p_cmp.add_argument("--arm-baseline", default=None)
    p_cmp.add_argument("--arm-candidate", default=None)
    p_cmp.add_argument("--spec", default=None, help="optional bench spec path supplying [compare_gate] defaults")
    p_cmp.add_argument("--gate-mode", choices=("none", "soft_hurt", "strict_non_regression"), default=None)
    p_cmp.add_argument("--noise-floor", type=float, default=None)
    p_cmp.add_argument("--control-groups", default=None, help="comma-separated explicit control group names")
    p_cmp.add_argument("--token-budget-base", type=float, default=None)
    p_cmp.add_argument("--token-budget-slope", type=float, default=None)
    p_cmp.add_argument("--latency-p95-budget-base-ms", type=float, default=None)
    p_cmp.add_argument("--latency-p95-budget-slope-ms", type=float, default=None)
    p_cmp.add_argument("--target", default=None, help="optional target name to bridge diff into TESTAGENT_HOME ledgers")
    p_cmp.add_argument("--model-id", default="unknown", help="optional model identifier recorded with --target memory")
    p_cmp.add_argument("--out", default=None, help="write the JSON comparison diff to this path")
    p_cmp.set_defaults(func=_guarded(_cmd_compare))
