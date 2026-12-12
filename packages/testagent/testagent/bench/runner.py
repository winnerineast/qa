"""Benchmark runner (DESIGN.md sections 51 and 52).

Flow: parse the spec, run preflight gates (including ``scorer_selftest``), and
stop with ``gate_failed`` and no scores if a gate fails. Otherwise each case's
selected arms are run through their adapter, scored by the case's recipe,
summarized with paired statistics, optional ``group`` buckets, and whitelisted
adapter telemetry, and checked for ``held_out_gap`` and ``gold_sensitivity``.

Results store only aggregates, sanitized ``case_rows`` (``dataset``, ``arm``,
``case_id``, ``group``, ``correct``, ``latency_ms``, ``sub_metrics``,
``telemetry``), and spec names; no queries, gold labels, or answers are stored.
"""

from __future__ import annotations

import csv
import inspect
import json
import random
import shutil
import statistics
import tempfile
from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from testagent.bench.adapters import AdapterError, run_command_adapter
from testagent.bench.discover import SKIP_DIRS
from testagent.bench.gates import run_preflight
from testagent.bench.recipes.base import ScoreOutcome, coerce_score_outcome
from testagent.bench.recipes.registry import RecipeInfo, recipe_info, resolve_recipe
from testagent.bench.spec import BenchSpec, CaseSpec, load_spec
from testagent.bench.stats import paired_bootstrap_ci, percentile

STATUS_GATE_FAILED = "gate_failed"
STATUS_PASSED = "passed"
STATUS_FLAGGED = "flagged"

FINDING_HELD_OUT_GAP = "held_out_gap"
FINDING_GOLD_SENSITIVITY = "gold_sensitivity"


@dataclass(frozen=True)
class RunResult:
    status: str  # "passed" | "flagged" | "gate_failed"
    gate_failures: tuple[str, ...] = ()
    finding_codes: tuple[str, ...] = ()
    scores_reported: bool = False
    body_json: str = ""  # canonical, deterministic part (no run ids, timestamps, or latency)
    report: dict[str, Any] = field(default_factory=dict)
    case_rows: tuple[dict[str, Any], ...] = ()
    seed: int = 20261012
    bootstrap_resamples: int = 2000

    def metric(self, dataset: str, arm: str) -> dict[str, Any]:
        """Return metrics dictionary for ``(dataset, arm)``."""
        return dict(self.report["metrics"][dataset][arm])


def _read_rows(path: Path) -> list[dict[str, Any]]:
    if path.suffix.lower() == ".jsonl":
        rows: list[dict[str, Any]] = []
        with path.open(encoding="utf-8") as fh:
            for line in fh:
                if not line.strip():
                    continue
                obj = json.loads(line)
                if not isinstance(obj, dict):
                    raise ValueError(f"JSONL dataset row must be an object: {path}")
                rows.append(obj)
        return rows
    with path.open(encoding="utf-8", newline="") as fh:
        return list(csv.DictReader(fh))


def _write_rows(path: Path, rows: Sequence[dict[str, Any]], *, fieldnames: Sequence[str] | None = None) -> None:
    if path.suffix.lower() == ".jsonl":
        lines = [json.dumps(row, ensure_ascii=False) for row in rows]
        path.write_text("\n".join(lines) + ("\n" if lines else ""), encoding="utf-8")
        return
    cols = list(fieldnames or (rows[0].keys() if rows else ()))
    with path.open("w", encoding="utf-8", newline="") as fh:
        writer = csv.DictWriter(fh, fieldnames=cols)
        writer.writeheader()
        writer.writerows(rows)


def _adapter_input(dataset: Mapping[str, Any], rows: Sequence[Mapping[str, Any]]) -> list[dict[str, str]]:
    """The only data an adapter receives: a case id and a query. Gold never passes through here."""
    id_field = str(dataset["id_field"])
    query_field = str(dataset["query_field"])
    return [{"case_id": str(row[id_field]), "query": str(row[query_field])} for row in rows]


def _top_k(case: CaseSpec) -> int | None:
    """The cutoff, as declared by the case. Recipes that take no cutoff receive None."""
    return case.k


def _aggregate_sub_metrics(sub_list: Sequence[Mapping[str, float | int | bool]]) -> dict[str, float]:
    buckets: dict[str, list[float]] = {}
    for sub in sub_list:
        for key, val in sub.items():
            if key == "is_none" or isinstance(val, bool) or not isinstance(val, (int, float)):
                continue
            buckets.setdefault(key, []).append(float(val))
    return {key: statistics.fmean(vals) for key, vals in sorted(buckets.items()) if vals}


def _aggregate_telemetry(
    telemetries: Sequence[Mapping[str, Any]],
    batch_elapsed_ms: float,
    total: int,
) -> dict[str, Any]:
    latencies = [float(t["latency_ms"]) for t in telemetries if "latency_ms" in t]
    if total > 0 and len(latencies) == total:
        latency_p50_ms = percentile(latencies, 0.50)
        latency_p95_ms = percentile(latencies, 0.95)
        latency_method = "per_case"
    else:
        per_case_ms = batch_elapsed_ms / total if total > 0 else 0.0
        latency_p50_ms = per_case_ms
        latency_p95_ms = per_case_ms
        latency_method = "batch_amortized"

    def _mean_int_field(field_name: str) -> float | None:
        vals = [int(t[field_name]) for t in telemetries if field_name in t]
        return statistics.fmean(vals) if vals else None

    err_rows = [t for t in telemetries if "tool_errors" in t or "tool_recovered" in t]
    tool_recovery_rate: float | None = None
    if err_rows:
        total_err = sum(int(t.get("tool_errors", 0)) for t in err_rows)
        total_rec = sum(int(t.get("tool_recovered", 0)) for t in err_rows)
        if total_err > 0:
            tool_recovery_rate = total_rec / total_err
        else:
            tool_recovery_rate = 1.0

    cache_vals = [bool(t["cache_hit"]) for t in telemetries if "cache_hit" in t]
    cache_hit_rate = (sum(1 for v in cache_vals if v) / len(cache_vals)) if cache_vals else None

    return {
        "latency_p50_ms": latency_p50_ms,
        "latency_p95_ms": latency_p95_ms,
        "latency_method": latency_method,
        "prompt_tokens": _mean_int_field("prompt_tokens"),
        "completion_tokens": _mean_int_field("completion_tokens"),
        "avg_tool_rounds": _mean_int_field("tool_rounds"),
        "tool_recovery_rate": tool_recovery_rate,
        "cache_hit_rate": cache_hit_rate,
    }


def _metric_for(
    outcomes: list[int],
    spec: BenchSpec,
    batch_elapsed_ms: float,
    min_n: int,
    *,
    groups: Sequence[str | None] = (),
    sub_metrics_list: Sequence[Mapping[str, float | int | bool]] = (),
    telemetries: Sequence[Mapping[str, Any]] = (),
) -> dict[str, Any]:
    total = len(outcomes)
    correct = sum(outcomes)
    ci_low, ci_high = paired_bootstrap_ci(
        [0] * total,
        outcomes,
        seed=spec.seed,
        resamples=spec.bootstrap_resamples,
    )
    telem_agg = _aggregate_telemetry(telemetries, batch_elapsed_ms, total)
    sub_agg = _aggregate_sub_metrics(sub_metrics_list)

    by_group: dict[str, dict[str, Any]] = {}
    if groups and any(g is not None for g in groups):
        grouped_idx: dict[str, list[int]] = {}
        for idx, g_val in enumerate(groups):
            label = g_val if g_val is not None else "ungrouped"
            grouped_idx.setdefault(label, []).append(idx)
        for label in sorted(grouped_idx):
            idxs = grouped_idx[label]
            g_out = [outcomes[i] for i in idxs]
            g_tot = len(g_out)
            g_corr = sum(g_out)
            g_lo, g_hi = paired_bootstrap_ci(
                [0] * g_tot,
                g_out,
                seed=spec.seed,
                resamples=spec.bootstrap_resamples,
            )
            g_sub = _aggregate_sub_metrics([sub_metrics_list[i] for i in idxs]) if sub_metrics_list else {}
            by_group[label] = {
                "correct": g_corr,
                "total": g_tot,
                "score": g_corr / g_tot,
                "ci_low": g_lo,
                "ci_high": g_hi,
                "sub_metrics": g_sub,
            }

    return {
        "correct": correct,
        "total": total,
        "score": correct / total,
        "ci_low": ci_low,
        "ci_high": ci_high,
        "low_n": total < min_n,
        "sub_metrics": sub_agg,
        "by_group": by_group,
        **telem_agg,
    }


def _case_row(
    dataset: str,
    arm: str,
    case_id: str,
    correct: bool,
    latency_ms: float,
    *,
    group: str | None = None,
    sub_metrics: Mapping[str, float | int | bool] | None = None,
    telemetry: Mapping[str, Any] | None = None,
) -> dict[str, Any]:
    """One per-case sanitized row: identifiers, group, correctness, numeric sub-metrics, telemetry."""
    telem = dict(telemetry) if telemetry else {}
    effective_latency = float(telem["latency_ms"]) if "latency_ms" in telem else latency_ms
    return {
        "dataset": dataset,
        "arm": arm,
        "case_id": case_id,
        "group": group,
        "correct": correct,
        "latency_ms": effective_latency,
        "sub_metrics": dict(sub_metrics) if sub_metrics else {},
        "telemetry": telem,
    }


def _held_out_findings(
    spec: BenchSpec,
    metrics: dict[str, dict[str, dict[str, Any]]],
    arm_names: Sequence[str],
    max_gap: float,
) -> list[str]:
    """Flag when the mean dev score exceeds the mean held-out score by more than the recipe allows."""
    dev_names = [n for n, d in spec.datasets.items() if d["role"] == "dev" and n in metrics]
    held_names = [n for n, d in spec.datasets.items() if d["role"] == "held_out" and n in metrics]
    if not dev_names or not held_names:
        return []
    for arm in arm_names:
        dev_mean = statistics.fmean(metrics[n][arm]["score"] for n in dev_names)
        held_mean = statistics.fmean(metrics[n][arm]["score"] for n in held_names)
        if dev_mean - held_mean > max_gap:
            return [FINDING_HELD_OUT_GAP]
    return []


def _sample_indices(total: int, sample_size: int | None, seed: int) -> list[int]:
    if total < 2:
        raise ValueError("gold sensitivity needs at least two rows per dataset")
    if sample_size is None or sample_size >= total:
        return list(range(total))
    k = max(2, min(sample_size, total))
    rng = random.Random(seed)
    return sorted(rng.sample(range(total), k))


def _scramble_gold(
    copy_root: Path,
    spec: BenchSpec,
    *,
    indices_by_dataset: Mapping[str, list[int]] | None = None,
) -> None:
    """Rotate each dataset's gold field across selected rows in the temporary copy only."""
    for ds_name, dataset in spec.datasets.items():
        path = copy_root / dataset["path"]
        rows = _read_rows(path)
        fieldnames = list(rows[0].keys()) if rows else []
        if len(rows) < 2:
            raise ValueError("gold sensitivity needs at least two rows per dataset")
        gold = dataset["gold_field"]
        idxs = list(indices_by_dataset[ds_name]) if indices_by_dataset else list(range(len(rows)))
        if len(idxs) < 2:
            raise ValueError("gold sensitivity needs at least two rows per dataset")
        values = [rows[i][gold] for i in idxs]
        rotated = values[1:] + values[:1]
        for idx, new_val in zip(idxs, rotated):
            rows[idx][gold] = new_val
        _write_rows(path, rows, fieldnames=fieldnames)


def _scored_outputs(responses: dict[str, dict[str, Any]], info: RecipeInfo) -> dict[str, Any]:
    """Only the fields the recipe's scorer reads are compared; other fields may vary between calls."""
    if info.extract_output is not None:
        return {case_id: info.extract_output(response) for case_id, response in responses.items()}
    return {case_id: response.get(info.response_field) for case_id, response in responses.items()}


def _gold_sensitive_arms(
    spec: BenchSpec,
    target_root: Path,
    original: dict[tuple[str, str], dict[str, Any]],
    info: RecipeInfo,
    arms: Mapping[str, Mapping[str, Any]],
    *,
    sample_size: int | None = None,
) -> list[str]:
    """Return arms whose scored outputs change when gold is scrambled in a temporary copy."""
    changed: set[str] = set()
    indices_by_ds: dict[str, list[int]] = {}
    for case in spec.cases:
        ds_rows = _read_rows(target_root / spec.datasets[case.dataset]["path"])
        indices_by_ds[case.dataset] = _sample_indices(len(ds_rows), sample_size, spec.seed)

    with tempfile.TemporaryDirectory(prefix="bench-gold-") as tmp:
        copy_root = Path(tmp) / "target"
        shutil.copytree(target_root, copy_root, ignore=shutil.ignore_patterns(*SKIP_DIRS))
        _scramble_gold(copy_root, spec, indices_by_dataset=indices_by_ds)
        for case in spec.cases:
            dataset = spec.datasets[case.dataset]
            rows = _read_rows(copy_root / dataset["path"])
            selected_idxs = indices_by_ds[case.dataset]
            selected_rows = [rows[i] for i in selected_idxs]
            requests = _adapter_input(dataset, selected_rows)
            expected_ids = {str(r[dataset["id_field"]]) for r in selected_rows}
            for arm_name, arm_cfg in arms.items():
                batch = run_command_adapter(
                    arm_cfg["command"],
                    copy_root,
                    requests,
                    timeout_sec=arm_cfg.get("timeout_sec"),
                    env=arm_cfg.get("env"),
                )
                orig_subset = {k: v for k, v in original[(case.dataset, arm_name)].items() if k in expected_ids}
                if _scored_outputs(batch.responses, info) != orig_subset:
                    changed.add(arm_name)
    return sorted(changed)


def _publish_scores(gate_failures: Sequence[str], metrics: dict[str, Any]) -> dict[str, Any]:
    """Scores reach the report only when every gate passed. Otherwise nothing is published."""
    return {} if gate_failures else metrics


def _one_recipe(spec: BenchSpec) -> RecipeInfo:
    """Each spec uses a single recipe so held-out and comparison thresholds align."""
    names = {resolve_recipe(case.recipe).name for case in spec.cases}
    if len(names) != 1:
        raise ValueError(f"a spec must use one recipe; found {', '.join(sorted(names))}")
    return recipe_info(names.pop())


def _corpus_id_set(spec: BenchSpec, target_root: Path) -> set[str] | None:
    if not spec.corpus:
        return None
    field_name = spec.corpus["id_field"]
    ids: set[str] = set()
    with (target_root / spec.corpus["path"]).open(encoding="utf-8") as fh:
        for line in fh:
            if line.strip():
                ids.add(str(json.loads(line)[field_name]))
    return ids


def _score_case(
    info: RecipeInfo,
    gold_val: Any,
    response: Mapping[str, Any],
    k: int | None,
    corpus_ids: set[str] | None,
) -> ScoreOutcome:
    sig = inspect.signature(info.scorer)
    if "corpus_ids" in sig.parameters:
        raw = info.scorer(gold_val, response, k, corpus_ids=corpus_ids)
    else:
        raw = info.scorer(gold_val, response, k)
    return coerce_score_outcome(raw)


def _extract_group(row: Mapping[str, Any], dataset: Mapping[str, Any]) -> str | None:
    group_field = dataset.get("group_field")
    if group_field:
        val = row.get(group_field)
        return str(val) if val is not None and str(val) != "" else None
    if "group" in row and row["group"] is not None and str(row["group"]) != "":
        return str(row["group"])
    return None


def _run_gold_sensitivity(
    spec: BenchSpec,
    target_root: Path,
    original: dict[tuple[str, str], dict[str, Any]],
    info: RecipeInfo,
    selected_arms: Mapping[str, Mapping[str, Any]],
) -> tuple[str, list[str]]:
    mode = str(spec.gates.get("gold_sensitivity_mode", "strict"))
    if mode == "off":
        return "skipped_by_spec", []
    sample_size = 5 if mode == "sample" else None
    return mode, _gold_sensitive_arms(spec, target_root, original, info, selected_arms, sample_size=sample_size)


def run_benchmark(spec_path: Path, target_root: Path, *, arm: str | None = None) -> RunResult:
    """Run gates, then every case for all or one selected arm. Returns ``gate_failed`` if a gate fails."""
    spec = load_spec(spec_path)
    if arm is not None and arm not in spec.arms:
        raise ValueError(f"unknown arm {arm!r}; declared arms: {', '.join(sorted(spec.arms))}")
    selected_arms = {arm: spec.arms[arm]} if arm is not None else dict(spec.arms)

    outcomes_gates = run_preflight(spec, target_root)
    failed = tuple(o.name for o in outcomes_gates if not o.passed)
    gate_report = {o.name: {"passed": o.passed, "detail": o.detail} for o in outcomes_gates}
    if failed:
        return RunResult(
            status=STATUS_GATE_FAILED,
            gate_failures=failed,
            scores_reported=False,
            report={"sections": {"gates": gate_report}, "metrics": _publish_scores(failed, {}), "findings": []},
            seed=spec.seed,
            bootstrap_resamples=spec.bootstrap_resamples,
        )

    info = _one_recipe(spec)
    datasets_used = [c.dataset for c in spec.cases]
    if len(datasets_used) != len(set(datasets_used)):
        raise ValueError("a spec allows one case per dataset")
    corpus_ids = _corpus_id_set(spec, target_root)

    metrics: dict[str, dict[str, dict[str, Any]]] = {}
    original: dict[tuple[str, str], dict[str, Any]] = {}
    case_rows: list[dict[str, Any]] = []
    for case in spec.cases:
        dataset = spec.datasets[case.dataset]
        rows = _read_rows(target_root / dataset["path"])
        requests = _adapter_input(dataset, rows)
        metrics[case.dataset] = {}
        for arm_name, arm_cfg in selected_arms.items():
            batch = run_command_adapter(
                arm_cfg["command"],
                target_root,
                requests,
                timeout_sec=arm_cfg.get("timeout_sec"),
                env=arm_cfg.get("env"),
            )
            original[(case.dataset, arm_name)] = _scored_outputs(batch.responses, info)
            per_case_ms = batch.elapsed_ms / len(rows)
            outcomes: list[int] = []
            groups: list[str | None] = []
            sub_list: list[dict[str, float | int | bool]] = []
            telem_list: list[dict[str, Any]] = []
            for row in rows:
                case_id = str(row[dataset["id_field"]])
                response = batch.responses[case_id]
                if info.response_field not in response:
                    raise AdapterError(f"response for a case lacks the field {info.response_field!r}")
                scored = _score_case(info, row[dataset["gold_field"]], response, _top_k(case), corpus_ids)
                group_val = _extract_group(row, dataset)
                telem = dict(response.get("telemetry") or {})
                outcomes.append(int(scored.correct))
                groups.append(group_val)
                sub_list.append(scored.sub_metrics)
                telem_list.append(telem)
                case_rows.append(
                    _case_row(
                        case.dataset,
                        arm_name,
                        case_id,
                        scored.correct,
                        per_case_ms,
                        group=group_val,
                        sub_metrics=scored.sub_metrics,
                        telemetry=telem,
                    )
                )
            metrics[case.dataset][arm_name] = _metric_for(
                outcomes,
                spec,
                batch.elapsed_ms,
                info.min_n,
                groups=groups,
                sub_metrics_list=sub_list,
                telemetries=telem_list,
            )

    findings = _held_out_findings(spec, metrics, list(selected_arms), info.max_held_out_gap)
    gold_status, gold_arms = _run_gold_sensitivity(spec, target_root, original, info, selected_arms)
    if gold_status == "skipped_by_spec":
        gate_report["gold_sensitivity"] = {"passed": True, "detail": "skipped (gold_sensitivity_mode=off)"}
    if gold_arms:
        findings.append(FINDING_GOLD_SENSITIVITY)
    status = STATUS_FLAGGED if findings else STATUS_PASSED
    body = {
        "status": status,
        "gate_failures": [],
        "findings": findings,
        "gold_sensitivity_status": gold_status,
        "gold_sensitive_arms": gold_arms,
        "metrics": {
            ds: {
                arm_name: {
                    k: m[k]
                    for k in ("correct", "total", "score", "ci_low", "ci_high", "low_n", "sub_metrics", "by_group")
                }
                for arm_name, m in arms.items()
            }
            for ds, arms in metrics.items()
        },
    }
    report = {
        "sections": {"gates": gate_report, info.name: {"cases": sorted(metrics)}},
        "metrics": _publish_scores((), metrics),
        "findings": findings,
        "gold_sensitivity_status": gold_status,
        "gold_sensitive_arms": gold_arms,
    }
    return RunResult(
        status=status,
        gate_failures=(),
        finding_codes=tuple(findings),
        scores_reported=True,
        body_json=json.dumps(body, sort_keys=True, separators=(",", ":")),
        report=report,
        case_rows=tuple(case_rows),
        seed=spec.seed,
        bootstrap_resamples=spec.bootstrap_resamples,
    )
