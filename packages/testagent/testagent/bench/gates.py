"""Preflight gates (DESIGN.md section 51, D-6). Every gate runs before any scoring.

Gate names are stable identifiers that appear in ``RunResult.gate_failures``:

- ``dataset_hash``: a dataset or the corpus is missing or does not match its pinned SHA-256.
- ``gold_coverage``: the share of dataset gold ids present in the corpus is below ``min_gold_coverage``.

Scoring-time checks (``held_out_gap``, ``gold_sensitivity``) are not gates. They
are findings produced after scores exist, and they live with the scorer.
"""

from __future__ import annotations

import csv
import hashlib
import json
import re
from collections.abc import Sequence
from dataclasses import dataclass
from pathlib import Path

from testagent.bench.recipes.registry import recipe_info, resolve_recipe
from testagent.bench.spec import BenchSpec

GATE_DATASET_HASH = "dataset_hash"
GATE_GOLD_COVERAGE = "gold_coverage"
GATE_SCORER_SELFTEST = "scorer_selftest"
GATE_LEAKAGE_SCREEN = "leakage_screen"

_BINARY_EXTS = frozenset({".exe", ".dll", ".pyd", ".so", ".bin", ".dylib", ".pyc"})


@dataclass(frozen=True)
class GateOutcome:
    name: str
    passed: bool
    detail: str


def _file_sha256(path: Path) -> str | None:
    if not path.is_file():
        return None
    return hashlib.sha256(path.read_bytes()).hexdigest()


def check_dataset_hash(spec: BenchSpec, root: Path) -> GateOutcome:
    """Every pinned file (corpus and each dataset) must exist and match its SHA-256."""
    pinned = {}
    if spec.corpus:
        pinned["corpus"] = (spec.corpus["path"], spec.corpus["sha256"])
    for name, dataset in spec.datasets.items():
        pinned[f"dataset.{name}"] = (dataset["path"], dataset["sha256"])

    problems: list[str] = []
    for label, (relative, expected) in sorted(pinned.items()):
        actual = _file_sha256(root / relative)
        if actual is None:
            problems.append(f"{label}: missing at {relative}")
        elif actual != expected:
            problems.append(f"{label}: sha256 mismatch")
    return GateOutcome(
        name=GATE_DATASET_HASH,
        passed=not problems,
        detail="; ".join(problems) if problems else "all pinned files match",
    )


def _corpus_ids(spec: BenchSpec, root: Path) -> set[str]:
    field_name = spec.corpus["id_field"]
    ids: set[str] = set()
    with (root / spec.corpus["path"]).open(encoding="utf-8") as fh:
        for line in fh:
            if line.strip():
                ids.add(str(json.loads(line)[field_name]))
    return ids


def _dataset_gold_ids(spec: BenchSpec, root: Path) -> list[str]:
    gold: list[str] = []
    for dataset in spec.datasets.values():
        path = root / dataset["path"]
        gold_field = dataset["gold_field"]
        if path.suffix.lower() == ".jsonl":
            with path.open(encoding="utf-8") as fh:
                for line in fh:
                    if not line.strip():
                        continue
                    row = json.loads(line)
                    val = row.get(gold_field)
                    if isinstance(val, dict):
                        for item in val.get("doc_ids") or val.get("expected_doc_ids") or val.get("citations") or []:
                            gold.append(str(item))
                    elif isinstance(val, list):
                        for item in val:
                            gold.append(str(item))
                    elif val is not None:
                        gold.append(str(val))
        else:
            with path.open(encoding="utf-8", newline="") as fh:
                for row in csv.DictReader(fh):
                    gold.append(row[gold_field])
    return gold


def check_gold_coverage(spec: BenchSpec, root: Path) -> GateOutcome:
    """Share of all dataset gold ids present in the corpus must reach the spec threshold."""
    corpus = _corpus_ids(spec, root)
    gold = _dataset_gold_ids(spec, root)
    threshold = float(spec.gates["min_gold_coverage"])
    if not gold:
        return GateOutcome(GATE_GOLD_COVERAGE, False, "no gold ids found in any dataset")
    present = sum(1 for g in gold if g in corpus)
    coverage = present / len(gold)
    return GateOutcome(
        name=GATE_GOLD_COVERAGE,
        passed=coverage >= threshold,
        detail=f"coverage {present}/{len(gold)} = {coverage:.4f} (minimum {threshold:.4f})",
    )


def check_scorer_selftest(spec: BenchSpec) -> GateOutcome:
    """Run synthetic positive/negative self-checks on every recipe's scorer before execution."""
    if not spec.gates.get("scorer_selftest", True):
        return GateOutcome(GATE_SCORER_SELFTEST, True, "skipped (scorer_selftest=false)")
    recipe_names = sorted({resolve_recipe(case.recipe).name for case in spec.cases})
    for name in recipe_names:
        info = recipe_info(name)
        if info.selftest is None:
            return GateOutcome(GATE_SCORER_SELFTEST, False, f"{name}: no selftest registered")
        try:
            info.selftest()
        except Exception as exc:
            return GateOutcome(GATE_SCORER_SELFTEST, False, f"{name}: {type(exc).__name__}: {exc}")
    return GateOutcome(GATE_SCORER_SELFTEST, True, f"verified {', '.join(recipe_names)}")


def _read_dataset_case_ids(path: Path, id_field: str) -> set[str]:
    found: set[str] = set()
    if path.suffix.lower() == ".jsonl":
        with path.open(encoding="utf-8", errors="replace") as fh:
            for line in fh:
                if not line.strip():
                    continue
                val = json.loads(line).get(id_field)
                if val is not None:
                    found.add(str(val))
        return found
    with path.open(encoding="utf-8", newline="", errors="replace") as fh:
        for row in csv.DictReader(fh):
            val = row.get(id_field)
            if val is not None:
                found.add(str(val))
    return found


def _collect_dataset_leakage_tokens(spec: BenchSpec, root: Path) -> tuple[list[str], list[str]]:
    path_tokens: set[str] = set()
    case_ids: set[str] = set()
    for ds in spec.datasets.values():
        rel = str(ds["path"]).replace("\\", "/")
        path_tokens.update({rel, Path(rel).name})
        path = root / rel
        if path.is_file():
            case_ids.update(_read_dataset_case_ids(path, str(ds["id_field"])))
    nontrivial_cids = sorted(
        cid for cid in case_ids if len(cid) >= 4 and not (cid.isdigit() and len(cid) <= 4)
    )
    return sorted(t for t in path_tokens if len(t) >= 4), nontrivial_cids


def _find_script_leakage(
    text: str,
    path_tokens: Sequence[str],
    cid_patterns: Sequence[tuple[str, re.Pattern[str]]],
) -> str | None:
    for ptok in path_tokens:
        if ptok in text:
            return f"hardcoded dataset path {ptok!r}"
    for cid, pat in cid_patterns:
        if pat.search(text):
            return f"hardcoded case_id {cid!r}"
    return None


def _resolve_arm_script_paths(command: list[str], root_res: Path) -> list[Path]:
    candidates: list[Path] = []
    idx = 0
    while idx < len(command):
        tok = command[idx]
        if tok == "-m" and idx + 1 < len(command) and isinstance(command[idx + 1], str):
            parts = [p for p in command[idx + 1].strip().split(".") if p]
            if parts:
                rel_base = Path(*parts)
                candidates.append((root_res / rel_base).with_suffix(".py").resolve())
                candidates.append((root_res / rel_base / "__init__.py").resolve())
            idx += 2
            continue
        if isinstance(tok, str) and not tok.startswith("-"):
            candidates.append((root_res / tok.lstrip("./")).resolve())
        idx += 1

    resolved: list[Path] = []
    seen: set[Path] = set()
    for cand in candidates:
        if cand in seen or not cand.is_file():
            continue
        if cand != root_res and root_res not in cand.parents:
            continue
        if cand.suffix.lower() in _BINARY_EXTS:
            continue
        seen.add(cand)
        resolved.append(cand)
    return resolved


def check_leakage_screen(spec: BenchSpec, root: Path) -> GateOutcome:
    """Deterministic 0-LLM preflight scan for hardcoded dataset paths or case_id literals in arm scripts."""
    root_res = root.resolve()
    path_tokens, case_ids = _collect_dataset_leakage_tokens(spec, root)
    cid_patterns = [
        (cid, re.compile(rf"(?<![A-Za-z0-9_]){re.escape(cid)}(?![A-Za-z0-9_])"))
        for cid in case_ids
    ]
    hits: list[str] = []
    scanned_files: set[Path] = set()
    for arm_name, arm in sorted(spec.arms.items()):
        cmd = [str(t) for t in (arm.get("command") or [])]
        for cand in _resolve_arm_script_paths(cmd, root_res):
            scanned_files.add(cand)
            text = cand.read_text(encoding="utf-8", errors="ignore")
            reason = _find_script_leakage(text, path_tokens, cid_patterns)
            if reason is not None:
                hits.append(f"{arm_name} ({cand.relative_to(root_res).as_posix()}): {reason}")
    return GateOutcome(
        name=GATE_LEAKAGE_SCREEN,
        passed=not hits,
        detail=(
            "; ".join(hits)
            if hits
            else f"no hardcoded case_ids or dataset paths detected (scanned={len(scanned_files)})"
        ),
    )


def run_preflight(spec: BenchSpec, root: Path) -> tuple[GateOutcome, ...]:
    """Run every preflight gate that applies to this spec, in a fixed order.

    Gold coverage compares gold ids with a corpus, so it runs only when the spec declares both a
    corpus and ``min_gold_coverage``.
    """
    outcomes = [check_dataset_hash(spec, root)]
    if spec.corpus and "min_gold_coverage" in spec.gates:
        outcomes.append(check_gold_coverage(spec, root))
    outcomes.append(check_scorer_selftest(spec))
    if spec.gates.get("leakage_screen"):
        outcomes.append(check_leakage_screen(spec, root))
    return tuple(outcomes)


def check_held_out_gap(*_args, **_kwargs) -> None:
    """Scoring-time finding (``held_out_gap``). Not a preflight gate; implemented with the scorer."""
    raise NotImplementedError("check_held_out_gap: scoring phase")
