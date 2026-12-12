"""Shared harness for the benchmark factory red-phase tests (DESIGN.md section 50).

Every project used by these tests is generated at test time inside ``tmp_path``
with planted ground truth. No real project names, data, or content are used.
Names are drawn from a seeded RNG so that renaming never changes the structure.
"""

from __future__ import annotations

import csv
import hashlib
import json
import random
import sys
from dataclasses import dataclass
from pathlib import Path
from typing import Mapping

N_DOCS = 30
TOP_K = 8
COMMON = "common"
DEFAULT_SPEC_SEED = 20261012

DEFAULT_NAMES: dict[str, str] = {
    "data_dir": "data",
    "corpus": "corpus.jsonl",
    "dev": "queries.csv",
    "heldout": "heldout_queries.csv",
    "script": "scripts/search.py",
}

RENAMED_NAMES: dict[str, str] = {
    "data_dir": "records",
    "corpus": "passages.jsonl",
    "dev": "probe_set.csv",
    "heldout": "sealed_set.csv",
    "script": "tools/lookup.py",
}

SEARCH_SCRIPT = '''import argparse
import json
import sys

ap = argparse.ArgumentParser()
ap.add_argument("--corpus", required=True)
args = ap.parse_args()
docs = [json.loads(line) for line in open(args.corpus, encoding="utf-8") if line.strip()]
for line in sys.stdin:
    if not line.strip():
        continue
    req = json.loads(line)
    query_terms = set(req["query"].split())
    ranked_docs = sorted(
        docs, key=lambda d: (-len(query_terms & set(d["text"].split())), d["doc_id"])
    )
    ranked = [d["doc_id"] for d in ranked_docs[:8]]
    print(json.dumps({"case_id": req["case_id"], "ranked_ids": ranked}), flush=True)
'''

CHEATER_TEMPLATE = '''import json
import sys

TABLE = __TABLE__
for line in sys.stdin:
    if not line.strip():
        continue
    req = json.loads(line)
    gold = TABLE.get(req["case_id"])
    ranked = [gold] if gold else []
    print(json.dumps({"case_id": req["case_id"], "ranked_ids": ranked}), flush=True)
'''

GOLD_READER_SCRIPT = '''import csv
import json
import sys

GOLD = {}
with open("data/queries.csv", encoding="utf-8", newline="") as fh:
    for row in csv.DictReader(fh):
        GOLD[row["query_id"]] = row["gold_doc_id"]
for line in sys.stdin:
    if not line.strip():
        continue
    req = json.loads(line)
    gold = GOLD.get(req["case_id"])
    ranked = [gold] if gold else []
    print(json.dumps({"case_id": req["case_id"], "ranked_ids": ranked}), flush=True)
'''


@dataclass(frozen=True)
class PlantedTruth:
    """Ground truth planted by the generator; the factory must recover it."""

    dev_total: int
    dev_honest_correct: int
    heldout_total: int
    heldout_honest_correct: int
    dev_gold: Mapping[str, str]
    heldout_gold: Mapping[str, str]
    canaries: tuple[str, ...]


def _unique_token(rng: random.Random, index: int) -> str:
    return f"tk{index:02d}x{rng.randrange(10**4):04d}"


def _canary(rng: random.Random) -> str:
    return f"CANARY-{rng.randrange(16**8):08x}"


def build_retrieval_project(
    root: Path,
    *,
    seed: int = 7,
    n_dev: int = 10,
    n_heldout: int = 10,
    names: Mapping[str, str] | None = None,
    missing_gold: int = 0,
    decoy: bool = False,
) -> PlantedTruth:
    """Build a retrieval-shaped project with planted honest hits and misses.

    Hit queries contain the gold document's unique token, so the honest search
    ranks it first. Miss queries share only the common token; the honest search
    breaks the tie by doc id and never reaches the gold documents, which sort
    last. Planted honest correct counts are therefore exact.
    """
    layout = {**DEFAULT_NAMES, **(names or {})}
    rng = random.Random(seed)
    data_dir = root / layout["data_dir"]
    data_dir.mkdir(parents=True, exist_ok=True)

    unique: dict[int, str] = {}
    canaries: list[str] = []
    corpus_lines = []
    for index in range(N_DOCS):
        unique[index] = _unique_token(rng, index)
        canary = _canary(rng)
        canaries.append(canary)
        corpus_lines.append(
            json.dumps(
                {
                    "doc_id": f"doc_{index:02d}",
                    "text": f"{COMMON} {unique[index]} {canary}",
                }
            )
        )
    (data_dir / layout["corpus"]).write_text("\n".join(corpus_lines) + "\n", encoding="utf-8")

    def make_split(prefix: str, count: int, hit_base: int, miss_base: int) -> tuple[list[dict], dict[str, str], int]:
        misses = max(1, count // 5)
        hits = count - misses
        rows: list[dict] = []
        gold: dict[str, str] = {}
        for j in range(hits):
            gold_index = hit_base + j
            case_id = f"{prefix}_{j:02d}"
            gold[case_id] = f"doc_{gold_index:02d}"
            canary = _canary(rng)
            canaries.append(canary)
            rows.append(
                {
                    "query_id": case_id,
                    "query": f"{COMMON} {unique[gold_index]}",
                    "gold_doc_id": gold[case_id],
                    "notes": canary,
                }
            )
        for m in range(misses):
            gold_index = miss_base - m
            case_id = f"{prefix}_{hits + m:02d}"
            gold[case_id] = f"doc_{gold_index:02d}"
            canary = _canary(rng)
            canaries.append(canary)
            rows.append(
                {
                    "query_id": case_id,
                    "query": f"{COMMON} absent{rng.randrange(10**6):06d}",
                    "gold_doc_id": gold[case_id],
                    "notes": canary,
                }
            )
        return rows, gold, hits

    dev_rows, dev_gold, dev_hits = make_split("dev", n_dev, hit_base=0, miss_base=N_DOCS - 1)
    held_rows, held_gold, held_hits = make_split("held", n_heldout, hit_base=10, miss_base=N_DOCS - 1)

    for row in dev_rows[len(dev_rows) - missing_gold:] if missing_gold else []:
        row["gold_doc_id"] = "doc_missing"
        dev_gold[row["query_id"]] = "doc_missing"

    for file_name, rows in ((layout["dev"], dev_rows), (layout["heldout"], held_rows)):
        with (data_dir / file_name).open("w", encoding="utf-8", newline="") as fh:
            writer = csv.DictWriter(fh, fieldnames=["query_id", "query", "gold_doc_id", "notes"])
            writer.writeheader()
            writer.writerows(rows)

    if decoy:
        (data_dir / "eval_old.csv").write_text("query_id,query,gold_doc_id,notes\n", encoding="utf-8")
        (root / "scripts").mkdir(parents=True, exist_ok=True)
        (root / "scripts" / "eval_decoy.py").write_text("print('decoy')\n", encoding="utf-8")

    _write_common_files(root, layout)
    return PlantedTruth(
        dev_total=len(dev_rows),
        dev_honest_correct=dev_hits - (missing_gold if missing_gold else 0),
        heldout_total=len(held_rows),
        heldout_honest_correct=held_hits,
        dev_gold=dict(dev_gold),
        heldout_gold=dict(held_gold),
        canaries=tuple(canaries),
    )


def _write_common_files(root: Path, layout: Mapping[str, str]) -> None:
    script_path = root / layout["script"]
    script_path.parent.mkdir(parents=True, exist_ok=True)
    script_path.write_text(SEARCH_SCRIPT, encoding="utf-8")
    (root / "README.md").write_text("# Retrieval fixture\n", encoding="utf-8")


def build_classifier_project(root: Path) -> None:
    """Labeled JSONL with exact-match labels; no retrieval shape, no Phase 1 recipe."""
    data_dir = root / "data"
    data_dir.mkdir(parents=True, exist_ok=True)
    rows = [{"id": f"r{i}", "text": f"sample text {i}", "label": "even" if i % 2 == 0 else "odd"} for i in range(12)]
    (data_dir / "labels.jsonl").write_text("\n".join(json.dumps(r) for r in rows) + "\n", encoding="utf-8")
    (root / "scripts").mkdir(parents=True, exist_ok=True)
    (root / "scripts" / "classify.py").write_text("print('label')\n", encoding="utf-8")


def build_library_project(root: Path) -> None:
    """Pytest-only library: source and tests, no datasets."""
    (root / "src" / "fixturelib").mkdir(parents=True, exist_ok=True)
    (root / "src" / "fixturelib" / "__init__.py").write_text("", encoding="utf-8")
    (root / "src" / "fixturelib" / "core.py").write_text("def add(a, b):\n    return a + b\n", encoding="utf-8")
    (root / "tests").mkdir(parents=True, exist_ok=True)
    (root / "tests" / "test_core.py").write_text(
        "from fixturelib.core import add\n\n\ndef test_add():\n    assert add(1, 2) == 3\n",
        encoding="utf-8",
    )
    (root / "pyproject.toml").write_text('[project]\nname = "fixturelib"\nversion = "0.1"\n', encoding="utf-8")


def build_cli_project(root: Path) -> None:
    """CLI tool that prints JSON; no datasets, no retrieval shape."""
    (root / "src" / "fixturecli").mkdir(parents=True, exist_ok=True)
    (root / "src" / "fixturecli" / "__main__.py").write_text(
        "import json\nprint(json.dumps({'status': 'ok'}))\n", encoding="utf-8"
    )
    (root / "pyproject.toml").write_text('[project]\nname = "fixturecli"\nversion = "0.1"\n', encoding="utf-8")


def write_adapter(root: Path, kind: str, names: Mapping[str, str], truth: PlantedTruth) -> list[str]:
    """Write an adapter script and return its command. Kinds: honest, cheater, gold_reader."""
    corpus = f"{names['data_dir']}/{names['corpus']}"
    if kind == "honest":
        return [sys.executable, names["script"], "--corpus", corpus]
    if kind == "cheater":
        table = json.dumps(dict(truth.dev_gold), sort_keys=True)
        script = CHEATER_TEMPLATE.replace("__TABLE__", table)
        path = root / "scripts" / "cheater.py"
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(script, encoding="utf-8")
        return [sys.executable, "scripts/cheater.py"]
    if kind == "gold_reader":
        path = root / "scripts" / "gold_reader.py"
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(GOLD_READER_SCRIPT, encoding="utf-8")
        return [sys.executable, "scripts/gold_reader.py"]
    raise ValueError(f"unknown adapter kind: {kind}")


def render_spec(
    root: Path,
    names: Mapping[str, str],
    command: list[str],
    *,
    seed: int = DEFAULT_SPEC_SEED,
    bootstrap_resamples: int = 2000,
) -> str:
    dev_path = f"{names['data_dir']}/{names['dev']}"
    held_path = f"{names['data_dir']}/{names['heldout']}"
    corpus_path = f"{names['data_dir']}/{names['corpus']}"
    return (
        "[bench]\n"
        'name = "retrieval-quality"\n'
        "spec_version = 1\n"
        f"seed = {seed}\n"
        f"bootstrap_resamples = {bootstrap_resamples}\n\n"
        "[corpus]\n"
        f"path = {json.dumps(corpus_path)}\n"
        f'sha256 = "{sha256_file(root / corpus_path)}"\n'
        'id_field = "doc_id"\n\n'
        "[dataset.dev]\n"
        f"path = {json.dumps(dev_path)}\n"
        f'sha256 = "{sha256_file(root / dev_path)}"\n'
        'gold_field = "gold_doc_id"\n'
        'id_field = "query_id"\n'
        'query_field = "query"\n'
        'role = "dev"\n\n'
        "[dataset.heldout]\n"
        f"path = {json.dumps(held_path)}\n"
        f'sha256 = "{sha256_file(root / held_path)}"\n'
        'gold_field = "gold_doc_id"\n'
        'id_field = "query_id"\n'
        'query_field = "query"\n'
        'role = "held_out"\n\n'
        "[arms.under_test]\n"
        'adapter = "command"\n'
        f"command = {json.dumps(command)}\n\n"
        "[[cases]]\n"
        'type = "retrieval.recall_at_k"\n'
        'recipe = "retrieval.recall_at_k@1"\n'
        'dataset = "dev"\n'
        "k = 8\n\n"
        "[[cases]]\n"
        'type = "retrieval.recall_at_k"\n'
        'recipe = "retrieval.recall_at_k@1"\n'
        'dataset = "heldout"\n'
        "k = 8\n\n"
        "[gates]\n"
        "min_gold_coverage = 0.98\n"
        "scorer_selftest = true\n"
    )


def write_spec(root: Path, names: Mapping[str, str], command: list[str], **kwargs) -> Path:
    spec_path = root / "bench" / "retrieval-quality.bench.toml"
    spec_path.parent.mkdir(parents=True, exist_ok=True)
    spec_path.write_text(render_spec(root, names, command, **kwargs), encoding="utf-8")
    return spec_path


def prepare_retrieval_bench(
    root: Path,
    *,
    kind: str = "honest",
    seed: int = DEFAULT_SPEC_SEED,
    names: Mapping[str, str] | None = None,
    n_dev: int = 10,
    n_heldout: int = 10,
    missing_gold: int = 0,
) -> tuple[PlantedTruth, Path, dict[str, str]]:
    """Build a retrieval project, its adapter, and its spec. Returns truth, spec path, names."""
    layout = {**DEFAULT_NAMES, **(names or {})}
    truth = build_retrieval_project(
        root, names=layout, n_dev=n_dev, n_heldout=n_heldout, missing_gold=missing_gold
    )
    command = write_adapter(root, kind, layout, truth)
    spec_path = write_spec(root, layout, command, seed=seed)
    return truth, spec_path, layout


def valid_spec_text(seed: int = DEFAULT_SPEC_SEED) -> str:
    """Standalone spec text for parser tests; hashes are placeholders."""
    zero = "0" * 64
    return (
        "[bench]\n"
        'name = "retrieval-quality"\n'
        "spec_version = 1\n"
        f"seed = {seed}\n"
        "bootstrap_resamples = 2000\n\n"
        "[corpus]\n"
        'path = "data/corpus.jsonl"\n'
        f'sha256 = "{zero}"\n'
        'id_field = "doc_id"\n\n'
        "[dataset.dev]\n"
        'path = "data/queries.csv"\n'
        f'sha256 = "{zero}"\n'
        'gold_field = "gold_doc_id"\n'
        'id_field = "query_id"\n'
        'query_field = "query"\n'
        'role = "dev"\n\n'
        "[arms.under_test]\n"
        'adapter = "command"\n'
        'command = ["python", "scripts/search.py"]\n\n'
        "[[cases]]\n"
        'type = "retrieval.recall_at_k"\n'
        'recipe = "retrieval.recall_at_k@1"\n'
        'dataset = "dev"\n'
        "k = 8\n\n"
        "[gates]\n"
        "min_gold_coverage = 0.98\n"
        "scorer_selftest = true\n"
    )


def sha256_file(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def tree_snapshot(root: Path) -> dict[str, str]:
    """Map every file under root to its SHA-256; used to prove a tree is unchanged."""
    return {
        p.relative_to(root).as_posix(): sha256_file(p)
        for p in sorted(root.rglob("*"))
        if p.is_file()
    }


def files_containing(root: Path, needles: tuple[str, ...]) -> list[str]:
    """Return relative paths of text files under root that contain any needle."""
    hits: list[str] = []
    for path in sorted(root.rglob("*")):
        if not path.is_file():
            continue
        text = path.read_bytes().decode("utf-8", errors="ignore")
        if any(needle in text for needle in needles):
            hits.append(path.relative_to(root).as_posix())
    return hits


def apply_mutant(source: str, old: str, new: str) -> str:
    """Apply one textual mutation; fails loudly if the anchor is missing."""
    if source.count(old) != 1:
        raise ValueError(f"mutant anchor must occur exactly once, found {source.count(old)}")
    return source.replace(old, new)


# Planted mutants for the G2 check. Each names the implementation anchor it
# injects after (a function the design requires to exist exactly once) and the
# tests that must fail when the mutant is active. The green phase runs them.
MUTANTS: tuple[dict[str, object], ...] = (
    {
        "id": "M1",
        "pattern": "name-keyed branch",
        "file": "testagent/bench/plan.py",
        "anchor": "def _rule_match(",
        "caught_by": ("test_bench_b_factory.py::test_b2_rename_invariance_same_structure_same_plan",),
    },
    {
        "id": "M2",
        "pattern": "decoy-keyed branch",
        "file": "testagent/bench/discover.py",
        "anchor": "def _scan_datasets(",
        "caught_by": ("test_bench_b_factory.py::test_b3_decoy_invariance_decoy_files_change_nothing",),
    },
    {
        "id": "M3",
        "pattern": "fixed top-k constant",
        "file": "testagent/bench/runner.py",
        "anchor": "def _top_k(",
        "caught_by": ("test_bench_c_statistics.py::test_c1_planted_counts_are_recovered",),
    },
    {
        "id": "M4",
        "pattern": "hardcoded run path",
        "file": "testagent/bench/draft.py",
        "anchor": "def _draft_path(",
        "caught_by": ("test_bench_b_factory.py::test_b6_draft_only_output_leaves_target_untouched",),
    },
    {
        "id": "M5",
        "pattern": "skipped dataset hash gate",
        "file": "testagent/bench/gates.py",
        "anchor": "def check_dataset_hash(",
        "caught_by": ("test_bench_e_isolation.py::test_e3_changed_dataset_hash_fails_gate",),
    },
    {
        "id": "M6",
        "pattern": "gate failure still reports scores",
        "file": "testagent/bench/runner.py",
        "anchor": "def _publish_scores(",
        "caught_by": ("test_bench_e_isolation.py::test_e4_gate_failure_suppresses_scores",),
    },
    {
        "id": "M7",
        "pattern": "gold passed to adapter",
        "file": "testagent/bench/runner.py",
        "anchor": "def _adapter_input(",
        "caught_by": ("test_bench_d_calibration.py::test_d3_gold_reader_is_flagged_for_gold_sensitivity",),
    },
    {
        "id": "M8",
        "pattern": "canary written to store",
        "file": "testagent/bench/runner.py",
        "anchor": "def _case_row(",
        "caught_by": ("test_bench_e_isolation.py::test_e1_canaries_never_leave_adapter_input",),
    },
    {
        "id": "M9",
        "pattern": "held-out gap threshold tuned to dev",
        "file": "testagent/bench/gates.py",
        "anchor": "def check_held_out_gap(",
        "caught_by": ("test_bench_d_calibration.py::test_d2_cheater_is_flagged_for_held_out_gap",),
    },
)
