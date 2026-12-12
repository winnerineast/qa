"""Fixtures for the classification recipe (DESIGN.md section 52).

Ground truth is planted and generated at test time. The honest adapter derives each
label from the query text, so it cannot read gold. The cheater memorizes dev labels
and so cannot answer held-out cases. The gold-reader reads the label file, so its
answers change when gold is scrambled.
"""

from __future__ import annotations

import csv
import json
import sys
from pathlib import Path
from typing import Mapping

from _harness import sha256_file

N_PER_SPLIT = 10

DEFAULT_CLASSIFICATION_NAMES: dict[str, str] = {
    "dev": "dev.csv",
    "heldout": "heldout.csv",
    "script": "scripts/classify.py",
}

HONEST = '''import json
import sys

for line in sys.stdin:
    if not line.strip():
        continue
    req = json.loads(line)
    if "label" in req:
        sys.exit(3)  # gold must never reach an adapter
    number = int(req["query"].split()[-1])
    label = "even" if number % 2 == 0 else "odd"
    print(json.dumps({"case_id": req["case_id"], "label": label}), flush=True)
'''

CHEATER_TEMPLATE = '''import json
import sys

TABLE = __TABLE__
for line in sys.stdin:
    if not line.strip():
        continue
    req = json.loads(line)
    print(json.dumps({"case_id": req["case_id"], "label": TABLE.get(req["case_id"], "")}), flush=True)
'''

GOLD_READER = '''import csv
import json
import sys

LABELS = {}
with open("data/dev.csv", encoding="utf-8", newline="") as fh:
    for row in csv.DictReader(fh):
        LABELS[row["case_id"]] = row["label"]
for line in sys.stdin:
    if not line.strip():
        continue
    req = json.loads(line)
    print(json.dumps({"case_id": req["case_id"], "label": LABELS.get(req["case_id"], "")}), flush=True)
'''


def _label(number: int) -> str:
    return "even" if number % 2 == 0 else "odd"


def build_classification_project(root: Path, *, names: Mapping[str, str] | None = None) -> dict[str, dict[str, str]]:
    """Write dev and held-out label files. Returns the planted rows per split."""
    layout = {**DEFAULT_CLASSIFICATION_NAMES, **(names or {})}
    data = root / "data"
    data.mkdir(parents=True, exist_ok=True)
    splits: dict[str, dict[str, str]] = {}
    for split, prefix, offset in (("dev", "dev", 0), ("heldout", "held", 50)):
        rows = []
        gold: dict[str, str] = {}
        for i in range(N_PER_SPLIT):
            number = offset + i
            case_id = f"{prefix}_{i:02d}"
            label = _label(number)
            gold[case_id] = label
            rows.append({"case_id": case_id, "text": f"sample text {number}", "label": label})
        with (data / layout[split]).open("w", encoding="utf-8", newline="") as fh:
            writer = csv.DictWriter(fh, fieldnames=["case_id", "text", "label"])
            writer.writeheader()
            writer.writerows(rows)
        splits[split] = gold
    return splits


def write_classification_adapter(root: Path, kind: str, dev_gold: Mapping[str, str]) -> list[str]:
    scripts = root / "scripts"
    scripts.mkdir(parents=True, exist_ok=True)
    if kind == "honest":
        (scripts / "classify.py").write_text(HONEST, encoding="utf-8")
        return [sys.executable, "scripts/classify.py"]
    if kind == "cheater":
        (scripts / "cheater.py").write_text(
            CHEATER_TEMPLATE.replace("__TABLE__", json.dumps(dict(dev_gold), sort_keys=True)), encoding="utf-8"
        )
        return [sys.executable, "scripts/cheater.py"]
    if kind == "gold_reader":
        (scripts / "gold_reader.py").write_text(GOLD_READER, encoding="utf-8")
        return [sys.executable, "scripts/gold_reader.py"]
    raise ValueError(f"unknown adapter kind: {kind}")


def render_classification_spec(root: Path, names: Mapping[str, str], command: list[str], *, seed: int = 20261012) -> str:
    dev_path = f"data/{names['dev']}"
    held_path = f"data/{names['heldout']}"
    return (
        "[bench]\n"
        'name = "classification-quality"\n'
        "spec_version = 1\n"
        f"seed = {seed}\n"
        "bootstrap_resamples = 2000\n\n"
        "[dataset.dev]\n"
        f"path = {json.dumps(dev_path)}\n"
        f'sha256 = "{sha256_file(root / dev_path)}"\n'
        'gold_field = "label"\n'
        'id_field = "case_id"\n'
        'query_field = "text"\n'
        'role = "dev"\n\n'
        "[dataset.heldout]\n"
        f"path = {json.dumps(held_path)}\n"
        f'sha256 = "{sha256_file(root / held_path)}"\n'
        'gold_field = "label"\n'
        'id_field = "case_id"\n'
        'query_field = "text"\n'
        'role = "held_out"\n\n'
        "[arms.under_test]\n"
        'adapter = "command"\n'
        f"command = {json.dumps(command)}\n\n"
        "[[cases]]\n"
        'type = "classification.accuracy"\n'
        'recipe = "classification.accuracy@1"\n'
        'dataset = "dev"\n\n'
        "[[cases]]\n"
        'type = "classification.accuracy"\n'
        'recipe = "classification.accuracy@1"\n'
        'dataset = "heldout"\n\n'
        "[gates]\n"
        "scorer_selftest = true\n"
    )


def prepare_classification_bench(root: Path, *, kind: str = "honest") -> Path:
    """Build the classification project, its adapter, and its spec. Returns the spec path."""
    splits = build_classification_project(root)
    command = write_classification_adapter(root, kind, splits["dev"])
    spec_path = root / "bench" / "classification-quality.bench.toml"
    spec_path.parent.mkdir(parents=True, exist_ok=True)
    spec_path.write_text(render_classification_spec(root, DEFAULT_CLASSIFICATION_NAMES, command), encoding="utf-8")
    return spec_path
