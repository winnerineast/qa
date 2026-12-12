"""Read-only project discovery (DESIGN.md section 51, D-3). Structural signals only.

Discovery reads file layout, row counts, value shapes, and bounded samples. It
never matches project or dataset names, and it never returns cell contents.
Column kinds are inferred from shape only:

- ``id``: every value is a single token and all values are distinct.
- ``text``: free text, on average at least ``TEXT_MIN_MEAN_TOKENS`` tokens.
- ``reference``: every value appears in another file's ``id`` column, and the
  two columns are not identical key sets (identical sets are duplicates, not
  foreign keys).
- ``other``: everything else.

Samples are bounded by ``SAMPLE_ROWS``. Full-file passes are used only for
distinctness and for membership of single-token columns in other files.
"""

from __future__ import annotations

import csv
import hashlib
import json
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Iterator

SAMPLE_ROWS = 50
TEXT_MIN_MEAN_TOKENS = 2

KIND_ID = "id"
KIND_TEXT = "text"
KIND_REFERENCE = "reference"
KIND_CATEGORICAL = "categorical"
KIND_OTHER = "other"

# A single-token column with at most this many distinct values, and at most half the rows,
# is a categorical label candidate. Structural typing only; not a benchmark threshold.
CATEGORICAL_MAX_CLASSES = 20

SKIP_DIRS = frozenset(
    {
        ".git",
        ".venv",
        "venv",
        "__pycache__",
        "node_modules",
        "bench",  # benchmark specs are not project data
        ".hallmark",
        ".pytest_cache",
        "dist",
        "build",
    }
)
DATA_FORMATS = {".csv": "csv", ".jsonl": "jsonl"}


@dataclass(frozen=True)
class ColumnInfo:
    name: str
    kind: str
    reference: tuple[str, str] | None = None  # (target file, target column) when kind is reference


@dataclass(frozen=True)
class DatasetInfo:
    path: str  # relative, POSIX separators
    fmt: str
    columns: tuple[ColumnInfo, ...]
    row_count: int
    sha256: str


@dataclass(frozen=True)
class ProjectProfile:
    datasets: tuple[DatasetInfo, ...] = ()
    test_runners: tuple[str, ...] = ()
    entrypoint_count: int = 0
    skipped: tuple[str, ...] = ()  # data files that could not be read, with the reason

    def dataset(self, path: str) -> DatasetInfo | None:
        for info in self.datasets:
            if info.path == path:
                return info
        return None

    def signature(self) -> tuple[Any, ...]:
        """Structure-only signature. Excludes every name, so renaming keeps it equal."""
        per_dataset = tuple(
            sorted((d.fmt, d.row_count, tuple(sorted(c.kind for c in d.columns))) for d in self.datasets)
        )
        return (per_dataset, tuple(sorted(self.test_runners)), self.entrypoint_count)


@dataclass
class _FileScan:
    rel: str
    path: Path
    fmt: str
    columns: list[str]
    row_count: int
    sample: list[dict[str, str]]
    sha256: str
    value_sets: dict[str, set[str]]  # full value sets for single-token columns
    distinct_full: dict[str, bool]  # True when a full value set has no repeats and no blanks


def _iter_files(root: Path) -> list[Path]:
    found: list[Path] = []
    for path in sorted(root.rglob("*")):
        if not path.is_file():
            continue
        parts = path.relative_to(root).parts
        if any(part in SKIP_DIRS for part in parts[:-1]):
            continue
        found.append(path)
    return found


def _csv_header(path: Path) -> list[str]:
    with path.open(encoding="utf-8", newline="") as fh:
        return next(csv.reader(fh), [])


def _records(path: Path, fmt: str) -> Iterator[dict[str, str]]:
    if fmt == "csv":
        with path.open(encoding="utf-8", newline="") as fh:
            for row in csv.DictReader(fh):
                yield {k: ("" if v is None else v) for k, v in row.items() if k is not None}
        return
    with path.open(encoding="utf-8") as fh:
        for lineno, line in enumerate(fh, start=1):
            if not line.strip():
                continue
            try:
                obj = json.loads(line)
            except json.JSONDecodeError as exc:
                raise ValueError(f"{path.name}: line {lineno} is not valid JSON") from exc
            if not isinstance(obj, dict):
                raise ValueError(f"{path.name}: each JSONL line must be an object")
            yield {k: ("" if v is None else str(v)) for k, v in obj.items()}


def _single_token_sample_columns(scan: _FileScan) -> list[str]:
    if not scan.sample:
        return []
    names: list[str] = []
    for column in scan.columns:
        values = [row.get(column, "") for row in scan.sample]
        if all(v and len(v.split()) == 1 for v in values):
            names.append(column)
    return names


def _scan_file(path: Path, rel: str, fmt: str) -> _FileScan:
    columns = _csv_header(path) if fmt == "csv" else []
    sample: list[dict[str, str]] = []
    row_count = 0
    for record in _records(path, fmt):
        row_count += 1
        if fmt == "jsonl":
            for key in record:
                if key not in columns:
                    columns.append(key)
        if len(sample) < SAMPLE_ROWS:
            sample.append(record)
    scan = _FileScan(
        rel=rel,
        path=path,
        fmt=fmt,
        columns=columns,
        row_count=row_count,
        sample=sample,
        sha256=hashlib.sha256(path.read_bytes()).hexdigest(),
        value_sets={},
        distinct_full={},
    )
    single = _single_token_sample_columns(scan)
    if single:
        sets: dict[str, set[str]] = {c: set() for c in single}
        blanks: dict[str, bool] = {c: False for c in single}
        for record in _records(path, fmt):
            for c in single:
                value = record.get(c, "")
                if value == "":
                    blanks[c] = True
                sets[c].add(value)
        for c in single:
            scan.value_sets[c] = sets[c]
            scan.distinct_full[c] = (not blanks[c]) and len(sets[c]) == row_count
    return scan


def _scan_datasets(root: Path) -> tuple[list[_FileScan], list[str]]:
    """Scan every data file. An unreadable file is recorded with its reason, never silently dropped."""
    scans: list[_FileScan] = []
    skipped: list[str] = []
    for path in _iter_files(root):
        fmt = DATA_FORMATS.get(path.suffix.lower())
        if fmt is None:
            continue
        rel = path.relative_to(root).as_posix()
        try:
            scans.append(_scan_file(path, rel, fmt))
        except (ValueError, OSError) as exc:
            skipped.append(f"{rel}: {exc}")
    return scans, skipped


def _text_like(values: list[str]) -> bool:
    nonempty = [v for v in values if v]
    if not nonempty:
        return False
    return sum(len(v.split()) for v in nonempty) / len(nonempty) >= TEXT_MIN_MEAN_TOKENS


def _find_reference(scan: _FileScan, column: str, scans: list[_FileScan]) -> tuple[str, str] | None:
    sample_values = {row.get(column, "") for row in scan.sample}
    if not sample_values or "" in sample_values:
        return None
    own = scan.value_sets.get(column)
    matches: list[tuple[bool, str, str]] = []
    for other in scans:
        if other.rel == scan.rel:
            continue
        for target_column, is_distinct in other.distinct_full.items():
            if not is_distinct:
                continue
            target_set = other.value_sets[target_column]
            if not sample_values <= target_set:
                continue
            if own is not None and own == target_set:
                continue  # identical key sets are duplicates, not references
            has_text = any(_text_like(list(r.get(c, "") for r in other.sample)) for c in other.columns)
            matches.append((not has_text, other.rel, target_column))
    if not matches:
        return None
    matches.sort()  # prefer targets that carry text, then a stable order
    _, rel, target_column = matches[0]
    return rel, target_column


def _is_categorical(scan: _FileScan, column: str) -> bool:
    values = scan.value_sets.get(column)
    if values is None or "" in values or scan.distinct_full.get(column):
        return False
    return 2 <= len(values) <= min(CATEGORICAL_MAX_CLASSES, scan.row_count // 2)


def _column_kind(scan: _FileScan, column: str, reference: tuple[str, str] | None) -> str:
    if reference is not None:
        return KIND_REFERENCE
    if scan.distinct_full.get(column):
        return KIND_ID
    if _is_categorical(scan, column):
        return KIND_CATEGORICAL
    if _text_like([row.get(column, "") for row in scan.sample]):
        return KIND_TEXT
    return KIND_OTHER


def _has_entrypoint(path: Path) -> bool:
    if path.suffix != ".py":
        return False
    return '__name__ == "__main__"' in path.read_text(encoding="utf-8", errors="replace")


def _test_runners(root: Path) -> tuple[str, ...]:
    runners: set[str] = set()
    for path in _iter_files(root):
        if path.name.startswith("test_") and path.suffix == ".py":
            runners.add("pytest")
        if path.name == "pyproject.toml" and "pytest" in path.read_text(encoding="utf-8", errors="replace"):
            runners.add("pytest")
    return tuple(sorted(runners))


def discover_project(root: Path) -> ProjectProfile:
    """Scan a project read-only and return its structural profile."""
    scans, skipped = _scan_datasets(root)
    datasets: list[DatasetInfo] = []
    for scan in sorted(scans, key=lambda s: s.rel):
        columns: list[ColumnInfo] = []
        for column in scan.columns:
            reference = _find_reference(scan, column, scans) if column in scan.value_sets else None
            kind = _column_kind(scan, column, reference)
            columns.append(ColumnInfo(name=column, kind=kind, reference=reference))
        datasets.append(
            DatasetInfo(
                path=scan.rel,
                fmt=scan.fmt,
                columns=tuple(columns),
                row_count=scan.row_count,
                sha256=scan.sha256,
            )
        )
    entrypoints = sum(1 for p in _iter_files(root) if _has_entrypoint(p))
    return ProjectProfile(
        datasets=tuple(datasets),
        test_runners=_test_runners(root),
        entrypoint_count=entrypoints,
        skipped=tuple(skipped),
    )
