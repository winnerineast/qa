"""Target-side benchmark spec model (DESIGN.md sections 51 and 52).

Parses ``bench/<name>.bench.toml`` read-only. Fail-closed: unknown keys raise,
missing required keys raise (no defaults are filled in), and every recipe pin is
resolved against the registry at load time. What a spec must contain depends on the
recipes it uses: a recipe that needs a corpus requires ``[corpus]``, and a recipe that
does not need one rejects it.
"""

from __future__ import annotations

import dataclasses
import hashlib
import json
import re
import tomllib
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from testagent.bench.recipes.registry import recipe_info, resolve_recipe

SUPPORTED_SPEC_VERSION = 1
DATASET_ROLES = ("dev", "held_out")
GOLD_SENSITIVITY_MODES = ("strict", "sample", "off")
COMPARE_GATE_MODES = ("none", "soft_hurt", "strict_non_regression")
_SHA256_RE = re.compile(r"^[0-9a-f]{64}$")


class SpecError(ValueError):
    """Raised for a malformed or unknown-key target spec."""


@dataclass(frozen=True)
class CaseSpec:
    case_type: str
    recipe: str
    dataset: str
    k: int | None = None


@dataclass(frozen=True)
class BenchSpec:
    name: str
    spec_version: int
    seed: int
    bootstrap_resamples: int
    corpus: dict[str, Any] = field(default_factory=dict)
    datasets: dict[str, dict[str, Any]] = field(default_factory=dict)
    arms: dict[str, dict[str, Any]] = field(default_factory=dict)
    cases: tuple[CaseSpec, ...] = ()
    gates: dict[str, Any] = field(default_factory=dict)
    compare_gate: dict[str, Any] = field(default_factory=dict)

    def spec_hash(self) -> str:
        """SHA-256 over canonical JSON of truth-defining fields (excludes comparison-time compare_gate policy)."""
        data = dataclasses.asdict(self)
        data.pop("compare_gate", None)
        canonical = json.dumps(data, sort_keys=True, separators=(",", ":"))
        return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def _check_keys(section: str, table: dict[str, Any], allowed: set[str], required: set[str]) -> None:
    unknown = sorted(set(table) - allowed)
    if unknown:
        raise SpecError(f"[{section}] unknown key(s): {', '.join(unknown)}")
    missing = sorted(required - set(table))
    if missing:
        raise SpecError(f"[{section}] missing required key(s): {', '.join(missing)}")


def _int(section: str, key: str, value: Any, minimum: int) -> int:
    if isinstance(value, bool) or not isinstance(value, int) or value < minimum:
        raise SpecError(f"[{section}] {key} must be an integer >= {minimum}")
    return value


def _parse_bench(table: dict[str, Any]) -> dict[str, Any]:
    _check_keys("bench", table, {"name", "spec_version", "seed", "bootstrap_resamples"},
                {"name", "spec_version", "seed", "bootstrap_resamples"})
    if not isinstance(table["name"], str) or not table["name"]:
        raise SpecError("[bench] name must be a non-empty string")
    version = _int("bench", "spec_version", table["spec_version"], 1)
    if version != SUPPORTED_SPEC_VERSION:
        raise SpecError(f"[bench] spec_version {version} is not supported (expected {SUPPORTED_SPEC_VERSION})")
    return {
        "name": table["name"],
        "spec_version": version,
        "seed": _int("bench", "seed", table["seed"], 0),
        "bootstrap_resamples": _int("bench", "bootstrap_resamples", table["bootstrap_resamples"], 1),
    }


def _relative_path(section: str, value: Any) -> str:
    if not isinstance(value, str) or not value or Path(value).is_absolute() or ".." in Path(value).parts:
        raise SpecError(f"[{section}] path must be a relative path inside the target")
    return value


def _sha256(section: str, value: Any) -> str:
    if not isinstance(value, str) or not _SHA256_RE.match(value):
        raise SpecError(f"[{section}] sha256 must be 64 lowercase hex characters")
    return value


def _parse_corpus(table: Any) -> dict[str, Any]:
    if not isinstance(table, dict):
        raise SpecError("[corpus] must be a table")
    _check_keys("corpus", table, {"path", "sha256", "id_field"}, {"path", "sha256", "id_field"})
    if not isinstance(table["id_field"], str) or not table["id_field"]:
        raise SpecError("[corpus] id_field must be a non-empty string")
    return {
        "path": _relative_path("corpus", table["path"]),
        "sha256": _sha256("corpus", table["sha256"]),
        "id_field": table["id_field"],
    }


def _parse_datasets(tables: dict[str, Any]) -> dict[str, dict[str, Any]]:
    if not tables:
        raise SpecError("spec must declare at least one [dataset.<name>]")
    parsed: dict[str, dict[str, Any]] = {}
    for name, table in tables.items():
        section = f"dataset.{name}"
        if not isinstance(table, dict):
            raise SpecError(f"[{section}] must be a table")
        required = {"path", "sha256", "gold_field", "id_field", "query_field", "role"}
        allowed = required | {"group_field"}
        _check_keys(section, table, allowed, required)
        for field_key in ("gold_field", "id_field", "query_field"):
            if not isinstance(table[field_key], str) or not table[field_key]:
                raise SpecError(f"[{section}] {field_key} must be a non-empty string")
        if table["role"] not in DATASET_ROLES:
            raise SpecError(f"[{section}] role must be one of: {', '.join(DATASET_ROLES)}")
        entry: dict[str, Any] = {
            "path": _relative_path(section, table["path"]),
            "sha256": _sha256(section, table["sha256"]),
            "gold_field": table["gold_field"],
            "id_field": table["id_field"],
            "query_field": table["query_field"],
            "role": table["role"],
        }
        if "group_field" in table:
            gf = table["group_field"]
            if not isinstance(gf, str) or not gf:
                raise SpecError(f"[{section}] group_field must be a non-empty string")
            entry["group_field"] = gf
        parsed[name] = entry
    return parsed


def _parse_arms(tables: dict[str, Any]) -> dict[str, dict[str, Any]]:
    if not tables:
        raise SpecError("spec must declare at least one [arms.<name>]")
    parsed: dict[str, dict[str, Any]] = {}
    for name, table in tables.items():
        section = f"arms.{name}"
        if not isinstance(table, dict):
            raise SpecError(f"[{section}] must be a table")
        _check_keys(section, table, {"adapter", "command", "timeout_sec", "env"}, {"adapter", "command"})
        if table["adapter"] != "command":
            raise SpecError(f"[{section}] adapter must be 'command' in Phase 1")
        command = table["command"]
        if not isinstance(command, list) or not command or not all(isinstance(c, str) and c for c in command):
            raise SpecError(f"[{section}] command must be a non-empty list of strings")
        entry: dict[str, Any] = {"adapter": "command", "command": list(command)}
        if "timeout_sec" in table:
            t_val = table["timeout_sec"]
            if isinstance(t_val, bool) or not isinstance(t_val, (int, float)) or t_val <= 0:
                raise SpecError(f"[{section}] timeout_sec must be a positive number")
            entry["timeout_sec"] = float(t_val)
        if "env" in table:
            raw_env = table["env"]
            if not isinstance(raw_env, dict):
                raise SpecError(f"[{section}] env must be a table of string key/value pairs")
            env_map: dict[str, str] = {}
            for k, v in raw_env.items():
                if not isinstance(k, str) or not k or not isinstance(v, str):
                    raise SpecError(f"[{section}] env entries must map non-empty string keys to strings")
                env_map[k] = v
            entry["env"] = env_map
        parsed[name] = entry
    return parsed


def _parse_cases(items: Any, datasets: dict[str, dict[str, Any]]) -> tuple[CaseSpec, ...]:
    if not isinstance(items, list) or not items:
        raise SpecError("spec must declare at least one [[cases]]")
    parsed: list[CaseSpec] = []
    for index, table in enumerate(items):
        section = f"cases[{index}]"
        if not isinstance(table, dict):
            raise SpecError(f"[{section}] must be a table")
        recipe_ref = table.get("recipe")
        if not isinstance(recipe_ref, str):
            raise SpecError(f"[{section}] recipe must be a string such as 'name@1'")
        resolved = resolve_recipe(recipe_ref)  # raises RecipeVersionError on unknown name or major
        info = recipe_info(resolved.name)
        allowed = {"type", "recipe", "dataset"} | set(info.case_parameters)
        _check_keys(section, table, allowed, {"type", "recipe", "dataset"} | set(info.case_parameters))
        if table["type"] != resolved.name:
            raise SpecError(f"[{section}] type '{table['type']}' does not match recipe '{resolved.name}'")
        if table["dataset"] not in datasets:
            raise SpecError(f"[{section}] dataset '{table['dataset']}' is not declared")
        k = _int(section, "k", table["k"], 1) if "k" in table else None
        parsed.append(CaseSpec(case_type=table["type"], recipe=recipe_ref, dataset=table["dataset"], k=k))
    return tuple(parsed)


def _nonneg_float(section: str, key: str, value: Any) -> float:
    if isinstance(value, bool) or not isinstance(value, (int, float)) or float(value) < 0.0:
        raise SpecError(f"[{section}] {key} must be a non-negative number")
    return float(value)


def _parse_gates(table: dict[str, Any], corpus_required: bool, corpus_present: bool) -> dict[str, Any]:
    if "min_gold_coverage" in table and not corpus_present:
        raise SpecError("[gates] min_gold_coverage needs a corpus, and no [corpus] table is declared")
    if corpus_required and "min_gold_coverage" not in table:
        raise SpecError("[gates] missing required key(s): min_gold_coverage")
    allowed = {"scorer_selftest", "gold_sensitivity_mode", "leakage_screen"} | (
        {"min_gold_coverage"} if corpus_present else set()
    )
    _check_keys("gates", table, allowed, {"scorer_selftest"})
    if not isinstance(table["scorer_selftest"], bool):
        raise SpecError("[gates] scorer_selftest must be a boolean")
    mode = table.get("gold_sensitivity_mode", "strict")
    if not isinstance(mode, str) or mode not in GOLD_SENSITIVITY_MODES:
        raise SpecError(f"[gates] gold_sensitivity_mode must be one of: {', '.join(GOLD_SENSITIVITY_MODES)}")
    parsed: dict[str, Any] = {
        "scorer_selftest": table["scorer_selftest"],
        "gold_sensitivity_mode": mode,
    }
    if "leakage_screen" in table:
        if not isinstance(table["leakage_screen"], bool):
            raise SpecError("[gates] leakage_screen must be a boolean")
        parsed["leakage_screen"] = table["leakage_screen"]
    if "min_gold_coverage" in table:
        coverage = table["min_gold_coverage"]
        if isinstance(coverage, bool) or not isinstance(coverage, (int, float)) or not 0 < coverage <= 1:
            raise SpecError("[gates] min_gold_coverage must be a number in (0, 1]")
        parsed["min_gold_coverage"] = float(coverage)
    return parsed


def _parse_compare_gate(table: Any) -> dict[str, Any]:
    if not isinstance(table, dict):
        raise SpecError("[compare_gate] must be a table")
    allowed = {
        "mode",
        "noise_floor",
        "control_groups",
        "token_budget_base",
        "token_budget_slope",
        "latency_p95_budget_base_ms",
        "latency_p95_budget_slope_ms",
    }
    _check_keys("compare_gate", table, allowed, set())
    parsed: dict[str, Any] = {}
    mode = table.get("mode", "none")
    if not isinstance(mode, str) or mode not in COMPARE_GATE_MODES:
        raise SpecError(f"[compare_gate] mode must be one of: {', '.join(COMPARE_GATE_MODES)}")
    parsed["mode"] = mode
    parsed["noise_floor"] = _nonneg_float("compare_gate", "noise_floor", table.get("noise_floor", 0.0))
    raw_groups = table.get("control_groups", [])
    if not isinstance(raw_groups, list) or not all(isinstance(g, str) and g.strip() for g in raw_groups):
        raise SpecError("[compare_gate] control_groups must be a list of non-empty strings")
    parsed["control_groups"] = list(dict.fromkeys(g.strip() for g in raw_groups))
    for num_key in (
        "token_budget_base",
        "token_budget_slope",
        "latency_p95_budget_base_ms",
        "latency_p95_budget_slope_ms",
    ):
        if num_key in table:
            parsed[num_key] = _nonneg_float("compare_gate", num_key, table[num_key])
    return parsed


def parse_spec(text: str) -> BenchSpec:
    """Parse and validate spec text. Raises SpecError or RecipeVersionError."""
    try:
        raw = tomllib.loads(text)
    except tomllib.TOMLDecodeError as exc:
        raise SpecError(f"invalid TOML: {exc}") from exc
    _check_keys("root", raw, {"bench", "corpus", "dataset", "arms", "cases", "gates", "compare_gate"},
                {"bench", "dataset", "arms", "cases", "gates"})
    datasets = _parse_datasets(raw["dataset"])
    cases = _parse_cases(raw["cases"], datasets)
    recipe_infos = [recipe_info(resolve_recipe(c.recipe).name) for c in cases]
    corpus_required = any(info.requires_corpus for info in recipe_infos)
    corpus_allowed = corpus_required or any(info.allows_corpus for info in recipe_infos)
    corpus_present = "corpus" in raw
    if corpus_required and not corpus_present:
        raise SpecError("[corpus] is required by the recipes this spec uses")
    if corpus_present and not corpus_allowed:
        raise SpecError("[corpus] is not used: no case's recipe needs a corpus")
    return BenchSpec(
        **_parse_bench(raw["bench"]),
        corpus=_parse_corpus(raw["corpus"]) if corpus_present else {},
        datasets=datasets,
        arms=_parse_arms(raw["arms"]),
        cases=cases,
        gates=_parse_gates(raw["gates"], corpus_required, corpus_present),
        compare_gate=_parse_compare_gate(raw["compare_gate"]) if "compare_gate" in raw else {},
    )


def resolve_spec_path(repo: Path, explicit: str | None = None) -> Path:
    """Resolve an explicit spec path or auto-discover a unique ``bench/*.bench.toml``."""
    if explicit:
        spec = Path(explicit)
        spec = spec if spec.is_absolute() else (repo / spec)
        if not spec.is_file():
            raise SpecError(f"spec not found: {spec}")
        return spec
    candidates = sorted((repo / "bench").glob("*.bench.toml"))
    if len(candidates) == 1:
        return candidates[0]
    if not candidates:
        raise SpecError("no spec given and bench/ holds no *.bench.toml file; pass spec explicitly")
    names = ", ".join(c.name for c in candidates)
    raise SpecError(f"several specs found in bench/ ({names}); choose one explicitly")


def load_spec(path: Path) -> BenchSpec:
    """Read and validate a target spec file. Read-only."""
    return parse_spec(path.read_text(encoding="utf-8"))
