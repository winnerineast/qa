"""Recipe registry: resolves ``name@major`` pins and exposes each recipe's contract.

The registry is the only module the planner, runner, spec parser, and draft writer
import from the recipes package (DESIGN.md section 51, D-2). Adding a recipe means
registering its module here, not changing those components.
"""

from __future__ import annotations

from dataclasses import dataclass
from types import ModuleType
from typing import Any

from testagent.bench.recipes import classification, qa_grounded, retrieval


@dataclass(frozen=True)
class RecipeInfo:
    name: str
    major: int
    defaults: dict[str, object]
    requires_corpus: bool
    allows_corpus: bool
    case_parameters: tuple[str, ...]
    response_field: str
    scorer: Any
    planning_rules: tuple[Any, ...]
    min_n: int
    max_held_out_gap: float
    selftest: Any
    extract_output: Any | None = None


_MODULES: tuple[ModuleType, ...] = (retrieval, classification, qa_grounded)
_REGISTERED: dict[str, tuple[int, ...]] = {m.RECIPE_NAME: (m.RECIPE_MAJOR,) for m in _MODULES}
_BY_NAME: dict[str, ModuleType] = {m.RECIPE_NAME: m for m in _MODULES}


class RecipeVersionError(ValueError):
    """Raised when a spec pins a recipe that is unknown or at an unregistered major."""


@dataclass(frozen=True)
class RecipeRef:
    name: str
    major: int

    def __str__(self) -> str:
        return f"{self.name}@{self.major}"


def resolve_recipe(ref: str) -> RecipeRef:
    """Resolve ``name@major``. Raises RecipeVersionError with the available majors."""
    name, sep, major_text = ref.partition("@")
    if not sep or not major_text.isdigit():
        raise RecipeVersionError(f"recipe pin must look like 'name@major', got {ref!r}")
    major = int(major_text)
    if name not in _REGISTERED:
        raise RecipeVersionError(f"unknown recipe {name!r} in pin {ref!r}")
    available = _REGISTERED[name]
    if major not in available:
        listed = ", ".join(f"@{m}" for m in available)
        raise RecipeVersionError(f"recipe {name!r} has no major version {major} (registered: {listed})")
    return RecipeRef(name=name, major=major)


def recipe_info(name: str) -> RecipeInfo:
    """The contract a recipe declares: corpus need, case parameters, response field, scorer, rules."""
    if name not in _BY_NAME:
        raise RecipeVersionError(f"unknown recipe {name!r}")
    m = _BY_NAME[name]
    return RecipeInfo(
        name=m.RECIPE_NAME,
        major=m.RECIPE_MAJOR,
        defaults=dict(m.DEFAULTS),
        requires_corpus=bool(m.REQUIRES_CORPUS),
        allows_corpus=bool(getattr(m, "ALLOWS_CORPUS", m.REQUIRES_CORPUS)),
        case_parameters=tuple(m.CASE_PARAMETERS),
        response_field=str(m.RESPONSE_FIELD),
        scorer=m.SCORER,
        planning_rules=tuple(m.PLANNING_RULES),
        min_n=int(m.MIN_N),
        max_held_out_gap=float(m.MAX_HELD_OUT_GAP),
        selftest=getattr(m, "SELFTEST", None),
        extract_output=getattr(m, "EXTRACT_OUTPUT", None),
    )


def latest_recipe_pin(name: str) -> str:
    """Return the newest registered pin ``name@major`` for drafting."""
    if name not in _REGISTERED:
        raise RecipeVersionError(f"unknown recipe {name!r}")
    return f"{name}@{max(_REGISTERED[name])}"


def planning_rules() -> tuple[Any, ...]:
    """Structural pattern rules declared by every registered recipe."""
    rules: list[Any] = []
    for m in _MODULES:
        rules.extend(m.PLANNING_RULES)
    return tuple(rules)
