"""Group G: hardcoding guards on the factory source (DESIGN.md section 50)."""

from __future__ import annotations

import re
from pathlib import Path


from _harness import MUTANTS, apply_mutant

REPO = Path(__file__).resolve().parents[2]
BENCH_SRC = REPO / "testagent" / "bench"
TESTS_DIR = Path(__file__).resolve().parent

REQUIRED_MODULES = (
    "__init__.py",
    "spec.py",
    "discover.py",
    "plan.py",
    "draft.py",
    "stats.py",
    "gates.py",
    "runner.py",
    "report.py",
    "recipes/registry.py",
)

# Names of real projects and datasets that must never appear in factory source.
DENYLIST = re.compile(r"\b(ontology|odco|wp-qa|wp-ev3|kg_versions|gemma4)\b", re.IGNORECASE)


def test_g1_module_inventory_matches_design_section_51():
    missing = [m for m in REQUIRED_MODULES if not (BENCH_SRC / m).is_file()]
    assert missing == [], f"factory modules missing: {missing}"
    assert (REPO / "testagent" / "commands" / "bench.py").is_file()


def test_g1_no_target_project_names_in_factory_source():
    offenders = []
    for path in sorted(BENCH_SRC.rglob("*.py")):
        for lineno, line in enumerate(path.read_text(encoding="utf-8").splitlines(), start=1):
            if DENYLIST.search(line):
                offenders.append(f"{path.relative_to(REPO).as_posix()}:{lineno}")
    assert offenders == []


def test_g2_mutant_catalog_anchors_exist_exactly_once():
    """Each planted mutant must be applicable to the real source. The green phase
    runs every mutant and requires the named tests to fail."""
    for mutant in MUTANTS:
        target = REPO / str(mutant["file"])
        assert target.is_file(), f"{mutant['id']}: mutated file missing: {mutant['file']}"
        source = target.read_text(encoding="utf-8")
        apply_mutant(source, str(mutant["anchor"]), str(mutant["anchor"]) + "  # MUTANT")


def test_g2_mutant_catalog_names_real_tests():
    for mutant in MUTANTS:
        for reference in mutant["caught_by"]:
            file_name, test_name = reference.split("::")
            test_file = TESTS_DIR / file_name
            assert test_file.is_file(), f"{mutant['id']}: missing test file {file_name}"
            assert f"def {test_name}(" in test_file.read_text(encoding="utf-8"), (
                f"{mutant['id']}: missing test function {test_name}"
            )


def test_g2_catalog_covers_every_planned_pattern():
    patterns = {str(m["pattern"]) for m in MUTANTS}
    assert len(MUTANTS) >= 9
    assert any("top-k" in p for p in patterns)
    assert any("gold" in p for p in patterns)
    assert any("gate" in p for p in patterns)
    assert any("canary" in p for p in patterns)


def test_g3_planner_reads_rules_only_through_the_registry():
    """D-2: rule tables live in recipes. The planner may reach them only through the registry."""
    source = (BENCH_SRC / "plan.py").read_text(encoding="utf-8")
    assert "testagent.bench.recipes.registry" in source
    assert "testagent.bench.recipes.retrieval" not in source
    assert "testagent.bench.recipes." not in source.replace("testagent.bench.recipes.registry", "")


def test_g3_discovery_imports_no_recipe_modules():
    source = (BENCH_SRC / "discover.py").read_text(encoding="utf-8")
    assert "testagent.bench.recipes" not in source


def test_g_helper_apply_mutant_rejects_missing_anchor():
    try:
        apply_mutant("def other():\n    pass\n", "def plan_benchmarks(", "x")
    except ValueError:
        return
    raise AssertionError("apply_mutant must fail loudly when the anchor is missing")
