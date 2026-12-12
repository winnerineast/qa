"""Offline tests for v1.4-A benchmark gates, Directional Regret, leakage screen, and target memory bridge."""

from __future__ import annotations

import hashlib
import json
from pathlib import Path

import pytest

from testagent.bench.compare import CompareGateConfig, compare_result_documents
from testagent.bench.gates import GATE_LEAKAGE_SCREEN, run_preflight
from testagent.bench.spec import load_spec, parse_spec
from testagent.cli import main
from testagent.feedback import McpServer, build_comprehension_brief
from testagent.paths import get_target_dir
from testagent.store import FindingsStore


def _sha(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def _base_spec_toml(
    ds_sha: str,
    *,
    arm_script: str = "scripts/clean_arm.py",
    extra_gates: str = "",
    compare_gate_block: str = "",
) -> str:
    return (
        '[bench]\nname = "v14_bench"\nspec_version = 1\nseed = 7\nbootstrap_resamples = 200\n\n'
        '[dataset.qa]\npath = "data/qa.jsonl"\nsha256 = "' + ds_sha + '"\n'
        'gold_field = "gold"\nid_field = "case_id"\nquery_field = "query"\nrole = "dev"\n'
        'group_field = "group"\n\n'
        '[arms.baseline]\nadapter = "command"\ncommand = ["python", "' + arm_script + '"]\n\n'
        '[[cases]]\ntype = "classification.accuracy"\nrecipe = "classification.accuracy@1"\ndataset = "qa"\n\n'
        '[gates]\nscorer_selftest = true\n' + extra_gates + "\n" + compare_gate_block
    )


def _doc(
    rows_spec: list[tuple[str, str, bool, float | None, float | None]],
    *,
    arm: str = "baseline",
    dataset: str = "qa",
    spec_hash: str = "a" * 64,
) -> dict:
    case_rows = []
    for cid, grp, ok, p_tok, c_tok in rows_spec:
        row: dict = {"dataset": dataset, "arm": arm, "case_id": cid, "group": grp, "correct": ok}
        if p_tok is not None and c_tok is not None:
            row["prompt_tokens"] = p_tok
            row["completion_tokens"] = c_tok
        case_rows.append(row)

    has_tok = any("prompt_tokens" in r for r in case_rows)
    p_mean = sum(r["prompt_tokens"] for r in case_rows) / len(case_rows) if has_tok else None
    c_mean = sum(r["completion_tokens"] for r in case_rows) / len(case_rows) if has_tok else None
    return {
        "spec_hash": spec_hash,
        "scores_reported": True,
        "stats_config": {"seed": 7, "bootstrap_resamples": 100},
        "case_rows": case_rows,
        "report": {
            "metrics": {
                dataset: {
                    arm: {
                        "latency_p50_ms": 10.0,
                        "latency_p95_ms": 20.0,
                        "prompt_tokens": p_mean,
                        "completion_tokens": c_mean,
                        "avg_tool_rounds": 1.0,
                        "tool_recovery_rate": 1.0,
                        "cache_hit_rate": 0.0,
                    }
                }
            }
        },
    }


def test_compare_gate_excluded_from_spec_hash_and_leakage_screen_catches_hardcoding(tmp_path: Path) -> None:
    repo = tmp_path / "leak_repo"
    (repo / "data").mkdir(parents=True)
    (repo / "scripts").mkdir(parents=True)
    ds_path = repo / "data" / "qa.jsonl"
    ds_path.write_text(
        json.dumps({"case_id": "case_leak_9001", "query": "q1", "gold": "yes", "group": "g1"}) + "\n",
        encoding="utf-8",
    )
    ds_sha = _sha(ds_path)

    clean_script = repo / "scripts" / "clean_arm.py"
    clean_script.write_text("import sys\nfor line in sys.stdin:\n    pass\n", encoding="utf-8")

    spec_no_cg = parse_spec(_base_spec_toml(ds_sha, arm_script="scripts/clean_arm.py"))
    spec_with_cg = parse_spec(
        _base_spec_toml(
            ds_sha,
            arm_script="scripts/clean_arm.py",
            compare_gate_block='[compare_gate]\nmode = "soft_hurt"\nnoise_floor = 0.05\ncontrol_groups = ["g1"]\n',
        )
    )
    assert spec_no_cg.spec_hash() == spec_with_cg.spec_hash()

    corpus_path = repo / "data" / "corpus.jsonl"
    corpus_path.write_text(json.dumps({"doc_id": "d1", "text": "hello world"}) + "\n", encoding="utf-8")
    corpus_sha = _sha(corpus_path)
    spec_retrieval_toml = (
        '[bench]\nname = "ret_bench"\nspec_version = 1\nseed = 7\nbootstrap_resamples = 200\n\n'
        '[corpus]\npath = "data/corpus.jsonl"\nsha256 = "' + corpus_sha + '"\nid_field = "doc_id"\n\n'
        '[dataset.qa]\npath = "data/qa.jsonl"\nsha256 = "' + ds_sha + '"\n'
        'gold_field = "gold"\nid_field = "case_id"\nquery_field = "query"\nrole = "dev"\n\n'
        '[arms.baseline]\nadapter = "command"\ncommand = ["python", "scripts/honest_ret.py"]\n\n'
        '[[cases]]\ntype = "retrieval.recall_at_k"\nrecipe = "retrieval.recall_at_k@1"\ndataset = "qa"\nk = 1\n\n'
        '[gates]\nscorer_selftest = true\nmin_gold_coverage = 0.5\nleakage_screen = true\n'
    )
    honest_ret = repo / "scripts" / "honest_ret.py"
    honest_ret.write_text("CORPUS = 'data/corpus.jsonl'\nprint(CORPUS)\n", encoding="utf-8")
    outcomes_ret = {o.name: o for o in run_preflight(parse_spec(spec_retrieval_toml), repo)}
    assert outcomes_ret[GATE_LEAKAGE_SCREEN].passed is True
    assert "scanned=1" in outcomes_ret[GATE_LEAKAGE_SCREEN].detail

    pkg_dir = repo / "cheatpkg"
    pkg_dir.mkdir()
    (pkg_dir / "__init__.py").write_text("", encoding="utf-8")
    (pkg_dir / "cheater_mod.py").write_text('ANSWERS = {"case_leak_9001": "yes"}\n', encoding="utf-8")
    spec_mod_toml = (
        _base_spec_toml(ds_sha, extra_gates="leakage_screen = true\n")
        .replace('["python", "scripts/clean_arm.py"]', '["python", "-m", "cheatpkg.cheater_mod"]')
    )
    outcomes_mod = {o.name: o for o in run_preflight(parse_spec(spec_mod_toml), repo)}
    assert outcomes_mod[GATE_LEAKAGE_SCREEN].passed is False
    assert "cheatpkg/cheater_mod.py" in outcomes_mod[GATE_LEAKAGE_SCREEN].detail

    spec_leak_clean = parse_spec(
        _base_spec_toml(ds_sha, arm_script="scripts/clean_arm.py", extra_gates="leakage_screen = true\n")
    )
    outcomes_ok = {o.name: o for o in run_preflight(spec_leak_clean, repo)}
    assert outcomes_ok[GATE_LEAKAGE_SCREEN].passed is True

    cheater = repo / "scripts" / "cheater_arm.py"
    cheater.write_text('ANSWERS = {"case_leak_9001": "yes"}\n', encoding="utf-8")
    spec_file = repo / "bench.toml"
    spec_file.write_text(
        _base_spec_toml(ds_sha, arm_script="scripts/cheater_arm.py", extra_gates="leakage_screen = true\n"),
        encoding="utf-8",
    )
    outcomes_bad = {o.name: o for o in run_preflight(load_spec(spec_file), repo)}
    assert outcomes_bad[GATE_LEAKAGE_SCREEN].passed is False
    assert "case_leak_9001" in outcomes_bad[GATE_LEAKAGE_SCREEN].detail


def test_directional_regret_soft_hurt_noise_cost_and_explicit_control_groups() -> None:
    base = _doc(
        [
            ("c1", "grp_main", True, 100.0, 20.0),
            ("c2", "grp_main", False, 100.0, 20.0),
            ("c3", "grp_main", False, 100.0, 20.0),
            ("c4", "grp_main", False, 100.0, 20.0),
            ("c5", "grp_main", False, 100.0, 20.0),
            ("c6", "grp_ctrl", True, 100.0, 20.0),
        ]
    )
    cand_promote = _doc(
        [
            ("c1", "grp_main", False, 110.0, 25.0),
            ("c2", "grp_main", False, 110.0, 25.0),
            ("c3", "grp_main", True, 110.0, 25.0),
            ("c4", "grp_main", True, 110.0, 25.0),
            ("c5", "grp_main", True, 110.0, 25.0),
            ("c6", "grp_ctrl", True, 110.0, 25.0),
        ]
    )
    cfg = CompareGateConfig(
        mode="soft_hurt",
        noise_floor=0.10,
        control_groups=("grp_ctrl",),
        token_budget_base=5.0,
        token_budget_slope=100.0,
    )
    diff_ok = compare_result_documents(base, cand_promote, gate_config=cfg)
    ov = diff_ok["comparisons"][0]["overall"]
    assert ov["regressed"] == 1
    assert ov["unsolved_gap"] == 1
    assert ov["mastered_held"] == 1
    assert ov["hurt_rate"] == pytest.approx(1 / 6)
    assert ov["gain_rate"] == pytest.approx(3 / 6)
    assert ov["regret_queue"] == [
        {"case_id": "c1", "priority": 2, "quadrant": "regressed"},
        {"case_id": "c2", "priority": 1, "quadrant": "unsolved_gap"},
    ]
    assert diff_ok["overall_gate"]["verdict"] == "promote"
    assert diff_ok["overall_gate"]["passed"] is True
    assert diff_ok["comparisons"][0]["gate"]["cost_gate_status"] == "ok"

    diff_noise = compare_result_documents(
        base,
        cand_promote,
        gate_config=CompareGateConfig(mode="soft_hurt", noise_floor=0.40, control_groups=("grp_ctrl",)),
    )
    assert diff_noise["overall_gate"]["verdict"] == "reject_noise_band"
    assert diff_noise["overall_gate"]["passed"] is False

    diff_cost = compare_result_documents(
        base,
        cand_promote,
        gate_config=CompareGateConfig(mode="soft_hurt", token_budget_base=1.0, token_budget_slope=5.0),
    )
    assert diff_cost["overall_gate"]["verdict"] == "reject_cost_budget"
    assert diff_cost["comparisons"][0]["gate"]["cost_gate_status"] == "exceeded"

    base_notel = _doc([("c1", "grp_main", False, None, None), ("c2", "grp_ctrl", True, None, None)])
    cand_notel = _doc([("c1", "grp_main", True, None, None), ("c2", "grp_ctrl", True, None, None)])
    diff_notel = compare_result_documents(
        base_notel,
        cand_notel,
        gate_config=CompareGateConfig(mode="soft_hurt", token_budget_base=10.0),
    )
    assert diff_notel["overall_gate"]["verdict"] == "reject_cost_budget"
    assert diff_notel["comparisons"][0]["gate"]["cost_gate_status"] == "telemetry_unavailable"

    cand_ctrl_bad = _doc(
        [
            ("c1", "grp_main", True, 100.0, 20.0),
            ("c2", "grp_main", True, 100.0, 20.0),
            ("c3", "grp_main", True, 100.0, 20.0),
            ("c4", "grp_main", True, 100.0, 20.0),
            ("c5", "grp_main", True, 100.0, 20.0),
            ("c6", "grp_ctrl", False, 100.0, 20.0),
        ]
    )
    diff_ctrl = compare_result_documents(
        base,
        cand_ctrl_bad,
        gate_config=CompareGateConfig(mode="soft_hurt", control_groups=("grp_ctrl",)),
    )
    assert diff_ctrl["overall_gate"]["verdict"] == "reject_control_group"

    base_sh = _doc([("s1", "grp", True, 10.0, 5.0), ("s2", "grp", False, 10.0, 5.0), ("s3", "grp", False, 10.0, 5.0), ("s4", "grp", False, 10.0, 5.0)])
    cand_sh = _doc([("s1", "grp", False, 10.0, 5.0), ("s2", "grp", True, 10.0, 5.0), ("s3", "grp", True, 10.0, 5.0), ("s4", "grp", False, 10.0, 5.0)])
    diff_sh = compare_result_documents(base_sh, cand_sh, gate_config=CompareGateConfig(mode="soft_hurt"))
    assert diff_sh["overall_gate"]["verdict"] == "reject_soft_hurt"
    assert diff_sh["overall_gate"]["passed"] is False

    diff_strict = compare_result_documents(
        base,
        cand_promote,
        gate_config=CompareGateConfig(mode="strict_non_regression"),
    )
    assert diff_strict["overall_gate"]["verdict"] == "reject_soft_hurt"


def test_cli_compare_gate_exit_codes_target_bridge_and_brief_autodiscovery(tmp_path: Path, capsys) -> None:
    base_p = tmp_path / "base.json"
    cand_bad_p = tmp_path / "cand_bad.json"
    cand_good_p = tmp_path / "cand_good.json"

    base_doc = _doc(
        [
            ("q1", "healthy_grp", True, 100.0, 10.0),
            ("q2", "hard_grp", False, 100.0, 10.0),
            ("q3", "hard_grp", False, 100.0, 10.0),
        ],
        spec_hash="b" * 64,
    )
    cand_bad_doc = _doc(
        [
            ("q1", "healthy_grp", False, 100.0, 10.0),
            ("q2", "hard_grp", True, 100.0, 10.0),
            ("q3", "hard_grp", False, 100.0, 10.0),
        ],
        spec_hash="b" * 64,
    )
    cand_good_doc = _doc(
        [
            ("q1", "healthy_grp", True, 100.0, 10.0),
            ("q2", "hard_grp", True, 100.0, 10.0),
            ("q3", "hard_grp", True, 100.0, 10.0),
        ],
        spec_hash="b" * 64,
    )
    base_p.write_text(json.dumps(base_doc), encoding="utf-8")
    cand_bad_p.write_text(json.dumps(cand_bad_doc), encoding="utf-8")
    cand_good_p.write_text(json.dumps(cand_good_doc), encoding="utf-8")

    rc_none = main(["bench", "compare", str(base_p), str(cand_bad_p)])
    assert rc_none == 0
    capsys.readouterr()
    assert not get_target_dir("bench_bridge_target").exists()

    rc_fail = main(
        [
            "bench",
            "compare",
            str(base_p),
            str(cand_good_p),
            "--gate-mode",
            "soft_hurt",
            "--control-groups",
            "healthy_grp",
            "--target",
            "bench_bridge_target",
            "--model-id",
            "qwen2.5-coder:7b",
        ]
    )
    assert rc_fail == 0
    capsys.readouterr()

    rc_reg = main(
        [
            "bench",
            "compare",
            str(base_p),
            str(cand_bad_p),
            "--gate-mode",
            "soft_hurt",
            "--control-groups",
            "healthy_grp",
            "--target",
            "bench_bridge_target",
            "--model-id",
            "gemini-2.5-pro",
        ]
    )
    assert rc_reg == 1
    out_reg = capsys.readouterr().out
    assert "reject_control_group" in out_reg

    with FindingsStore("bench_bridge_target") as store:
        invs = {r["invariant_id"]: r for r in store.list_invariants()}
        assert invs["bench:qa:healthy_grp"]["status"] == "invariant_broken_needs_decision"
        mem = store.list_causal_memory(root_cause_taxonomy="bench_compare")
        assert len(mem) == 2

    brief = build_comprehension_brief("bench_bridge_target")
    assert brief.bench_spec_hash == "b" * 64
    assert "q1" in brief.regressed_case_ids
    assert brief.causal_drift["cross_model_unverified"] >= 1

    cand_tiny_gain = _doc(
        [
            ("q1", "healthy_grp", True, 100.0, 10.0),
            ("q2", "hard_grp", True, 100.0, 10.0),
            ("q3", "hard_grp", False, 100.0, 10.0),
        ],
        spec_hash="b" * 64,
    )
    cand_tiny_p = tmp_path / "cand_tiny.json"
    cand_tiny_p.write_text(json.dumps(cand_tiny_gain), encoding="utf-8")
    rc_noise = main(
        [
            "bench",
            "compare",
            str(base_p),
            str(cand_tiny_p),
            "--gate-mode",
            "soft_hurt",
            "--noise-floor",
            "0.50",
            "--target",
            "bench_bridge_noise",
            "--model-id",
            "m1",
        ]
    )
    assert rc_noise == 1
    capsys.readouterr()
    with FindingsStore("bench_bridge_noise") as store_noise:
        noise_rows = store_noise.list_causal_memory(root_cause_taxonomy="bench_compare")
        assert noise_rows[0]["outcome_class"] == "neutral_noise"

    srv = McpServer()
    resp = srv.handle_request(
        {
            "jsonrpc": "2.0",
            "id": 9,
            "method": "tools/call",
            "params": {
                "name": "testagent_bench_compare",
                "arguments": {
                    "baseline": str(base_p),
                    "candidate": str(cand_good_p),
                    "gate_mode": "soft_hurt",
                    "control_groups": ["healthy_grp"],
                    "latency_p95_budget_base_ms": 5.0,
                },
            },
        }
    )
    assert resp is not None and not resp["result"]["isError"]
    payload = json.loads(resp["result"]["content"][0]["text"])
    assert payload["overall_gate"]["verdict"] == "promote"


def test_multi_pair_control_group_aggregation_and_retired_invariant_preserved() -> None:
    from testagent.bench import record_bench_compare_to_target

    diff_multi = {
        "spec_hash": "c" * 64,
        "comparisons": [
            {
                "dataset": "qa",
                "baseline_arm": "a1",
                "candidate_arm": "a1",
                "overall": {"delta": 0.2, "hurt_rate": 0.0, "gain_rate": 0.2},
                "by_group": {"ctrl": {"delta": 0.0}},
            },
            {
                "dataset": "qa",
                "baseline_arm": "a2",
                "candidate_arm": "a2",
                "overall": {"delta": -0.1, "hurt_rate": 0.1, "gain_rate": 0.0},
                "by_group": {"ctrl": {"delta": -0.25}},
            },
        ],
        "regressed_cases": [],
        "overall_gate": {"mode": "soft_hurt", "verdict": "reject_control_group", "passed": False, "control_groups": ["ctrl"]},
    }
    diff_multi_fail_first = {
        "spec_hash": "c" * 64,
        "comparisons": list(reversed(diff_multi["comparisons"])),
        "regressed_cases": [],
        "overall_gate": dict(diff_multi["overall_gate"]),
    }
    record_bench_compare_to_target("multi_ctrl_target", diff_multi_fail_first, model_id="m1")
    with FindingsStore("multi_ctrl_target") as store:
        assert store.list_invariants() == []

    diff_pass = {
        "spec_hash": "c" * 64,
        "comparisons": [
            {
                "dataset": "qa",
                "baseline_arm": "a1",
                "candidate_arm": "a1",
                "overall": {"delta": 0.2, "hurt_rate": 0.0, "gain_rate": 0.2},
                "by_group": {"ctrl": {"delta": 0.0}},
            }
        ],
        "regressed_cases": [],
        "overall_gate": {"mode": "soft_hurt", "verdict": "promote", "passed": True, "control_groups": ["ctrl"]},
    }
    record_bench_compare_to_target("multi_ctrl_target", diff_pass, model_id="m1")
    with FindingsStore("multi_ctrl_target") as store:
        assert store.list_invariants()[0]["status"] == "active"

    record_bench_compare_to_target("multi_ctrl_target", diff_multi, model_id="m1")
    with FindingsStore("multi_ctrl_target") as store:
        assert store.list_invariants()[0]["status"] == "invariant_broken_needs_decision"
        store._conn.execute("UPDATE verified_invariants SET status = 'retired' WHERE invariant_id = 'bench:qa:ctrl'")
        store._conn.commit()

    record_bench_compare_to_target("multi_ctrl_target", diff_pass, model_id="m1")
    with FindingsStore("multi_ctrl_target") as store:
        assert store.list_invariants()[0]["status"] == "retired"
