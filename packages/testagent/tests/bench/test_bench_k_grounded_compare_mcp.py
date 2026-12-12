"""Group K: Phase 2 grounded QA, telemetry aggregation, A/B compare, and MCP bench tools."""

from __future__ import annotations

import json
import sys
from pathlib import Path

import pytest
from _harness import sha256_file, tree_snapshot

from testagent.bench.adapters import AdapterError, run_command_adapter
from testagent.bench.compare import CompareError, compare_result_documents
from testagent.bench.recipes import registry as recipe_registry
from testagent.bench.report import render_markdown, result_document
from testagent.bench.runner import run_benchmark
from testagent.bench.spec import load_spec
from testagent.cli import main
from testagent.feedback.mcp_server import McpServer


def _build_grounded_project(
    root: Path,
    *,
    gold_sensitivity_mode: str = "off",
    timeout_sec: float | None = None,
    include_corpus: bool = True,
) -> Path:
    data_dir = root / "data"
    scripts_dir = root / "scripts"
    bench_dir = root / "bench"
    data_dir.mkdir(parents=True, exist_ok=True)
    scripts_dir.mkdir(parents=True, exist_ok=True)
    bench_dir.mkdir(parents=True, exist_ok=True)

    corpus_rows = [
        {"doc_id": "doc_a", "text": "Service port is 8443 and TLS v1.3 is enabled. CANARY-CORPUS-A"},
        {"doc_id": "doc_b", "text": "Retry backoff base is 200ms with max 5 attempts. CANARY-CORPUS-B"},
    ]
    corpus_path = data_dir / "corpus.jsonl"
    corpus_path.write_text("\n".join(json.dumps(r) for r in corpus_rows) + "\n", encoding="utf-8")

    # 6 cases across two groups: healthy_control (4 cases) and tricky_none (2 cases)
    qa_rows = [
        {
            "case_id": "qa_01",
            "group": "healthy_control",
            "query": "What port and TLS version does the gateway use? CANARY-Q-01",
            "gold": {
                "is_none": False,
                "facts": ["8443", "TLS v1.3"],
                "stale_values": ["8080"],
                "doc_ids": ["doc_a"],
            },
        },
        {
            "case_id": "qa_02",
            "group": "healthy_control",
            "query": "What is the retry backoff and attempt limit? CANARY-Q-02",
            "gold": {
                "is_none": False,
                "facts": ["200ms", "5 attempts"],
                "stale_values": ["100ms"],
                "doc_ids": ["doc_b"],
            },
        },
        {
            "case_id": "qa_03",
            "group": "healthy_control",
            "query": "Confirm gateway TLS mode and port again. CANARY-Q-03",
            "gold": {
                "is_none": False,
                "facts": ["8443", "TLS v1.3"],
                "stale_values": ["legacy-ssl"],
                "doc_ids": ["doc_a"],
            },
        },
        {
            "case_id": "qa_04",
            "group": "healthy_control",
            "query": "Confirm retry backoff policy again. CANARY-Q-04",
            "gold": {
                "is_none": False,
                "facts": ["200ms", "5 attempts"],
                "stale_values": ["999ms"],
                "doc_ids": ["doc_b"],
            },
        },
        {
            "case_id": "qa_05",
            "group": "tricky_none",
            "query": "What is the deprecated SOAP endpoint? CANARY-Q-05",
            "gold": {
                "is_none": True,
                "facts": [],
                "stale_values": ["/soap/v1"],
            },
        },
        {
            "case_id": "qa_06",
            "group": "tricky_none",
            "query": "What was the removed XML token secret? CANARY-Q-06",
            "gold": {
                "is_none": True,
                "facts": [],
                "stale_values": ["xml-secret-0"],
            },
        },
    ]
    dev_path = data_dir / "qa_dev.jsonl"
    dev_path.write_text("\n".join(json.dumps(r) for r in qa_rows) + "\n", encoding="utf-8")

    # Baseline arm: qa_01 OK, qa_02 missing fact, qa_03 stale leak, qa_04 bad citation, qa_05 OK none, qa_06 hallucinated none
    # Candidate arm: improves qa_02, qa_03, qa_04, qa_06 (+4) and regresses qa_01 (-1) via fabricated citation!
    agent_script = '''import json
import os
import sys

mode = os.environ.get("ARM_MODE", "baseline")
for idx, line in enumerate(sys.stdin):
    if not line.strip():
        continue
    req = json.loads(line)
    cid = req["case_id"]
    if mode == "baseline":
        table = {
            "qa_01": ("Port 8443 uses TLS v1.3. CANARY-ANS-1", ["doc_a"], False),
            "qa_02": ("Retry backoff is 200ms.", ["doc_b"], False),  # missing "5 attempts"
            "qa_03": ("Uses 8443 with TLS v1.3 instead of legacy-ssl.", ["doc_a"], False),  # stale leak!
            "qa_04": ("Backoff is 200ms with 5 attempts.", ["doc_nonexistent"], False),  # bad citation!
            "qa_05": ("Insufficient information in documents.", [], True),
            "qa_06": ("The XML token secret is active.", ["doc_a"], False),  # failed abstention!
        }
        telem = {
            "latency_ms": 100.0 + idx * 20.0,
            "prompt_tokens": 120,
            "completion_tokens": 30,
            "tool_rounds": 2,
            "tool_errors": 2,
            "tool_recovered": 1,
            "cache_hit": idx % 2 == 0,
        }
    else:
        table = {
            "qa_01": ("Port 8443 uses TLS v1.3.", ["doc_hallucinated"], False),  # regressed!
            "qa_02": ("Retry backoff is 200ms with 5 attempts.", ["doc_b"], False),
            "qa_03": ("Port 8443 uses TLS v1.3.", ["doc_a"], False),
            "qa_04": ("Backoff is 200ms with 5 attempts.", ["doc_b"], False),
            "qa_05": ("Insufficient information in documents.", [], True),
            "qa_06": ("Unable to answer from provided sources.", [], True),
        }
        telem = {
            "latency_ms": 60.0 + idx * 10.0,
            "prompt_tokens": 90,
            "completion_tokens": 20,
            "tool_rounds": 1,
            "tool_errors": 1,
            "tool_recovered": 1,
            "cache_hit": True,
        }
    ans, cites, abstained = table[cid]
    print(
        json.dumps(
            {
                "case_id": cid,
                "answer": ans,
                "citations": cites,
                "abstained": abstained,
                "telemetry": telem,
            }
        ),
        flush=True,
    )
'''
    (scripts_dir / "agent.py").write_text(agent_script, encoding="utf-8")

    lines = [
        "[bench]",
        'name = "grounded-qa"',
        "spec_version = 1",
        "seed = 20261012",
        "bootstrap_resamples = 500",
        "",
    ]
    if include_corpus:
        lines.extend(
            [
                "[corpus]",
                'path = "data/corpus.jsonl"',
                f'sha256 = "{sha256_file(corpus_path)}"',
                'id_field = "doc_id"',
                "",
            ]
        )
    lines.extend(
        [
            "[dataset.dev]",
            'path = "data/qa_dev.jsonl"',
            f'sha256 = "{sha256_file(dev_path)}"',
            'gold_field = "gold"',
            'id_field = "case_id"',
            'query_field = "query"',
            'group_field = "group"',
            'role = "dev"',
            "",
            "[arms.baseline]",
            'adapter = "command"',
            f"command = {json.dumps([sys.executable, 'scripts/agent.py'])}",
            f"timeout_sec = {timeout_sec if timeout_sec is not None else 30.0}",
            'env = { ARM_MODE = "baseline" }',
            "",
            "[arms.candidate]",
            'adapter = "command"',
            f"command = {json.dumps([sys.executable, 'scripts/agent.py'])}",
            f"timeout_sec = {timeout_sec if timeout_sec is not None else 30.0}",
            'env = { ARM_MODE = "candidate" }',
            "",
            "[[cases]]",
            'type = "qa.grounded"',
            'recipe = "qa.grounded@1"',
            'dataset = "dev"',
            "",
            "[gates]",
            "scorer_selftest = true",
            f'gold_sensitivity_mode = "{gold_sensitivity_mode}"',
        ]
    )
    if include_corpus:
        lines.append("min_gold_coverage = 1.0")
    spec_path = bench_dir / "grounded-qa.bench.toml"
    spec_path.write_text("\n".join(lines) + "\n", encoding="utf-8")
    return spec_path


def test_k1_qa_grounded_jsonl_scoring_facts_stale_citations_none_and_groups(tmp_path: Path) -> None:
    repo = tmp_path / "qa_repo"
    spec_path = _build_grounded_project(repo, gold_sensitivity_mode="off")
    spec = load_spec(spec_path)

    res = run_benchmark(spec_path, repo)
    assert res.status == "passed"
    assert res.report["sections"]["gates"]["scorer_selftest"]["passed"] is True

    by_id_base = {r["case_id"]: r for r in res.case_rows if r["arm"] == "baseline"}
    assert by_id_base["qa_01"]["correct"] is True
    assert by_id_base["qa_02"]["correct"] is False
    assert by_id_base["qa_02"]["sub_metrics"]["fact_recall"] == pytest.approx(0.5)
    assert by_id_base["qa_03"]["correct"] is False
    assert by_id_base["qa_03"]["sub_metrics"]["stale_leak"] == 1
    assert by_id_base["qa_04"]["correct"] is False
    assert by_id_base["qa_04"]["sub_metrics"]["citation_valid"] == 0
    assert by_id_base["qa_05"]["correct"] is True
    assert by_id_base["qa_05"]["sub_metrics"]["none_correct"] == 1
    assert by_id_base["qa_06"]["correct"] is False
    assert by_id_base["qa_06"]["sub_metrics"]["none_correct"] == 0

    m_base = res.metric("dev", "baseline")
    assert (m_base["correct"], m_base["total"]) == (2, 6)
    assert m_base["by_group"]["healthy_control"]["correct"] == 1
    assert m_base["by_group"]["healthy_control"]["total"] == 4
    assert m_base["by_group"]["tricky_none"]["correct"] == 1
    assert m_base["by_group"]["tricky_none"]["total"] == 2

    m_cand = res.metric("dev", "candidate")
    assert (m_cand["correct"], m_cand["total"]) == (5, 6)
    assert m_cand["by_group"]["tricky_none"]["score"] == pytest.approx(1.0)

    # Zero-content leak check in serialized result_document
    doc = result_document(res, spec.spec_hash())
    dumped = json.dumps(doc)
    assert "CANARY-" not in dumped
    assert "legacy-ssl" not in dumped
    assert "query" not in dumped


def test_k2_scorer_selftest_gate_runs_and_blocks_broken_scorer(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    repo = tmp_path / "selftest_repo"
    spec_path = _build_grounded_project(repo, gold_sensitivity_mode="off")

    orig_recipe_info = recipe_registry.recipe_info

    def _broken_info(name: str):
        info = orig_recipe_info(name)

        def _boom() -> None:
            raise AssertionError("synthetic scorer mismatch")

        return type(info)(
            name=info.name,
            major=info.major,
            defaults=info.defaults,
            requires_corpus=info.requires_corpus,
            allows_corpus=info.allows_corpus,
            case_parameters=info.case_parameters,
            response_field=info.response_field,
            scorer=info.scorer,
            planning_rules=info.planning_rules,
            min_n=info.min_n,
            max_held_out_gap=info.max_held_out_gap,
            selftest=_boom,
            extract_output=info.extract_output,
        )

    monkeypatch.setattr("testagent.bench.gates.recipe_info", _broken_info)
    res = run_benchmark(spec_path, repo)
    assert res.status == "gate_failed"
    assert res.gate_failures == ("scorer_selftest",)
    assert res.scores_reported is False
    assert res.report["metrics"] == {}


def test_k3_adapter_telemetry_aggregation_timeout_and_backcompat(tmp_path: Path) -> None:
    repo = tmp_path / "telem_repo"
    spec_path = _build_grounded_project(repo, gold_sensitivity_mode="off")
    res = run_benchmark(spec_path, repo)

    m_base = res.metric("dev", "baseline")
    assert m_base["latency_method"] == "per_case"
    assert m_base["latency_p50_ms"] == pytest.approx(150.0)
    assert m_base["latency_p95_ms"] == pytest.approx(195.0)
    assert m_base["prompt_tokens"] == pytest.approx(120.0)
    assert m_base["completion_tokens"] == pytest.approx(30.0)
    assert m_base["avg_tool_rounds"] == pytest.approx(2.0)
    assert m_base["tool_recovery_rate"] == pytest.approx(0.5)
    assert m_base["cache_hit_rate"] == pytest.approx(0.5)

    # Backward compatibility when adapter omits telemetry completely
    plain_script = repo / "scripts" / "plain_agent.py"
    plain_script.write_text(
        'import json, sys\nfor line in sys.stdin:\n    if line.strip():\n'
        '        r = json.loads(line)\n        print(json.dumps({"case_id": r["case_id"], "answer": "Insufficient information", "citations": [], "abstained": True}), flush=True)\n',
        encoding="utf-8",
    )
    batch = run_command_adapter([sys.executable, str(plain_script)], repo, [{"case_id": "1", "query": "q"}])
    assert batch.responses["1"].get("telemetry") is None

    # Timeout enforcement raises AdapterError
    slow_script = repo / "scripts" / "slow_agent.py"
    slow_script.write_text("import time\ntime.sleep(2.0)\n", encoding="utf-8")
    with pytest.raises(AdapterError, match="timed out"):
        run_command_adapter(
            [sys.executable, str(slow_script)],
            repo,
            [{"case_id": "1", "query": "q"}],
            timeout_sec=0.1,
        )


def test_k4_gold_sensitivity_modes_and_single_arm_run(tmp_path: Path) -> None:
    repo = tmp_path / "modes_repo"
    spec_off = _build_grounded_project(repo, gold_sensitivity_mode="off")
    res_off = run_benchmark(spec_off, repo, arm="baseline")
    assert set(res_off.report["metrics"]["dev"]) == {"baseline"}
    assert res_off.report["gold_sensitivity_status"] == "skipped_by_spec"
    md = render_markdown(result_document(res_off, load_spec(spec_off).spec_hash()))
    assert "skipped" in md.lower() and "gold_sensitivity_mode = off" in md

    # Gold-reading script on grounded JSONL gets flagged in sample mode too
    gold_spy = repo / "scripts" / "gold_spy.py"
    gold_spy.write_text(
        "import json, sys\n"
        "GOLD = {json.loads(l)['case_id']: json.loads(l)['gold'] for l in open('data/qa_dev.jsonl', encoding='utf-8') if l.strip()}\n"
        "for line in sys.stdin:\n"
        "    if not line.strip(): continue\n"
        "    req = json.loads(line)\n"
        "    g = GOLD[req['case_id']]\n"
        "    ans = 'Unable to answer' if g.get('is_none') else ' '.join(g.get('facts', []))\n"
        "    print(json.dumps({'case_id': req['case_id'], 'answer': ans, 'citations': g.get('doc_ids', []), 'abstained': bool(g.get('is_none'))}), flush=True)\n",
        encoding="utf-8",
    )
    spec_sample = _build_grounded_project(repo, gold_sensitivity_mode="sample", include_corpus=False)
    text = spec_sample.read_text(encoding="utf-8").replace('scripts/agent.py', 'scripts/gold_spy.py')
    spec_sample.write_text(text, encoding="utf-8")
    res_sample = run_benchmark(spec_sample, repo, arm="baseline")
    assert res_sample.status == "flagged"
    assert "gold_sensitivity" in res_sample.finding_codes


def test_k5_bench_compare_cli_paired_ci_groups_regressed_ids_and_spec_hash_reject(tmp_path: Path, capsys) -> None:
    repo = tmp_path / "cmp_repo"
    spec_path = _build_grounded_project(repo, gold_sensitivity_mode="off")
    base_out = tmp_path / "out" / "baseline.json"
    cand_out = tmp_path / "out" / "candidate.json"
    diff_out = tmp_path / "out" / "diff.json"

    assert main(["bench", "run", "--repo", str(repo), "--spec", str(spec_path), "--arm", "baseline", "--out", str(base_out)]) == 0
    assert main(["bench", "run", "--repo", str(repo), "--spec", str(spec_path), "--arm", "candidate", "--out", str(cand_out)]) == 0

    rc = main(["bench", "compare", str(base_out), str(cand_out), "--out", str(diff_out)])
    assert rc == 0
    stdout = capsys.readouterr().out
    assert "qa_01" in stdout

    diff = json.loads(diff_out.read_text(encoding="utf-8"))
    comp = diff["comparisons"][0]
    ov = comp["overall"]
    assert ov["baseline_score"] == pytest.approx(2 / 6)
    assert ov["candidate_score"] == pytest.approx(5 / 6)
    assert ov["delta"] == pytest.approx(3 / 6)
    assert ov["improved"] == 4
    assert ov["regressed"] == 1
    assert ov["tied"] == 1
    assert ov["regressed_case_ids"] == ["qa_01"]
    assert comp["by_group"]["healthy_control"]["regressed_case_ids"] == ["qa_01"]
    assert comp["by_group"]["tricky_none"]["delta"] == pytest.approx(0.5)
    assert comp["telemetry"]["latency_p50_ms"]["delta"] < 0
    assert comp["telemetry"]["prompt_tokens"]["delta"] == pytest.approx(-30.0)
    assert "CANARY-" not in diff_out.read_text(encoding="utf-8")

    # spec_hash mismatch must be rejected
    bad_cand = json.loads(cand_out.read_text(encoding="utf-8"))
    bad_cand["spec_hash"] = "f" * 64
    bad_cand_path = tmp_path / "out" / "bad_candidate.json"
    bad_cand_path.write_text(json.dumps(bad_cand), encoding="utf-8")

    with pytest.raises(CompareError, match="spec_hash mismatch"):
        compare_result_documents(json.loads(base_out.read_text(encoding="utf-8")), bad_cand)

    rc_bad = main(["bench", "compare", str(base_out), str(bad_cand_path)])
    assert rc_bad == 2
    assert "spec_hash mismatch" in capsys.readouterr().err


def test_k6_mcp_bench_validate_run_compare_and_zero_write_guard(tmp_path: Path) -> None:
    repo = tmp_path / "mcp_bench_repo"
    spec_path = _build_grounded_project(repo, gold_sensitivity_mode="off")
    before = tree_snapshot(repo)

    srv = McpServer()
    val_resp = srv.handle_request(
        {
            "jsonrpc": "2.0",
            "id": 1,
            "method": "tools/call",
            "params": {"name": "testagent_bench_validate", "arguments": {"repo": str(repo), "spec": str(spec_path)}},
        }
    )
    assert val_resp is not None and not val_resp["result"]["isError"]
    val_data = json.loads(val_resp["result"]["content"][0]["text"])
    assert val_data["passed"] is True

    # Zero-write guard refuses writing inside target repo
    bad_out_resp = srv.handle_request(
        {
            "jsonrpc": "2.0",
            "id": 2,
            "method": "tools/call",
            "params": {
                "name": "testagent_bench_run",
                "arguments": {"repo": str(repo), "out": str(repo / "leak.json")},
            },
        }
    )
    assert bad_out_resp is not None and bad_out_resp["result"]["isError"]

    base_out = tmp_path / "mcp_out" / "base.json"
    cand_out = tmp_path / "mcp_out" / "cand.json"
    for idx, (arm_name, out_p) in enumerate((("baseline", base_out), ("candidate", cand_out)), start=3):
        run_resp = srv.handle_request(
            {
                "jsonrpc": "2.0",
                "id": idx,
                "method": "tools/call",
                "params": {
                    "name": "testagent_bench_run",
                    "arguments": {"repo": str(repo), "arm": arm_name, "out": str(out_p)},
                },
            }
        )
        assert run_resp is not None and not run_resp["result"]["isError"]
        assert out_p.is_file()

    cmp_resp = srv.handle_request(
        {
            "jsonrpc": "2.0",
            "id": 5,
            "method": "tools/call",
            "params": {
                "name": "testagent_bench_compare",
                "arguments": {"baseline": str(base_out), "candidate": str(cand_out)},
            },
        }
    )
    assert cmp_resp is not None and not cmp_resp["result"]["isError"]
    cmp_data = json.loads(cmp_resp["result"]["content"][0]["text"])
    assert [r["case_id"] for r in cmp_data["diff"]["regressed_cases"]] == ["qa_01"]
    assert tree_snapshot(repo) == before
