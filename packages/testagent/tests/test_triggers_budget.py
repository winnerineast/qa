"""Tests for Phase 8 triggers (enqueue, drain, watch, schedule) and budget calibration."""

from __future__ import annotations

from pathlib import Path
import subprocess

from testagent.contracts import CommandsConfig, ModelEndpoint, ModelResult, ModelTask, Receipt, RunRecord, TargetProfile, Tier
from testagent.gateway import summarize_budget_history, suggest_budget_toml
from testagent.gateway.receipts import build_receipt
from testagent.store import FindingsStore
from testagent.triggers import drain_queue, enqueue_sha, render_schtasks_command, watch_target


def _git(repo: Path, *args: str) -> str:
    return subprocess.run(["git", "-C", str(repo), *args], check=True, capture_output=True, text=True).stdout.strip()


def test_enqueue_drain_watch_and_schedule(tmp_path: Path) -> None:
    repo = tmp_path / "w_repo"
    repo.mkdir()
    (repo / "a.py").write_text("x = 1\n", encoding="utf-8")
    _git(repo, "init")
    _git(repo, "config", "user.name", "Test")
    _git(repo, "config", "user.email", "t@example.com")
    _git(repo, "add", ".")
    _git(repo, "commit", "-m", "init")
    sha1 = _git(repo, "rev-parse", "HEAD")

    enqueue_sha("demo_w", sha1, reason="hook")
    enqueue_sha("demo_w", sha1, reason="dup")
    drained = drain_queue("demo_w")
    assert [d["sha"] for d in drained] == [sha1]
    assert drain_queue("demo_w") == []

    prof = TargetProfile(
        name="demo_w",
        repo=str(repo),
        commands=CommandsConfig(full_suite=["pytest"], targeted=["pytest"]),
    )

    seen_shas: list[str] = []
    # Enqueue sha1 before cycle 1, then add commit 2 before cycle 2.
    enqueue_sha("demo_w", sha1, reason="hook")

    def _on_sha(sha: str) -> None:
        seen_shas.append(sha)
        if len(seen_shas) == 1:
            (repo / "a.py").write_text("x = 2\n", encoding="utf-8")
            _git(repo, "add", ".")
            _git(repo, "commit", "-m", "second")

    cnt = watch_target(prof, interval_s=0.0, max_cycles=2, on_sha=_on_sha)
    assert cnt == 2
    assert len(seen_shas) == 2
    assert seen_shas[0] == sha1
    assert seen_shas[1] != sha1

    cmd = render_schtasks_command("ontologyagent", probes="test_suite,static_lint", schedule="WEEKLY", start_time="03:30")
    assert cmd[0] == "schtasks"
    assert "/Create" in cmd
    assert "TestAgent_ontologyagent" in cmd
    assert any("testagent.cli run --target ontologyagent --probes test_suite,static_lint" in c for c in cmd)


def test_budget_history_summary_and_suggest_toml() -> None:
    ep = ModelEndpoint(id="m0", tier=Tier.T0_LOCAL, driver="mock", model="m", roles=["review"], family="local")
    task = ModelTask(role="review", prompt="hi")

    with FindingsStore("bud_demo") as store:
        for i in range(1, 4):
            rid = f"r_{i}"
            store.start_run(RunRecord(run_id=rid, target="bud_demo", target_sha="abc"))
            for _ in range(i * 2):
                store.record_receipt(
                    build_receipt(
                        run_id=rid,
                        endpoint=ep,
                        task=task,
                        latency_ms=50.0,
                        result=ModelResult(
                            text="{}",
                            endpoint_id=ep.id,
                            tier=ep.tier,
                            model=ep.model,
                            tokens_in=500,
                            tokens_out=250,
                        ),
                        ok=True,
                    )
                )
            store.finish_run(rid, "completed")

        summary = summarize_budget_history(store, last_n=10)
        assert summary["runs_analyzed"] == 3
        t0 = summary["tiers"]["T0_LOCAL"]
        assert t0["runs"] == 3
        assert t0["calls_p50"] == 4.0
        assert t0["calls_max"] == 6
        assert t0["tokens_max"] == 4500

        toml_txt = suggest_budget_toml(summary, safety_factor=1.5)
        assert "[budget]" in toml_txt
        assert "T0_LOCAL" in toml_txt
