"""Offline unit tests for proof-receipt.v1 emission and canonical hashing."""

from __future__ import annotations

import json
from pathlib import Path
import subprocess

from testagent import cli
from testagent.feedback.proof_receipt import (
    build_proof_receipt,
    collect_store_telemetry,
    compute_receipt_sha256,
)
from testagent.probes.base import ProbeOutcome
from testagent.store import FindingsStore


def test_build_proof_receipt_canonical_hash_and_tamper_detection(tmp_path: Path) -> None:
    rep_json = tmp_path / "report.json"
    rep_json.write_text('{"ok": true}\n', encoding="utf-8")
    sarif = tmp_path / "report.sarif"
    sarif.write_text('{"version": "2.1.0"}\n', encoding="utf-8")

    outcomes = [
        ProbeOutcome(
            probe="test_suite",
            status="ok",
            summary={"passed": 12, "failed": 0, "skipped": 1},
        ),
        ProbeOutcome(
            probe="arch_audit",
            status="ok",
            summary={"entropy_delta": 0.0, "fr_matrix_status": "lower_triangular", "metrics": {"cycles": 0}},
        ),
    ]

    receipt = build_proof_receipt(
        run_id="chk_test_01",
        target_name="demo-target",
        repo_path=tmp_path,
        head_sha="a1b2c3d4e5f60718293a4b5c6d7e8f9012345678",
        patch_id="9f8e7d6c5b4a32109876543210fedcba01234567",
        mode="standard",
        rigor="production",
        traits=["code", "arch_fr"],
        outcomes=outcomes,
        final_status="completed",
        gate_rc=0,
        report_json_path=rep_json,
        sarif_path=sarif,
    )

    assert receipt["schema_version"] == "proof-receipt.v1"
    assert receipt["producer"]["name"] == "testagent"
    assert receipt["overall_level"] == "unit-test-verified"
    assert receipt["overall_verdict"] == "PASS"
    assert receipt["checks"]["code"]["passed"] == 12
    assert receipt["checks"]["arch"]["fr_ok"] is True
    assert set(receipt["artifact_hashes"].keys()) == {"report.json", "report.sarif"}
    assert receipt["receipt_sha256"] == compute_receipt_sha256(receipt)

    tampered = dict(receipt)
    tampered["overall_verdict"] = "FAIL"
    assert tampered["receipt_sha256"] != compute_receipt_sha256(tampered)


def test_cli_check_writes_proof_receipt_out(tmp_path: Path) -> None:
    repo = tmp_path / "mini_repo"
    (repo / "tests").mkdir(parents=True)
    (repo / "app.py").write_text("def add(a: int, b: int) -> int:\n    return a + b\n", encoding="utf-8")
    (repo / "tests" / "test_app.py").write_text("from app import add\n\n\ndef test_add():\n    assert add(1, 2) == 3\n", encoding="utf-8")
    subprocess.run(["git", "-C", str(repo), "init", "-b", "main"], check=True, capture_output=True)
    subprocess.run(["git", "-C", str(repo), "config", "user.name", "Test"], check=True, capture_output=True)
    subprocess.run(["git", "-C", str(repo), "config", "user.email", "test@example.com"], check=True, capture_output=True)
    subprocess.run(["git", "-C", str(repo), "add", "-A"], check=True, capture_output=True)
    subprocess.run(["git", "-C", str(repo), "commit", "-m", "init"], check=True, capture_output=True)

    receipt_out = tmp_path / "out" / "proof_receipt.json"
    rc = cli.main(["check", str(repo), "--mode", "quick", "--focus", "code", "--receipt-out", str(receipt_out)])
    assert rc == 0
    assert receipt_out.is_file()

    payload = json.loads(receipt_out.read_text(encoding="utf-8"))
    assert payload["schema_version"] == "proof-receipt.v1"
    assert payload["overall_verdict"] == "PASS"
    assert payload["telemetry"]["dead_end_count"] == 0
    assert payload["telemetry"]["broken_invariants"] == 0
    assert payload["receipt_sha256"] == compute_receipt_sha256(payload)


def test_collect_store_telemetry_counts_active_anomalies() -> None:
    with FindingsStore("tel-target") as store:
        store.record_dead_end(
            finding_fingerprint="fp-1",
            hypothesis_hash="h-1",
            context_hash="c-1",
            oracle_id="pytest",
            failure_taxonomy="flaky_timeout",
            commit_sha="abc1234",
            run_id="run-1",
        )
        store.record_verified_invariant(
            invariant_id="inv-1",
            oracle_type="pytest_nodeid",
            oracle_ref="tests/test_a.py::test_x",
            spec_hash="s-1",
            last_verified_sha="abc1234",
        )
        store.evaluate_invariant(
            invariant_id="inv-1",
            passed=False,
            current_sha="def5678",
            current_spec_hash="s-1",
        )
        tel = collect_store_telemetry(store, "tel-target")
        assert tel["dead_end_count"] == 1
        assert tel["broken_invariants"] == 1
        assert tel["top_failure_taxonomy"] == "flaky_timeout"
