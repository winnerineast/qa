"""Tests for SQLite WAL FindingsStore schema guard and deduplication."""

from __future__ import annotations

from pathlib import Path
import sqlite3

import pytest

from testagent.contracts import (
    EgressLedgerRecord,
    Evidence,
    Finding,
    Receipt,
    RunRecord,
    Tier,
)
from testagent.store import SCHEMA_VERSION, FindingsStore


def test_schema_version_mismatch_raises(tmp_path: Path) -> None:
    db_file = tmp_path / "bad.db"
    conn = sqlite3.connect(str(db_file))
    conn.execute("CREATE TABLE dummy (id INTEGER)")
    conn.execute(f"PRAGMA user_version = {SCHEMA_VERSION + 1}")
    conn.commit()
    conn.close()

    with pytest.raises(ValueError, match="Incompatible findings.db schema version"):
        FindingsStore("demo", db_path=db_file)


def test_dedup_by_fingerprint_updates_last_seen_run() -> None:
    with FindingsStore("demo") as store:
        store.start_run(RunRecord(run_id="r1", target="demo", target_sha="aaa", matrix_hash="m1"))
        store.start_run(RunRecord(run_id="r2", target="demo", target_sha="bbb", matrix_hash="m1"))

        finding = Finding(
            fingerprint="fp_00112233445566",
            probe="test_suite",
            category="test_failure",
            severity="high",
            title="Unit test failed",
            path="tests/test_a.py",
            line_start=10,
            line_end=15,
            evidence=[Evidence(kind="command_output", detail="exit 1", exit_code=1)],
            status="proven",
            sources=["pytest"],
            target_sha="aaa",
        )
        assert store.upsert_finding(finding, "r1") == "new"
        assert store.upsert_finding(finding.model_copy(update={"target_sha": "bbb"}), "r2") == "new"

        row = store.get_finding_row("fp_00112233445566")
        assert row is not None
        assert row["first_seen_run"] == "r1"
        assert row["last_seen_run"] == "r2"

        store.set_lifecycle("fp_00112233445566", "reported", "r2", detail="brief emitted")
        row2 = store.get_finding_row("fp_00112233445566")
        assert row2 is not None and row2["lifecycle"] == "reported"

        store.record_receipt(
            Receipt(
                receipt_id="rcpt_1",
                run_id="r1",
                endpoint_id="ep1",
                tier=Tier.T0_LOCAL,
                model="gemma4",
                driver="ollama",
                role="review",
                prompt_sha256_16="0123456789abcdef",
                latency_ms=12.5,
            )
        )
        store.record_egress(
            EgressLedgerRecord(
                run_id="r1",
                endpoint_id="ep1",
                tier=Tier.T2_ENTERPRISE,
                matrix_hash="m1",
                files_sent=2,
                files_denied=1,
                spans_tokenized_by_category={"pii": 3},
                audit_result="ok",
            )
        )
