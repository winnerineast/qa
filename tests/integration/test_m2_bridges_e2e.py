"""Cross-language M2 E2E integration tests linking TestAgent and ReleaseManager via contracts/."""

from __future__ import annotations

import json
import os
from pathlib import Path
import subprocess
import sys

REPO_ROOT = Path(__file__).resolve().parents[2]
RELMAN_DIR = REPO_ROOT / "packages" / "relman"
TESTAGENT_DIR = REPO_ROOT / "packages" / "testagent"


def _relman_cmd() -> list[str]:
    exe_name = "relman.exe" if sys.platform.startswith("win") else "relman"
    candidate = RELMAN_DIR / "bin" / exe_name
    if candidate.is_file():
        return [str(candidate)]
    return ["go", "run", "./cmd/relman"]


def _testagent_env(tmp_path: Path, extra: dict[str, str] | None = None) -> dict[str, str]:
    env = os.environ.copy()
    existing_pp = env.get("PYTHONPATH", "")
    env["PYTHONPATH"] = f"{TESTAGENT_DIR}{os.pathsep}{existing_pp}" if existing_pp else str(TESTAGENT_DIR)
    env["TESTAGENT_HOME"] = str(tmp_path / "testagent_home")
    if extra:
        env.update(extra)
    return env


def test_m2_e2e_lab_proof_receipt_to_relman_import_and_validate(tmp_path: Path) -> None:
    repo = tmp_path / "sample_app"
    (repo / "tests").mkdir(parents=True)
    (repo / "calc.py").write_text("def mul(a: int, b: int) -> int:\n    return a * b\n", encoding="utf-8")
    (repo / "tests" / "test_calc.py").write_text(
        "from calc import mul\n\n\ndef test_mul() -> None:\n    assert mul(3, 4) == 12\n",
        encoding="utf-8",
    )
    subprocess.run(["git", "-C", str(repo), "init", "-b", "main"], check=True, capture_output=True)
    subprocess.run(["git", "-C", str(repo), "config", "user.name", "Dev Alice"], check=True, capture_output=True)
    subprocess.run(["git", "-C", str(repo), "config", "user.email", "alice@example.com"], check=True, capture_output=True)
    subprocess.run(["git", "-C", str(repo), "add", "-A"], check=True, capture_output=True)
    subprocess.run(["git", "-C", str(repo), "commit", "-m", "init"], check=True, capture_output=True)

    receipt_path = tmp_path / "proof_receipt.json"
    ta_proc = subprocess.run(
        [
            sys.executable,
            "-m",
            "testagent.cli",
            "check",
            str(repo),
            "--mode",
            "quick",
            "--focus",
            "code",
            "--receipt-out",
            str(receipt_path),
        ],
        cwd=str(tmp_path),
        env=_testagent_env(tmp_path),
        capture_output=True,
        text=True,
        encoding="utf-8",
    )
    assert ta_proc.returncode == 0, f"testagent check failed:\n{ta_proc.stdout}\n{ta_proc.stderr}"
    receipt = json.loads(receipt_path.read_text(encoding="utf-8"))
    assert receipt["schema_version"] == "proof-receipt.v1"
    assert receipt["overall_verdict"] == "PASS"

    relman_base = _relman_cmd()
    data_dir = tmp_path / "relman_data"
    imp_proc = subprocess.run(
        [
            *relman_base,
            "verify",
            "import-proof",
            "--receipt",
            str(receipt_path),
            "--cr",
            "42",
            "--verifier",
            "qa-lab",
            "--author",
            "dev-alice",
            "--forge",
            "github",
            "--host",
            "github.ibm.com",
            "--repo",
            "org/sample-app",
            "--data-dir",
            str(data_dir),
            "--json",
        ],
        cwd=str(RELMAN_DIR),
        capture_output=True,
        text=True,
        encoding="utf-8",
    )
    assert imp_proc.returncode == 0, f"relman verify import-proof failed:\n{imp_proc.stdout}\n{imp_proc.stderr}"
    verdict = json.loads(imp_proc.stdout)
    assert verdict["crNumber"] == 42
    assert verdict["headSha"] == receipt["target"]["head_sha"]
    assert verdict["patchId"] == receipt["target"]["patch_id"]
    assert verdict["level"] == receipt["overall_level"]

    # SoD enforcement: verifier == author MUST fail closed.
    sod_proc = subprocess.run(
        [
            *relman_base,
            "verify",
            "import-proof",
            "--receipt",
            str(receipt_path),
            "--cr",
            "42",
            "--verifier",
            "dev-alice",
            "--author",
            "dev-alice",
            "--forge",
            "github",
            "--host",
            "github.ibm.com",
            "--repo",
            "org/sample-app",
            "--data-dir",
            str(data_dir),
        ],
        cwd=str(RELMAN_DIR),
        capture_output=True,
        text=True,
        encoding="utf-8",
    )
    assert sod_proc.returncode != 0

    # relman validate --proof-receipt must convert receipt into ValidationReport JSON.
    val_proc = subprocess.run(
        [*relman_base, "validate", "--proof-receipt", str(receipt_path), "--json"],
        cwd=str(RELMAN_DIR),
        capture_output=True,
        text=True,
        encoding="utf-8",
    )
    assert val_proc.returncode == 0, f"relman validate failed:\n{val_proc.stdout}\n{val_proc.stderr}"
    val_report = json.loads(val_proc.stdout)
    assert val_report["overallVerdict"] == "PASS"
    assert val_report["overallLevel"] == receipt["overall_level"]
    assert any(p["name"] == "lab:code" for p in val_report["probes"])


def test_m2_e2e_gateway_ask_redacts_and_fails_closed(tmp_path: Path) -> None:
    req = {
        "schema_version": "gateway-ask.v1",
        "request_id": "gw-e2e-01",
        "role": "review",
        "min_tier": "T0_LOCAL",
        "max_tier": "T2_ENTERPRISE",
        "task_kind": "interrogate_diff_claim",
        "context_files": [
            {
                "path": "auth.py",
                "snippet": "SECRET = 'ghp_1234567890abcdef1234567890abcdef1234'\n",
            }
        ],
        "prompt_template_id": "relman.interrogate.v1",
        "budget": {"max_tokens": 1024, "timeout_sec": 30},
    }
    env = _testagent_env(tmp_path, extra={"TESTAGENT_GATEWAY_MOCK_RESPONSE": '{"candidates": []}'})
    ok_proc = subprocess.run(
        [sys.executable, "-m", "testagent.cli", "gateway", "ask", "--stdin-json"],
        cwd=str(tmp_path),
        env=env,
        input=json.dumps(req),
        capture_output=True,
        text=True,
        encoding="utf-8",
    )
    assert ok_proc.returncode == 0, f"gateway ask failed:\n{ok_proc.stdout}\n{ok_proc.stderr}"
    resp = json.loads(ok_proc.stdout)
    assert resp["schema_version"] == "gateway-ask.v1"
    assert resp["status"] == "ok"
    assert resp["egress_audit"]["files_sent"] == 1
    assert resp["egress_audit"]["redacted_counts"].get("secret", 0) >= 1
    assert resp["rehydrated_output"] == '{"candidates": []}'

    bad_req = dict(req, schema_version="gateway-ask.v99")
    bad_proc = subprocess.run(
        [sys.executable, "-m", "testagent.cli", "gateway", "ask", "--stdin-json"],
        cwd=str(tmp_path),
        env=env,
        input=json.dumps(bad_req),
        capture_output=True,
        text=True,
        encoding="utf-8",
    )
    assert bad_proc.returncode == 2


def test_m3_e2e_lab_telemetry_ingested_into_unified_sim(tmp_path: Path) -> None:
    import hashlib
    import math

    def _canon(v):
        if isinstance(v, bool):
            return v
        if isinstance(v, float) and math.isfinite(v) and v.is_integer():
            return int(v)
        if isinstance(v, dict):
            return {str(k): _canon(val) for k, val in v.items()}
        if isinstance(v, list):
            return [_canon(val) for val in v]
        return v

    receipt = {
        "schema_version": "proof-receipt.v1",
        "receipt_id": "rcpt-m3-sim-01",
        "producer": {"name": "testagent", "version": "1.4.0", "mode": "standard"},
        "target": {
            "name": "sim-target",
            "repo_fingerprint": "sha256:" + "1" * 64,
            "head_sha": "a1b2c3d4e5f60718293a4b5c6d7e8f9012345678",
            "patch_id": "9f8e7d6c5b4a32109876543210fedcba01234567",
        },
        "triage": {"rigor": "production", "traits": ["+code"]},
        "overall_level": "verifier-failed",
        "overall_verdict": "FAIL",
        "summary": "Lab detected recurring flaky timeout and broken invariant.",
        "checks": {"code": {"verdict": "FAIL", "passed": 4, "failed": 1, "skipped": 0}},
        "evidence_paths": ["runs/r1/report.json"],
        "artifact_hashes": {"report.json": "a" * 64},
        "telemetry": {
            "dead_end_count": 2,
            "broken_invariants": 1,
            "cross_model_drift_count": 0,
            "standing_rules_active": 1,
            "top_failure_taxonomy": "flaky_timeout",
        },
        "generated_at": "2026-12-06T12:15:00Z",
    }
    raw_no_hash = json.dumps(_canon(receipt), sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode("utf-8")
    receipt["receipt_sha256"] = hashlib.sha256(raw_no_hash).hexdigest()

    receipt_path = tmp_path / "sim_receipt.json"
    receipt_path.write_text(json.dumps(receipt), encoding="utf-8")

    relman_base = _relman_cmd()
    data_dir = tmp_path / "relman_sim_data"
    imp = subprocess.run(
        [
            *relman_base,
            "verify",
            "import-proof",
            "--receipt",
            str(receipt_path),
            "--cr",
            "77",
            "--verifier",
            "qa-lab",
            "--author",
            "dev-bob",
            "--forge",
            "github",
            "--host",
            "github.ibm.com",
            "--repo",
            "org/sim-target",
            "--data-dir",
            str(data_dir),
            "--json",
        ],
        cwd=str(RELMAN_DIR),
        capture_output=True,
        text=True,
        encoding="utf-8",
    )
    assert imp.returncode == 0, f"import-proof failed:\n{imp.stdout}\n{imp.stderr}"

    sim_q = subprocess.run(
        [
            *relman_base,
            "evolve",
            "sim",
            "query",
            "--data-dir",
            str(data_dir),
            "--surface",
            "policy",
            "--json",
        ],
        cwd=str(RELMAN_DIR),
        capture_output=True,
        text=True,
        encoding="utf-8",
    )
    assert sim_q.returncode == 0, f"evolve sim query failed:\n{sim_q.stdout}\n{sim_q.stderr}"
    sim_res = json.loads(sim_q.stdout)
    assert len(sim_res["clusters"]) == 1
    assert sim_res["clusters"][0]["mistakeClass"] == "flaky_timeout"
    assert sim_res["clusters"][0]["occurrences"] == 1
