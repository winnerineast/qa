"""Signed zero-content proof-receipt.v1 emitter for downstream verification gates."""

from __future__ import annotations

from collections import Counter
import hashlib
import json
import math
from pathlib import Path
import re
import subprocess
from typing import Any, Sequence

from testagent.contracts import utc_now_iso
from testagent.feedback.process_advisor import load_standing_rules
from testagent.probes.base import ProbeOutcome
from testagent.store import FindingsStore

SCHEMA_VERSION = "proof-receipt.v1"
PRODUCER_VERSION = "1.4.0"
_HEX_SHA_RE = re.compile(r"^[0-9a-fA-F]{7,64}$")
_PATCH_ID_RE = re.compile(r"^[0-9a-fA-F]{40}$")


def _normalize_for_canonical_json(value: Any) -> Any:
    """Normalize integral floats (e.g. 0.0 -> 0) so Python and Go JSON hashes match byte-for-byte."""
    if isinstance(value, bool):
        return value
    if isinstance(value, float):
        if math.isfinite(value) and value.is_integer():
            return int(value)
        return value
    if isinstance(value, dict):
        return {str(k): _normalize_for_canonical_json(v) for k, v in value.items()}
    if isinstance(value, (list, tuple)):
        return [_normalize_for_canonical_json(v) for v in value]
    return value


def compute_receipt_sha256(receipt: dict[str, Any]) -> str:
    """Compute canonical SHA-256 hex digest over all receipt fields except `receipt_sha256`."""
    body = {k: v for k, v in receipt.items() if k != "receipt_sha256"}
    normalized = _normalize_for_canonical_json(body)
    canonical = json.dumps(normalized, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode("utf-8")
    return hashlib.sha256(canonical).hexdigest()


def compute_git_patch_id(repo_path: Path, rev: str) -> str:
    """Compute stable git patch-id for `rev` read-only, with deterministic SHA-256 fallback."""
    fallback = hashlib.sha256(f"empty:{rev}".encode("utf-8")).hexdigest()
    try:
        diff_proc = subprocess.run(
            ["git", "-C", str(repo_path), "show", "--format=", rev],
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=15,
            check=False,
        )
        if diff_proc.returncode != 0 or not diff_proc.stdout.strip():
            return fallback
        pid_proc = subprocess.run(
            ["git", "patch-id", "--stable"],
            input=diff_proc.stdout,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=15,
            check=False,
        )
        if pid_proc.returncode != 0 or not pid_proc.stdout.strip():
            return fallback
        first_token = pid_proc.stdout.strip().split()[0]
        if _PATCH_ID_RE.match(first_token):
            return first_token.lower()
    except (OSError, subprocess.SubprocessError):
        return fallback
    return fallback


def _probe_verdict(out: ProbeOutcome) -> str:
    if out.status == "error":
        return "FAIL"
    if out.status in {"skipped_by_policy", "tool_unavailable"}:
        return "SKIPPED"
    if any(f.severity in {"critical", "high"} and f.status in {"proven", "corroborated"} for f in out.findings):
        return "FAIL"
    if out.findings:
        return "PASS+NOTES"
    return "PASS"


def derive_overall_level_and_verdict(
    outcomes: Sequence[ProbeOutcome],
    final_status: str,
    gate_rc: int,
) -> tuple[str, str]:
    """Map probe outcomes and CI gate exit code into contract-valid overall level and verdict."""
    if final_status == "error":
        return "verifier-blocked", "FAIL"
    if gate_rc != 0 or any(o.status == "error" for o in outcomes):
        return "verifier-failed", "FAIL"

    by_name = {o.probe: o for o in outcomes}
    ui_out = by_name.get("ui_smoke")
    if ui_out is not None and ui_out.status == "ok":
        verdict = "PASS+NOTES" if ui_out.findings else "PASS"
        return "live-ui-verified", verdict

    ran_ok = [o for o in outcomes if o.status == "ok"]
    if ran_ok:
        verdict = "PASS+NOTES" if any(o.findings for o in ran_ok) else "PASS"
        return "unit-test-verified", verdict

    return "verifier-blocked", "SKIPPED"


def _file_sha256(path: Path) -> str | None:
    if not path.is_file():
        return None
    h = hashlib.sha256()
    with path.open("rb") as fh:
        while True:
            chunk = fh.read(65536)
            if not chunk:
                break
            h.update(chunk)
    return h.hexdigest()


def collect_store_telemetry(store: FindingsStore, target_name: str) -> dict[str, Any]:
    """Summarize zero-content local ledger counters for unified control-plane SIM rollup."""
    dead_ends = store.list_dead_ends(status="active", limit=200)
    broken_invariants = store.list_invariants(status="invariant_broken_needs_decision", limit=200)
    drifted = store.list_causal_memory(status="cross_model_unverified", limit=200)
    standing = load_standing_rules(target_name)
    active_rules = sum(1 for r in standing if r.status == "approved")

    taxonomies = Counter(
        str(row.get("failure_taxonomy") or "").strip()
        for row in dead_ends
        if str(row.get("failure_taxonomy") or "").strip()
    )
    top_tax = taxonomies.most_common(1)[0][0] if taxonomies else ""
    return {
        "dead_end_count": len(dead_ends),
        "broken_invariants": len(broken_invariants),
        "cross_model_drift_count": len(drifted),
        "standing_rules_active": active_rules,
        "top_failure_taxonomy": top_tax,
    }


def build_proof_receipt(
    *,
    run_id: str,
    target_name: str,
    repo_path: Path,
    head_sha: str,
    mode: str,
    rigor: str,
    traits: Sequence[str],
    outcomes: Sequence[ProbeOutcome],
    final_status: str,
    gate_rc: int,
    report_json_path: Path | None = None,
    sarif_path: Path | None = None,
    patch_id: str | None = None,
    generated_at: str | None = None,
    telemetry: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Construct and sign a zero-content `proof-receipt.v1` JSON payload."""
    normalized_sha = head_sha.strip()
    if not _HEX_SHA_RE.match(normalized_sha):
        normalized_sha = hashlib.sha256(normalized_sha.encode("utf-8")).hexdigest()[:40]

    resolved_patch_id = patch_id or compute_git_patch_id(repo_path, head_sha)
    repo_fp = f"sha256:{hashlib.sha256(str(repo_path.resolve()).encode('utf-8')).hexdigest()}"
    overall_level, overall_verdict = derive_overall_level_and_verdict(outcomes, final_status, gate_rc)

    by_name = {o.probe: o for o in outcomes}
    checks: dict[str, Any] = {}

    if "test_suite" in by_name:
        ts = by_name["test_suite"]
        checks["code"] = {
            "verdict": _probe_verdict(ts),
            "passed": int(ts.summary.get("passed") or 0),
            "failed": int(ts.summary.get("failed") or 0),
            "skipped": int(ts.summary.get("skipped") or 0),
        }
    elif "static_lint" in by_name:
        sl = by_name["static_lint"]
        checks["code"] = {
            "verdict": _probe_verdict(sl),
            "passed": 1 if sl.status == "ok" and not sl.findings else 0,
            "failed": len(sl.findings),
            "skipped": 1 if sl.status != "ok" else 0,
        }

    if "ui_smoke" in by_name and by_name["ui_smoke"].status == "ok":
        ui_out = by_name["ui_smoke"]
        checks["ui"] = {
            "verdict": _probe_verdict(ui_out),
            "routes_covered": int(ui_out.summary.get("routes_swept") or 0),
            "visual_diff_pixels": int(ui_out.summary.get("visual_regressions") or 0),
            "rbac_enforced": bool(ui_out.summary.get("rbac_checked")),
        }

    if "arch_audit" in by_name and by_name["arch_audit"].status == "ok":
        arch_out = by_name["arch_audit"]
        metrics = arch_out.summary.get("metrics") or {}
        fr_status = str(arch_out.summary.get("fr_matrix_status") or "ok")
        cycles = int(metrics.get("cycle_count") or metrics.get("cycles") or 0)
        checks["arch"] = {
            "verdict": _probe_verdict(arch_out),
            "cycles": cycles,
            "fr_ok": cycles == 0 and fr_status not in {"coupled", "fail", "error"},
            "entropy_delta": float(arch_out.summary.get("entropy_delta") or 0.0),
        }

    evidence_paths: list[str] = []
    artifact_hashes: dict[str, str] = {}
    for label, p in (("report.json", report_json_path), ("report.sarif", sarif_path)):
        if p is not None and p.is_file():
            digest = _file_sha256(p)
            if digest is not None:
                artifact_hashes[label] = digest
                evidence_paths.append(str(p))

    ok_probes = sum(1 for o in outcomes if o.status == "ok")
    summary = (
        f"TestAgent {mode} check ({run_id}): {ok_probes}/{len(outcomes)} probe(s) ok, "
        f"overall_level={overall_level}, verdict={overall_verdict}."
    )

    receipt: dict[str, Any] = {
        "schema_version": SCHEMA_VERSION,
        "receipt_id": run_id,
        "producer": {
            "name": "testagent",
            "version": PRODUCER_VERSION,
            "mode": mode,
        },
        "target": {
            "name": target_name,
            "repo_fingerprint": repo_fp,
            "head_sha": normalized_sha,
            "patch_id": resolved_patch_id,
        },
        "triage": {
            "rigor": rigor,
            "traits": [f"+{t}" if not str(t).startswith("+") else str(t) for t in traits],
        },
        "overall_level": overall_level,
        "overall_verdict": overall_verdict,
        "summary": summary,
        "checks": checks,
        "evidence_paths": evidence_paths,
        "artifact_hashes": artifact_hashes,
        "generated_at": generated_at or utc_now_iso(),
    }
    if telemetry is not None:
        receipt["telemetry"] = telemetry
    receipt["receipt_sha256"] = compute_receipt_sha256(receipt)
    return receipt


def write_proof_receipt(out_path: Path, receipt: dict[str, Any]) -> Path:
    """Write `proof-receipt.v1` JSON UTF-8 without BOM."""
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(json.dumps(receipt, indent=2) + "\n", encoding="utf-8")
    return out_path
