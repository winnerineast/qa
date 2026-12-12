"""SARIF 2.1.0 report exporter and baseline-aware CI gate evaluation."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any, Sequence

from testagent.contracts import Finding, Severity
from testagent.probes.base import ProbeOutcome
from testagent.store.db import FindingsStore

SARIF_SCHEMA_URI = "https://json.schemastore.org/sarif-2.1.0.json"

_SEV_RANK: dict[str, int] = {
    "critical": 4,
    "high": 3,
    "medium": 2,
    "low": 1,
}

_SUPPRESSED_LIFECYCLES = frozenset({"wont_fix", "false_positive"})
_EXEMPT_GATE_LIFECYCLES = frozenset({"wont_fix", "verified_fixed", "false_positive", "fixed"})


def _severity_to_sarif_level(severity: Severity) -> str:
    if severity in ("critical", "high"):
        return "error"
    if severity == "medium":
        return "warning"
    return "note"


def _finding_artifact_uri(finding: Finding) -> str:
    raw = (finding.path or "").strip()
    if raw:
        cleaned = raw.lstrip("/")
        return cleaned if cleaned else "ui/root"
    return f"probe/{finding.probe}"


def build_sarif_log(
    outcomes: Sequence[ProbeOutcome],
    *,
    store: FindingsStore | None = None,
) -> dict[str, Any]:
    """Serialize probe findings into a SARIF 2.1.0 document compatible with parse_sarif."""
    rules_map: dict[str, dict[str, Any]] = {}
    results: list[dict[str, Any]] = []

    for outcome in outcomes:
        for finding in outcome.findings:
            rule_id = (finding.rule_id or finding.probe or "testagent_finding").strip()
            if rule_id not in rules_map:
                rules_map[rule_id] = {
                    "id": rule_id,
                    "name": rule_id,
                    "shortDescription": {"text": finding.title[:160]},
                }

            detail = finding.evidence[0].detail if finding.evidence else ""
            msg_text = finding.title if not detail else f"{finding.title} ({detail})"
            start_line = max(1, int(finding.line_start or 1))
            end_line = max(start_line, int(finding.line_end or start_line))

            result_obj: dict[str, Any] = {
                "ruleId": rule_id,
                "level": _severity_to_sarif_level(finding.severity),
                "message": {"text": msg_text},
                "locations": [
                    {
                        "physicalLocation": {
                            "artifactLocation": {"uri": _finding_artifact_uri(finding)},
                            "region": {"startLine": start_line, "endLine": end_line},
                        }
                    }
                ],
                "partialFingerprints": {"primaryLocationLineHash": finding.fingerprint},
                "properties": {
                    "probe": finding.probe,
                    "category": finding.category,
                    "severity": finding.severity,
                    "status": finding.status,
                },
            }

            if store is not None:
                row = store.get_finding_row(finding.fingerprint)
                if row is not None and row.get("lifecycle") in _SUPPRESSED_LIFECYCLES:
                    result_obj["suppressions"] = [{"kind": "inSource", "status": "accepted"}]

            results.append(result_obj)

    return {
        "$schema": SARIF_SCHEMA_URI,
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "TestAgent",
                        "informationUri": "https://github.com/testagent",
                        "rules": list(rules_map.values()),
                    }
                },
                "results": results,
            }
        ],
    }


def write_sarif_report(
    path: Path,
    outcomes: Sequence[ProbeOutcome],
    *,
    store: FindingsStore | None = None,
) -> Path:
    """Write SARIF 2.1.0 JSON (UTF-8 without BOM) to `path`."""
    out_path = Path(path)
    out_path.parent.mkdir(parents=True, exist_ok=True)
    doc = build_sarif_log(outcomes, store=store)
    out_path.write_text(json.dumps(doc, indent=2) + "\n", encoding="utf-8")
    return out_path


def compute_ci_gate_exit_code(
    findings: Sequence[Finding],
    store: FindingsStore | None,
    *,
    fail_on: Severity | None,
) -> int:
    """Return 1 if any non-suppressed proven or corroborated finding meets `fail_on` severity, else 0."""
    if fail_on is None:
        return 0
    threshold = _SEV_RANK[fail_on]
    for finding in findings:
        if finding.status not in ("proven", "corroborated"):
            continue
        if _SEV_RANK.get(finding.severity, 0) < threshold:
            continue
        lifecycle = "new"
        if store is not None:
            row = store.get_finding_row(finding.fingerprint)
            if row is not None:
                lifecycle = str(row.get("lifecycle") or "new")
        if lifecycle in _EXEMPT_GATE_LIFECYCLES:
            continue
        return 1
    return 0
