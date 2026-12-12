"""Stdlib SARIF 2.1.0 and standard compiler-diagnostic parsers."""

from __future__ import annotations

import json
from pathlib import Path
import re
from urllib.parse import unquote, urlparse

from pydantic import BaseModel, ConfigDict

from testagent.contracts import FindingCategory, Severity
from testagent.privacy.classify import normalize_relpath

_WIN_LEADING_SLASH_DRIVE_RE = re.compile(r"^/[A-Za-z]:")
_COLON_DIAG_RE = re.compile(
    r"^\s*(?P<path>(?:[A-Za-z]:[\\/])?[^:\r\n]+?):(?P<line>\d+)(?::(?P<col>\d+))?:\s*(?P<msg>.+?)\s*$"
)
_PAREN_DIAG_RE = re.compile(
    r"^\s*(?P<path>(?:[A-Za-z]:[\\/])?[^(\r\n]+?)\((?P<line>\d+)(?:,\d+)?\):\s*(?P<sev>error|warning|info)\s+(?P<code>[A-Za-z0-9_-]+):\s*(?P<msg>.+?)\s*$",
    re.IGNORECASE,
)


class NormalizedDiagnostic(BaseModel):
    """Protocol-independent static finding emitted by SARIF or compiler diagnostics."""

    model_config = ConfigDict(extra="forbid")

    path: str
    line_start: int
    line_end: int
    rule_id: str
    severity: Severity
    category: FindingCategory
    message: str
    tool: str


def _normalize_diagnostic_path(raw_uri: str, exec_dir: Path) -> str:
    """Convert a SARIF URI or compiler path into a normalized repo-relative POSIX path."""
    txt = unquote(raw_uri.strip())
    if txt.startswith("file://"):
        parsed = urlparse(txt)
        p = unquote(parsed.path or "")
        if _WIN_LEADING_SLASH_DRIVE_RE.match(p):
            p = p[1:]
        txt = p

    exec_resolved = exec_dir.resolve()
    cand = Path(txt)
    if cand.is_absolute():
        try:
            return normalize_relpath(str(cand.resolve().relative_to(exec_resolved)))
        except ValueError:
            return normalize_relpath(txt)
    return normalize_relpath(txt)


def _sarif_level_to_sev_cat(level: str) -> tuple[Severity, FindingCategory]:
    lvl = level.strip().lower()
    if lvl == "error":
        return "high", "bug"
    if lvl == "warning":
        return "medium", "rule_violation"
    return "low", "rule_violation"


def parse_sarif(text: str, exec_dir: Path) -> list[NormalizedDiagnostic]:
    """Parse a SARIF 2.1.0 JSON string into normalized diagnostics."""
    doc = json.loads(text)
    if not isinstance(doc, dict):
        raise ValueError("Expected top-level JSON object in SARIF payload")
    runs = doc.get("runs")
    if not isinstance(runs, list):
        raise ValueError("Expected 'runs' array in SARIF payload")

    out: list[NormalizedDiagnostic] = []
    for run_obj in runs:
        if not isinstance(run_obj, dict):
            continue
        driver_info = ((run_obj.get("tool") or {}).get("driver") or {}) if isinstance(run_obj.get("tool"), dict) else {}
        tool_name = str(driver_info.get("name") or "sarif").strip() or "sarif"
        results = run_obj.get("results") or []
        if not isinstance(results, list):
            continue

        for item in results:
            if not isinstance(item, dict):
                continue
            rule_id = str(item.get("ruleId") or "sarif").strip() or "sarif"
            msg_obj = item.get("message") or {}
            msg = str(msg_obj.get("text") or "").strip() if isinstance(msg_obj, dict) else str(msg_obj).strip()
            level = str(item.get("level") or "warning")
            sev, cat = _sarif_level_to_sev_cat(level)

            locs = item.get("locations") or []
            raw_uri = ""
            line_start = 1
            line_end = 1
            if isinstance(locs, list) and locs and isinstance(locs[0], dict):
                phys = locs[0].get("physicalLocation") or {}
                if isinstance(phys, dict):
                    art = phys.get("artifactLocation") or {}
                    if isinstance(art, dict):
                        raw_uri = str(art.get("uri") or "")
                    reg = phys.get("region") or {}
                    if isinstance(reg, dict):
                        line_start = max(1, int(reg.get("startLine") or 1))
                        line_end = max(line_start, int(reg.get("endLine") or line_start))

            norm_path = _normalize_diagnostic_path(raw_uri, exec_dir) if raw_uri else ""
            if not norm_path:
                continue
            out.append(
                NormalizedDiagnostic(
                    path=norm_path,
                    line_start=line_start,
                    line_end=line_end,
                    rule_id=rule_id,
                    severity=sev,
                    category=cat,
                    message=msg,
                    tool=tool_name,
                )
            )
    return out


def parse_compiler_diagnostics(
    text: str,
    exec_dir: Path,
    *,
    tool: str = "compiler",
) -> list[NormalizedDiagnostic]:
    """Parse standard `path:line[:col]: message` and `path(line,col): level code: msg` lines."""
    out: list[NormalizedDiagnostic] = []
    seen: set[tuple[str, int, str]] = set()
    for raw_ln in text.splitlines():
        line = raw_ln.strip()
        if not line or line.startswith("#"):
            continue

        m_paren = _PAREN_DIAG_RE.match(line)
        if m_paren:
            norm_path = _normalize_diagnostic_path(m_paren.group("path"), exec_dir)
            ln_no = max(1, int(m_paren.group("line")))
            sev_raw = m_paren.group("sev").lower()
            code = m_paren.group("code")
            msg = m_paren.group("msg").strip()
            sev: Severity = "high" if sev_raw == "error" else ("medium" if sev_raw == "warning" else "low")
            cat: FindingCategory = "bug" if sev == "high" else "rule_violation"
            key = (norm_path, ln_no, f"{code}:{msg}")
            if norm_path and key not in seen:
                seen.add(key)
                out.append(
                    NormalizedDiagnostic(
                        path=norm_path,
                        line_start=ln_no,
                        line_end=ln_no,
                        rule_id=code,
                        severity=sev,
                        category=cat,
                        message=msg,
                        tool=tool,
                    )
                )
            continue

        m_col = _COLON_DIAG_RE.match(line)
        if m_col:
            raw_p = m_col.group("path")
            if "://" in raw_p or raw_p.startswith("http"):
                continue
            norm_path = _normalize_diagnostic_path(raw_p, exec_dir)
            ln_no = max(1, int(m_col.group("line")))
            msg = m_col.group("msg").strip()
            lower_msg = msg.lower()
            if lower_msg.startswith("warning:"):
                sev = "medium"
                cat = "rule_violation"
            elif lower_msg.startswith("error:") or "syntax error" in lower_msg or "undefined:" in lower_msg or "cannot " in lower_msg:
                sev = "high"
                cat = "bug"
            else:
                sev = "medium"
                cat = "rule_violation"
            key = (norm_path, ln_no, msg)
            if norm_path and key not in seen:
                seen.add(key)
                out.append(
                    NormalizedDiagnostic(
                        path=norm_path,
                        line_start=ln_no,
                        line_end=ln_no,
                        rule_id=tool,
                        severity=sev,
                        category=cat,
                        message=msg,
                        tool=tool,
                    )
                )
    return out
