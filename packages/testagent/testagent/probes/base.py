"""Base probe contracts, context, outcome, and deterministic fingerprinting."""

from __future__ import annotations

from dataclasses import dataclass, field
import hashlib
from pathlib import Path
from typing import Any, Literal, Protocol

from pydantic import BaseModel, ConfigDict, Field

from testagent.contracts import Finding, TargetProfile, Tier
from testagent.store.db import FindingsStore

ProbeStatus = Literal["ok", "tool_unavailable", "skipped_by_policy", "error"]


def make_fingerprint(
    probe: str,
    rule_id: str | None,
    path: str | None,
    symbol: str | None,
) -> str:
    """Compute a stable 16-hex finding fingerprint."""
    material = f"{probe}|{rule_id or ''}|{path or ''}|{symbol or ''}"
    return hashlib.sha256(material.encode("utf-8", errors="replace")).hexdigest()[:16]


@dataclass
class ProbeContext:
    """Shared execution context passed to deterministic and model-backed probes."""

    profile: TargetProfile
    exec_dir: Path
    target_sha: str
    run_id: str
    store: FindingsStore
    router: Any = None
    rehydrator: Any = None
    min_tier: Tier = Tier.T0_LOCAL
    max_tier: Tier = Tier.T0_LOCAL
    diff_range: str | None = None
    diff_only: bool = False
    candidate_findings: list[Finding] = field(default_factory=list)
    max_files: int = 8


class ProbeOutcome(BaseModel):
    """Structured result emitted by a single probe run."""

    model_config = ConfigDict(extra="forbid")

    probe: str
    status: ProbeStatus
    findings: list[Finding] = Field(default_factory=list)
    summary: dict[str, Any] = Field(default_factory=dict)


class Probe(Protocol):
    """Protocol for all TestAgent probes."""

    name: str

    def run(self, ctx: ProbeContext) -> ProbeOutcome:
        ...
