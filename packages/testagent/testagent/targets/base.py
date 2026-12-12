"""Target adapter protocol and data models."""

from __future__ import annotations

from pathlib import Path
from typing import Protocol

from pydantic import BaseModel, ConfigDict, Field

from testagent.contracts import TargetProfile


class TrackedClaim(BaseModel):
    """Normalized representation of one tracked claim/item in a target repository."""

    model_config = ConfigDict(extra="forbid")

    claim_id: str
    title: str
    status: str
    commits: list[str] = Field(default_factory=list)
    declared_files: list[str] = Field(default_factory=list)
    declared_tests: list[str] = Field(default_factory=list)
    brief_path: str | None = None
    raw_row: str = ""


class TargetAdapter(Protocol):
    """Protocol for reading tracked claims/items from a target repository."""

    def load_all_claims(
        self,
        repo: Path,
        profile: TargetProfile,
        *,
        rev: str = "HEAD",
    ) -> list[TrackedClaim]:
        ...

    def load_unverified_claims(
        self,
        repo: Path,
        profile: TargetProfile,
        *,
        rev: str = "HEAD",
    ) -> list[TrackedClaim]:
        ...

    def parse_test_output(self, output: str) -> tuple[int, int] | None:
        ...
