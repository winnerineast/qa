"""Generic target adapter for repositories without custom claim trackers."""

from __future__ import annotations

from pathlib import Path

from testagent.contracts import TargetProfile
from testagent.targets.base import TrackedClaim


class GenericTargetAdapter:
    """Fallback adapter returning no tracked claims when no convention tracker applies."""

    def load_all_claims(
        self,
        repo: Path,
        profile: TargetProfile,
        *,
        rev: str = "HEAD",
    ) -> list[TrackedClaim]:
        return []

    def load_unverified_claims(
        self,
        repo: Path,
        profile: TargetProfile,
        *,
        rev: str = "HEAD",
    ) -> list[TrackedClaim]:
        return []

    def parse_test_output(self, output: str) -> tuple[int, int] | None:
        return None
