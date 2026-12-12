"""Filtered, audited, `.git`-less workspace staged for agent CLI execution."""

from __future__ import annotations

from pathlib import Path
from typing import Mapping
import uuid

from testagent.contracts import Tier
from testagent.paths import get_testagent_home
from testagent.privacy.auditor import EgressAuditor
from testagent.privacy.pipeline import DeniedFile, FilterPipeline, PreparedFile
from testagent.sandbox.workspace import rmtree_safe


class ModelWorkspace:
    """Context manager staging privacy-filtered files into a `.git`-less temporary dir."""

    def __init__(
        self,
        *,
        files: Mapping[str, str],
        pipeline: FilterPipeline,
        auditor: EgressAuditor,
        tier: Tier,
        endpoint_id: str | None = None,
        keep: bool = False,
    ) -> None:
        self.files = dict(files)
        self.pipeline = pipeline
        self.auditor = auditor
        self.tier = tier
        self.endpoint_id = endpoint_id
        self.keep = keep
        self.dir = get_testagent_home() / "mw" / uuid.uuid4().hex[:8]
        self.files_sent: int = 0
        self.files_denied: int = 0
        self.denied_paths: list[str] = []
        self.spans_by_category: dict[str, int] = {}
        self.redacted_paths: dict[str, str] = {}

    def __enter__(self) -> Path:
        root_res = self.dir.resolve()
        self.dir.mkdir(parents=True, exist_ok=True)
        try:
            prepared: list[PreparedFile] = []
            merged_originals: dict[str, set[str]] = {}
            for rel, content in self.files.items():
                outcome = self.pipeline.prepare_file(
                    rel,
                    content,
                    self.tier,
                    endpoint_id=self.endpoint_id,
                )
                if isinstance(outcome, DeniedFile):
                    self.files_denied += 1
                    self.denied_paths.append(rel)
                    continue
                prepared.append(outcome)
                self.files_sent += 1
                self.redacted_paths[rel] = outcome.redacted_relpath
                for cat, cnt in outcome.spans_by_category.items():
                    self.spans_by_category[cat] = self.spans_by_category.get(cat, 0) + cnt
                for cat, origs in outcome.replaced_originals.items():
                    merged_originals.setdefault(cat, set()).update(origs)

            for pf in prepared:
                self.auditor.check(
                    pf.text,
                    self.tier,
                    endpoint_id=self.endpoint_id,
                    replaced_originals=merged_originals,
                    denied_paths=self.denied_paths,
                )
                dest = (root_res / pf.redacted_relpath).resolve()
                if root_res not in dest.parents:
                    raise ValueError(f"Escaped workspace path: {pf.redacted_relpath}")
                dest.parent.mkdir(parents=True, exist_ok=True)
                dest.write_text(pf.text, encoding="utf-8")

            if (self.dir / ".git").exists():
                raise RuntimeError("ModelWorkspace must never contain a .git directory")
            return self.dir
        except Exception:
            if not self.keep:
                rmtree_safe(self.dir)
            raise

    def __exit__(self, *args: object) -> None:
        if not self.keep:
            rmtree_safe(self.dir)
