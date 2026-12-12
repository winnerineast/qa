"""Fail-closed pre-egress payload auditor and router EgressGuard."""

from __future__ import annotations

import re
from typing import Callable, Sequence

from testagent.contracts import (
    AuditBlocked,
    EgressDenied,
    EgressLedgerRecord,
    ModelEndpoint,
    ModelTask,
    PresidioUnavailable,
    Tier,
)
from testagent.gateway.router import PreparedTask
from testagent.languages import extract_header_excerpt
from testagent.privacy.filters.base import FilterContext
from testagent.privacy.filters.presidio_filter import (
    _NRIC_RE,
    get_presidio_analyzer,
    is_valid_sg_nric_fin,
)
from testagent.privacy.filters.secret import SecretFilter
from testagent.privacy.matrix import PermissionMatrix
from testagent.privacy.pipeline import DeniedFile, FilterPipeline, PreparedFile
from testagent.store.db import FindingsStore

_HIGH_PRECISION_PII_ENTITIES = ("EMAIL_ADDRESS", "PHONE_NUMBER", "CREDIT_CARD", "IBAN_CODE")
_HIGH_PRECISION_INFRA_ENTITIES = ("IP_ADDRESS", "CIDR")


def _window_text_by_lines_with_start(
    text: str, *, max_chars: int, focus_line: int | None
) -> tuple[str, str, int]:
    """Slice `text` strictly on full-line boundaries centered on `focus_line`, returning 1-based start."""
    lines = text.splitlines(keepends=True)
    total = len(lines)
    if total == 0:
        return text, "L0-L0/0", 1
    center = max(0, min(total - 1, (focus_line or 1) - 1))
    lo = center
    hi = center + 1
    cur = len(lines[center])
    grew = True
    while grew:
        grew = False
        if lo > 0 and cur + len(lines[lo - 1]) <= max_chars:
            lo -= 1
            cur += len(lines[lo])
            grew = True
        if hi < total and cur + len(lines[hi]) <= max_chars:
            cur += len(lines[hi])
            hi += 1
            grew = True
    return "".join(lines[lo:hi]), f"L{lo + 1}-L{hi}/{total}", lo + 1


def _window_text_by_lines(text: str, *, max_chars: int, focus_line: int | None) -> tuple[str, str]:
    """Slice `text` strictly on full-line boundaries centered on `focus_line`."""
    win, note, _ = _window_text_by_lines_with_start(text, max_chars=max_chars, focus_line=focus_line)
    return win, note


class EgressAuditor:
    """Final fail-closed content scan before any payload leaves T0/T1."""

    def __init__(
        self,
        *,
        matrix: PermissionMatrix,
        wordlist_terms: Sequence[str] = (),
        presidio_model: str = "en_core_web_lg",
    ) -> None:
        self.matrix = matrix
        self.wordlist_terms = list(wordlist_terms)
        self.presidio_model = presidio_model
        self._secret_filter = SecretFilter()

    def check(
        self,
        payload_text: str,
        tier: Tier,
        *,
        endpoint_id: str | None = None,
        replaced_originals: dict[str, set[str]] | None = None,
        denied_paths: Sequence[str] = (),
        image_count: int = 0,
    ) -> None:
        """Raise AuditBlocked if any forbidden original, secret, wordlist, PII, or screenshot remains."""
        if image_count > 0 and self.matrix.level("ui_screenshot", tier, endpoint_id=endpoint_id) == "deny":
            raise AuditBlocked("ui_screenshot", image_count)
        # 1. Replaced originals from the payload's own prepared files.
        originals_map = replaced_originals or {}
        for category, origs in originals_map.items():
            if not origs:
                continue
            if self.matrix.level(category, tier, endpoint_id=endpoint_id) == "raw":
                continue
            min_len = 12 if category == "comment_doc_literal" else 4
            hits = 0
            for orig in origs:
                if len(orig) < min_len:
                    continue
                pat = re.compile(rf"(?<![A-Za-z0-9_]){re.escape(orig)}(?![A-Za-z0-9_])")
                if pat.search(payload_text):
                    hits += 1
            if hits > 0:
                raise AuditBlocked(category, hits)

        # 2. Hard secret patterns (masked at every tier).
        if self.matrix.level("secret", tier, endpoint_id=endpoint_id) != "raw":
            secret_hits = self._secret_filter.detect(payload_text, "text", FilterContext())
            if secret_hits:
                raise AuditBlocked("secret", len(secret_hits))

        # 3. Custom wordlist terms (whole-word, case-insensitive).
        if self.wordlist_terms and self.matrix.level("business_term", tier, endpoint_id=endpoint_id) != "raw":
            wl_hits = 0
            for term in self.wordlist_terms:
                if len(term) < 2:
                    continue
                pat = re.compile(rf"(?<![A-Za-z0-9]){re.escape(term)}(?![A-Za-z0-9])", re.IGNORECASE)
                if pat.search(payload_text):
                    wl_hits += 1
            if wl_hits > 0:
                raise AuditBlocked("business_term", wl_hits)

        # 4. High-precision pattern-based Presidio re-scan + SG NRIC checksum.
        check_pii = self.matrix.level("pii", tier, endpoint_id=endpoint_id) != "raw"
        check_infra = self.matrix.level("infra_identifier", tier, endpoint_id=endpoint_id) != "raw"
        if check_pii or check_infra:
            entities: list[str] = []
            if check_pii:
                entities.extend(_HIGH_PRECISION_PII_ENTITIES)
                nric_hits = sum(1 for m in _NRIC_RE.finditer(payload_text) if is_valid_sg_nric_fin(m.group(1)))
                if nric_hits > 0:
                    raise AuditBlocked("pii", nric_hits)
            if check_infra:
                entities.extend(_HIGH_PRECISION_INFRA_ENTITIES)
            try:
                analyzer = get_presidio_analyzer(self.presidio_model)
            except PresidioUnavailable as exc:
                raise AuditBlocked("presidio_unavailable", 1, str(exc)) from exc

            results = analyzer.analyze(
                text=payload_text,
                language="en",
                entities=entities,
                score_threshold=0.6,
            )
            if results:
                first = results[0].entity_type
                cat = "infra_identifier" if first in _HIGH_PRECISION_INFRA_ENTITIES else "pii"
                raise AuditBlocked(cat, len(results))

        # 5. Any explicitly denied path leaking into payload text.
        if denied_paths:
            path_hits = sum(1 for dp in denied_paths if dp and dp in payload_text)
            if path_hits > 0:
                raise AuditBlocked("denied_file", path_hits)


class EgressGuard:
    """EgressGuardProtocol implementation wiring FilterPipeline + EgressAuditor + ledger."""

    def __init__(
        self,
        *,
        pipeline: FilterPipeline,
        auditor: EgressAuditor,
        file_reader: Callable[[str], str],
        ledger: FindingsStore | None = None,
        run_id: str = "run_default",
    ) -> None:
        self.pipeline = pipeline
        self.auditor = auditor
        self.file_reader = file_reader
        self.ledger = ledger
        self.run_id = run_id

    def _record_ledger(
        self,
        *,
        endpoint: ModelEndpoint,
        files_sent: int,
        files_denied: int,
        spans_by_category: dict[str, int],
        audit_result: str,
    ) -> None:
        if self.ledger is None:
            return
        self.ledger.record_egress(
            EgressLedgerRecord(
                run_id=self.run_id,
                endpoint_id=endpoint.id,
                tier=endpoint.tier,
                matrix_hash=self.pipeline.matrix.matrix_hash,
                files_sent=files_sent,
                files_denied=files_denied,
                spans_tokenized_by_category=spans_by_category,
                audit_result=audit_result,
            )
        )

    def prepare(self, task: ModelTask, endpoint: ModelEndpoint) -> PreparedTask:
        prepared_files: list[PreparedFile] = []
        denied_files: list[DeniedFile] = []
        merged_spans: dict[str, int] = {}
        merged_originals: dict[str, set[str]] = {}

        for relpath in task.payload_files:
            raw_content = self.file_reader(relpath)
            outcome = self.pipeline.prepare_file(
                relpath,
                raw_content,
                endpoint.tier,
                endpoint_id=endpoint.id,
            )
            if isinstance(outcome, DeniedFile):
                denied_files.append(outcome)
                continue
            prepared_files.append(outcome)
            for k, v in outcome.spans_by_category.items():
                merged_spans[k] = merged_spans.get(k, 0) + v
            for cat, origs in outcome.replaced_originals.items():
                merged_originals.setdefault(cat, set()).update(origs)

        if denied_files:
            reasons: dict[str, int] = {}
            for d in denied_files:
                reasons[d.reason] = reasons.get(d.reason, 0) + 1
            self._record_ledger(
                endpoint=endpoint,
                files_sent=len(prepared_files),
                files_denied=len(denied_files),
                spans_by_category=merged_spans,
                audit_result="denied",
            )
            raise EgressDenied(f"{len(denied_files)} payload file(s) denied: {reasons}")

        if self.pipeline.matrix.level(task.prompt_kind, endpoint.tier, endpoint_id=endpoint.id) == "deny":
            self._record_ledger(
                endpoint=endpoint,
                files_sent=len(prepared_files),
                files_denied=1,
                spans_by_category=merged_spans,
                audit_result=f"blocked:{task.prompt_kind}:1",
            )
            raise EgressDenied(f"Prompt kind '{task.prompt_kind}' denied by policy at {endpoint.tier.name}")

        try:
            filtered_system = (
                self.pipeline.prepare_text(
                    task.system,
                    endpoint.tier,
                    endpoint_id=endpoint.id,
                    kind="test_output",
                )
                if task.system
                else None
            )
            filtered_prompt = self.pipeline.prepare_text(
                task.prompt,
                endpoint.tier,
                endpoint_id=endpoint.id,
                kind=task.prompt_kind,
            )
        except PresidioUnavailable as exc:
            self._record_ledger(
                endpoint=endpoint,
                files_sent=0,
                files_denied=len(task.payload_files),
                spans_by_category=merged_spans,
                audit_result="blocked:presidio_unavailable:1",
            )
            raise EgressDenied(f"Presidio unavailable for prompt filtering: {exc}") from exc

        blocks = [filtered_prompt]
        for pf in prepared_files:
            body_text = pf.text
            header_suffix = ""
            if task.max_file_chars is not None and len(body_text) > task.max_file_chars:
                focus = task.focus_lines.get(pf.relpath)
                if pf.language != "text" and pf.language != "markdown" and task.max_file_chars >= 600:
                    header_budget = min(1600, max(300, task.max_file_chars // 3))
                    body_budget = max(300, task.max_file_chars - header_budget)
                    body_text, range_note, lo_1based = _window_text_by_lines_with_start(
                        body_text, max_chars=body_budget, focus_line=focus
                    )
                    if lo_1based > 1:
                        hdr = extract_header_excerpt(
                            pf.text, pf.language, before_line=lo_1based, max_chars=header_budget
                        )
                        if hdr:
                            body_text = f"{hdr}{body_text}"
                else:
                    body_text, range_note, _ = _window_text_by_lines_with_start(
                        body_text, max_chars=task.max_file_chars, focus_line=focus
                    )
                header_suffix = f" ({range_note})"
            blocks.append(f"\n\n### FILE: {pf.redacted_relpath}{header_suffix}\n{body_text}")
        final_prompt = "".join(blocks)
        audit_text = f"{filtered_system or ''}\n{final_prompt}"

        try:
            self.auditor.check(
                audit_text,
                endpoint.tier,
                endpoint_id=endpoint.id,
                replaced_originals=merged_originals,
                denied_paths=(),
                image_count=len(task.payload_images),
            )
        except AuditBlocked as exc:
            self._record_ledger(
                endpoint=endpoint,
                files_sent=len(prepared_files),
                files_denied=0,
                spans_by_category=merged_spans,
                audit_result=f"blocked:{exc.category}:{exc.count}",
            )
            raise

        self._record_ledger(
            endpoint=endpoint,
            files_sent=len(prepared_files),
            files_denied=0,
            spans_by_category=merged_spans,
            audit_result="ok",
        )
        new_task = task.model_copy(
            update={
                "system": filtered_system,
                "prompt": final_prompt,
                "payload_files": [pf.redacted_relpath for pf in prepared_files],
            }
        )
        return PreparedTask(
            task=new_task,
            matrix_hash=self.pipeline.matrix.matrix_hash,
            stats={"files_sent": len(prepared_files), "spans_by_category": merged_spans},
        )
