"""Privacy filter pipeline orchestrating classification, detection, replacement, and workspaces."""

from __future__ import annotations

from dataclasses import dataclass, field
import hashlib
from pathlib import Path
import re
import shutil
from typing import Sequence

from testagent.contracts import PresidioUnavailable, TargetProfile, Tier
from testagent.languages import CODE_LANGUAGES
from testagent.privacy.classify import classify_file, normalize_relpath
from testagent.privacy.filters.base import Filter, FilterContext, Span
from testagent.privacy.filters.js_treesitter import JsTreeSitterFilter
from testagent.privacy.filters.path import MarkdownProseFilter, make_python_skeleton, pseudonymize_relpath
from testagent.privacy.filters.presidio_filter import PresidioFilter
from testagent.privacy.filters.py_ast import PyAstFilter
from testagent.privacy.filters.secret import SecretFilter
from testagent.privacy.filters.treesitter_filter import TreeSitterLanguageFilter
from testagent.privacy.filters.wordlist import WordlistFilter, load_wordlist
from testagent.privacy.matrix import PermissionMatrix
from testagent.privacy.vault import TokenVault

_SPAN_CATEGORIES_ALWAYS = ("secret", "pii", "infra_identifier", "business_term", "comment_doc_literal")
# Public OSS files are third-party code: keep logic/identifiers/paths raw and filter secrets + business terms only.
_PUBLIC_OSS_SPAN_CATEGORIES = ("secret", "business_term")
_LINEBREAK_CHARS = "\n\r\x0b\x0c\x1c\x1d\x1e\x85\u2028\u2029"
_STR_PREFIX_RE = re.compile(r'^([furbFURB]{0,2})("""|\'\'\'|"|\'|`)([\s\S]*)\2$')


@dataclass
class PreparedFile:
    """Filtered representation of a single file ready for a model tier."""

    relpath: str
    redacted_relpath: str
    text: str
    category: str
    language: str
    spans_by_category: dict[str, int] = field(default_factory=dict)
    detected_by_filter: dict[str, int] = field(default_factory=dict)
    skipped_filters: list[str] = field(default_factory=list)
    replaced_originals: dict[str, set[str]] = field(default_factory=dict)


@dataclass
class DeniedFile:
    """Explicit denial when policy or missing filter prevents sending a file."""

    relpath: str
    reason: str  # "matrix_deny" | "denied_no_filter" | "presidio_unavailable"
    detail: str


@dataclass
class WorkspacePrepStats:
    """Zero-content summary of preparing an entire directory for an endpoint tier."""

    files_sent: int
    files_denied: int
    denied_reasons: dict[str, int]
    spans_by_category: dict[str, int]
    wordlist_notice: str | None = None


def default_filters() -> list[Filter]:
    """Return the standard suite of privacy span detectors."""
    return [
        SecretFilter(),
        WordlistFilter(),
        PresidioFilter(),
        PyAstFilter(),
        JsTreeSitterFilter(),
        TreeSitterLanguageFilter(),
        MarkdownProseFilter(),
    ]


class FilterPipeline:
    """Applies PermissionMatrix decisions using pluggable Filters and TokenVault."""

    def __init__(
        self,
        *,
        matrix: PermissionMatrix,
        vault: TokenVault,
        profile: TargetProfile,
        filters: Sequence[Filter] | None = None,
        project_symbols: set[str] | None = None,
        wordlist_terms: list[str] | None = None,
    ) -> None:
        self.matrix = matrix
        self.vault = vault
        self.profile = profile
        self.filters: list[Filter] = list(filters) if filters is not None else default_filters()
        self.project_symbols = set(project_symbols or set())
        if wordlist_terms is not None:
            self.wordlist_terms = list(wordlist_terms)
            self.wordlist_notice: str | None = None
        else:
            self.wordlist_terms, self.wordlist_notice = load_wordlist(profile.redaction_terms_ref)

    def _has_filter_for(self, category: str, language: str) -> bool:
        for flt in self.filters:
            if category in flt.categories and ("*" in flt.languages or language in flt.languages):
                return True
        return False

    def _get_filters(self, category: str, language: str) -> list[Filter]:
        return [
            flt
            for flt in self.filters
            if category in flt.categories and ("*" in flt.languages or language in flt.languages)
        ]

    def _tokenize_preserving_breaks(
        self,
        text: str,
        category: str,
        kind: str,
        rec: dict[str, set[str]],
        *,
        record_as: str,
    ) -> str:
        """Tokenize each non-whitespace line piece while preserving every linebreak sequence."""
        out: list[str] = []
        for piece in text.splitlines(keepends=True):
            body = piece.rstrip(_LINEBREAK_CHARS)
            ending = piece[len(body) :]
            if body.strip():
                out.append(self.vault.get_or_create(category, body, kind=kind))
                rec.setdefault(record_as, set()).add(body)
            else:
                out.append(body)
            out.append(ending)
        return "".join(out)

    def _tokenize_comment_doc_span(
        self,
        span: Span,
        raw_slice: str,
        language: str,
        recorded: dict[str, set[str]],
    ) -> str:
        """Replace comment or string content while preserving exact line breaks, whitespace, and syntax."""
        if span.kind == "comment":
            if raw_slice.startswith("//"):
                return "//" + self._tokenize_preserving_breaks(
                    raw_slice[2:], "comment_doc_literal", "comment", recorded, record_as="comment_doc_literal"
                )
            if raw_slice.startswith("#"):
                return "#" + self._tokenize_preserving_breaks(
                    raw_slice[1:], "comment_doc_literal", "comment", recorded, record_as="comment_doc_literal"
                )
            if raw_slice.startswith("/*") and raw_slice.endswith("*/"):
                return (
                    "/*"
                    + self._tokenize_preserving_breaks(
                        raw_slice[2:-2],
                        "comment_doc_literal",
                        "block_comment",
                        recorded,
                        record_as="comment_doc_literal",
                    )
                    + "*/"
                )
            return self._tokenize_preserving_breaks(
                raw_slice, "comment_doc_literal", "comment", recorded, record_as="comment_doc_literal"
            )

        if span.kind == "prose_line":
            return self._tokenize_preserving_breaks(
                raw_slice, "comment_doc_literal", "prose_line", recorded, record_as="comment_doc_literal"
            )

        m = _STR_PREFIX_RE.match(raw_slice)
        if m:
            prefix, quote, inner = m.group(1), m.group(2), m.group(3)
            tokenized_inner = self._tokenize_preserving_breaks(
                inner, "string_literal", "string_line", recorded, record_as="comment_doc_literal"
            )
            return f"{prefix}{quote}{tokenized_inner}{quote}"

        tokenized_raw = self._tokenize_preserving_breaks(
            raw_slice, "string_literal", "literal", recorded, record_as="comment_doc_literal"
        )
        return f'"{tokenized_raw}"'

    def _replacement_for_span(
        self,
        span: Span,
        raw_slice: str,
        language: str,
        recorded: dict[str, set[str]] | None = None,
    ) -> str:
        rec = recorded if recorded is not None else {}
        if span.category == "comment_doc_literal":
            return self._tokenize_comment_doc_span(span, raw_slice, language, rec)
        if span.category in ("secret", "code_identifier", "pii", "infra_identifier", "business_term"):
            kind = "secret" if span.category == "secret" else span.kind
            if any(ch in _LINEBREAK_CHARS for ch in raw_slice):
                return self._tokenize_preserving_breaks(
                    raw_slice, span.category, kind, rec, record_as=span.category
                )
            rec.setdefault(span.category, set()).add(raw_slice)
            return self.vault.get_or_create(span.category, raw_slice, kind=kind)
        raise ValueError(f"Unhandled span category: {span.category}")

    def prepare_file(
        self,
        relpath: str,
        text: str,
        tier: Tier,
        *,
        endpoint_id: str | None = None,
    ) -> PreparedFile | DeniedFile:
        """Apply matrix rules to a single repository file, failing closed on missing filters."""
        cls = classify_file(relpath, self.profile)
        file_lvl = self.matrix.level(cls.category, tier, endpoint_id=endpoint_id)

        if file_lvl == "deny":
            return DeniedFile(relpath=cls.relpath, reason="matrix_deny", detail=f"{cls.category} denied at {tier.name}")

        replaced_originals: dict[str, set[str]] = {}
        path_lvl = self.matrix.level("file_path", tier, endpoint_id=endpoint_id)

        def _tok_seg(seg: str) -> str:
            replaced_originals.setdefault("file_path", set()).add(seg)
            return self.vault.get_or_create("file_path", seg, kind="path_segment")

        if cls.category == "public_oss":
            redacted_relpath = cls.relpath
        else:
            redacted_relpath = pseudonymize_relpath(cls.relpath, _tok_seg) if path_lvl != "raw" else cls.relpath

        if file_lvl == "metadata_only":
            meta = f"# metadata_only: lines={len(text.splitlines())} chars={len(text)}"
            return PreparedFile(
                relpath=cls.relpath,
                redacted_relpath=redacted_relpath,
                text=meta,
                category=cls.category,
                language=cls.language,
            )

        if cls.category == "code_logic" and file_lvl == "abstracted":
            if cls.language != "python":
                return DeniedFile(
                    relpath=cls.relpath,
                    reason="denied_no_filter",
                    detail=f"no skeleton filter for language '{cls.language}'",
                )
            skel = make_python_skeleton(text)
            if skel is None:
                return DeniedFile(
                    relpath=cls.relpath,
                    reason="denied_no_filter",
                    detail="python syntax error prevented skeletonization",
                )
            text = skel

        if cls.category == "public_oss":
            required_cats = [
                c
                for c in _PUBLIC_OSS_SPAN_CATEGORIES
                if self.matrix.level(c, tier, endpoint_id=endpoint_id) != "raw"
            ]
        else:
            required_cats = [
                c for c in _SPAN_CATEGORIES_ALWAYS if self.matrix.level(c, tier, endpoint_id=endpoint_id) != "raw"
            ]
            if cls.has_code_identifiers and self.matrix.level("code_identifier", tier, endpoint_id=endpoint_id) != "raw":
                required_cats.append("code_identifier")

        for cat in required_cats:
            if not self._has_filter_for(cat, cls.language):
                return DeniedFile(
                    relpath=cls.relpath,
                    reason="denied_no_filter",
                    detail=f"no filter registered for category '{cat}' on language '{cls.language}'",
                )

        file_hash = hashlib.sha256(text.encode("utf-8", errors="replace")).hexdigest()[:16]
        ctx = FilterContext(
            project_symbols=self.project_symbols,
            wordlist_terms=self.wordlist_terms,
            presidio_model=self.profile.presidio_model,
            file_sha256=file_hash,
        )

        detected_by_filter: dict[str, int] = {}
        all_spans: list[Span] = []

        # Run structural/AST filters first when language has them so Presidio only inspects text regions.
        structural_filters = (
            []
            if cls.category == "public_oss"
            else [
                flt
                for flt in self.filters
                if cls.language in flt.languages
                and ("code_identifier" in flt.categories or "comment_doc_literal" in flt.categories)
            ]
        )
        ast_spans: list[Span] = []
        for flt in structural_filters:
            res = flt.detect(text, cls.language, ctx)
            if res is None:
                if "code_identifier" in required_cats or "comment_doc_literal" in required_cats:
                    return DeniedFile(
                        relpath=cls.relpath,
                        reason="denied_no_filter",
                        detail=f"parser '{flt.name}' could not parse '{cls.language}'",
                    )
                res = []
            detected_by_filter[flt.name] = len(res)
            ast_spans.extend(res)

        if cls.language in CODE_LANGUAGES:
            ctx.text_regions = [(s.start, s.end) for s in ast_spans if s.category == "comment_doc_literal"]
        else:
            ctx.text_regions = None

        all_spans.extend(ast_spans)

        # Run remaining universal (`languages=("*",)`) filters needed by required categories.
        container_tokenized = (
            "comment_doc_literal" in required_cats
            and (cls.language in CODE_LANGUAGES or cls.language == "markdown")
        )
        skipped_filters: list[str] = []
        ran_filters: set[str] = {f.name for f in structural_filters}
        for cat in required_cats:
            for flt in self._get_filters(cat, cls.language):
                if flt.name in ran_filters:
                    continue
                ran_filters.add(flt.name)
                if flt.name == "presidio" and container_tokenized:
                    skipped_filters.append("presidio")
                    continue
                try:
                    res = flt.detect(text, cls.language, ctx)
                except PresidioUnavailable as exc:
                    return DeniedFile(
                        relpath=cls.relpath,
                        reason="presidio_unavailable",
                        detail=str(exc),
                    )
                if res is None:
                    return DeniedFile(
                        relpath=cls.relpath,
                        reason="denied_no_filter",
                        detail=f"filter '{flt.name}' returned None",
                    )
                detected_by_filter[flt.name] = len(res)
                all_spans.extend(res)

        # Select spans active for this tier.
        required_set = set(required_cats)
        active_spans = [s for s in all_spans if s.category in required_set and s.end > s.start]

        # When code_identifier is raw (e.g. T2), spare noisy NER/URL false positives on this file's own identifiers
        # so comments mentioning variable names don't self-block raw code in EgressAuditor Check #1.
        if "code_identifier" not in required_set and ast_spans:
            raw_code_ids = {
                text[s.start : s.end] for s in ast_spans if s.category == "code_identifier" and s.end > s.start
            }
            if raw_code_ids:
                _noisy_kinds = frozenset({"PERSON", "LOCATION", "NRP", "URL"})
                active_spans = [
                    s
                    for s in active_spans
                    if not (s.kind in _noisy_kinds and text[s.start : s.end] in raw_code_ids)
                ]

        # If a business_term falls inside a raw code_identifier (e.g. at T2), promote the outer identifier
        # to a code_identifier token so replacing it preserves valid code syntax.
        if "business_term" in required_set and "code_identifier" not in required_set:
            id_spans = [s for s in ast_spans if s.category == "code_identifier"]
            b_spans = [s for s in active_spans if s.category == "business_term"]
            promoted: list[Span] = []
            consumed_b: set[Span] = set()
            for b in b_spans:
                for i_sp in id_spans:
                    if b.start >= i_sp.start and b.end <= i_sp.end:
                        promoted.append(i_sp)
                        consumed_b.add(b)
                        break
            if promoted:
                active_spans = [s for s in active_spans if s not in consumed_b]
                active_spans.extend(promoted)

        # Resolve overlaps: larger enclosing span wins (e.g. comment_doc_literal over inner text spans at T3).
        active_spans.sort(key=lambda s: (s.start, -(s.end - s.start)))
        chosen: list[Span] = []
        last_end = -1
        for sp in active_spans:
            if sp.start < last_end:
                continue
            chosen.append(sp)
            last_end = sp.end

        # Apply replacements right-to-left to preserve character offsets.
        chunks: list[str] = []
        cursor = len(text)
        counts: dict[str, int] = {}
        for sp in reversed(chosen):
            if sp.end > cursor:
                continue
            chunks.append(text[sp.end : cursor])
            raw_slice = text[sp.start : sp.end]
            chunks.append(self._replacement_for_span(sp, raw_slice, cls.language, replaced_originals))
            counts[sp.category] = counts.get(sp.category, 0) + 1
            cursor = sp.start
        chunks.append(text[:cursor])
        out_text = "".join(reversed(chunks))

        orig_lines = len(text.splitlines(keepends=True))
        new_lines = len(out_text.splitlines(keepends=True))
        if new_lines != orig_lines:
            return DeniedFile(
                relpath=cls.relpath,
                reason="internal_invariant_violation",
                detail=f"line count changed {orig_lines} -> {new_lines}",
            )

        return PreparedFile(
            relpath=cls.relpath,
            redacted_relpath=redacted_relpath,
            text=out_text,
            category=cls.category,
            language=cls.language,
            spans_by_category=counts,
            detected_by_filter=detected_by_filter,
            skipped_filters=skipped_filters,
            replaced_originals=replaced_originals,
        )

    def prepare_text(
        self,
        text: str,
        tier: Tier,
        *,
        endpoint_id: str | None = None,
        kind: str = "test_output",
    ) -> str:
        """Filter free-form prompt, log, or traceback text for `tier`."""
        file_lvl = self.matrix.level(kind, tier, endpoint_id=endpoint_id)
        if file_lvl == "deny":
            return "[DENIED_BY_MATRIX]"

        required_cats = {
            c
            for c in ("secret", "pii", "infra_identifier", "business_term", "comment_doc_literal", "code_identifier", "file_path")
            if self.matrix.level(c, tier, endpoint_id=endpoint_id) != "raw"
        }
        if not required_cats:
            return text

        # Run detectors for secret, wordlist, and presidio first.
        ctx = FilterContext(
            wordlist_terms=self.wordlist_terms,
            presidio_model=self.profile.presidio_model,
            text_regions=None,
        )
        spans: list[Span] = []
        for cat in ("secret", "business_term", "pii", "infra_identifier"):
            if cat not in required_cats:
                continue
            for flt in self._get_filters(cat, "text"):
                if any(s.category in flt.categories for s in spans):
                    continue
                res = flt.detect(text, "text", ctx)
                if res:
                    spans.extend(res)

        # Also replace any known vault originals for categories stricter than raw at this tier.
        for cat, orig in self.vault.originals_for_categories(required_cats - {"secret"}):
            if len(orig) < 3:
                continue
            esc = re.escape(orig)
            pat = re.compile(rf"(?<![A-Za-z0-9_]){esc}(?![A-Za-z0-9_])")
            for m in pat.finditer(text):
                spans.append(Span(m.start(), m.end(), cat, "vault_replay"))

        spans = [s for s in spans if s.end > s.start]
        spans.sort(key=lambda s: (s.start, -(s.end - s.start)))
        chosen: list[Span] = []
        last_end = -1
        for sp in spans:
            if sp.start < last_end:
                continue
            chosen.append(sp)
            last_end = sp.end

        chunks: list[str] = []
        cursor = len(text)
        for sp in reversed(chosen):
            chunks.append(text[sp.end : cursor])
            raw_slice = text[sp.start : sp.end]
            if sp.category == "file_path":
                chunks.append(self.vault.get_or_create("file_path", raw_slice, kind="path_segment"))
            else:
                chunks.append(self._replacement_for_span(sp, raw_slice, "text"))
            cursor = sp.start
        chunks.append(text[:cursor])
        return "".join(reversed(chunks))

    def prepare_workspace(
        self,
        src_dir: Path,
        dst_dir: Path,
        tier: Tier,
        *,
        endpoint_id: str | None = None,
    ) -> WorkspacePrepStats:
        """Materialize a filtered workspace without `.git` for CLI agents at `tier`."""
        if dst_dir.exists():
            shutil.rmtree(dst_dir)
        dst_dir.mkdir(parents=True, exist_ok=True)

        files_sent = 0
        files_denied = 0
        denied_reasons: dict[str, int] = {}
        spans_total: dict[str, int] = {}

        for p in sorted(src_dir.rglob("*")):
            if not p.is_file():
                continue
            rel = normalize_relpath(str(p.relative_to(src_dir)))
            if rel == ".git" or rel.startswith(".git/"):
                continue
            try:
                content = p.read_text(encoding="utf-8")
            except UnicodeDecodeError:
                files_denied += 1
                denied_reasons["binary_file"] = denied_reasons.get("binary_file", 0) + 1
                continue

            outcome = self.prepare_file(rel, content, tier, endpoint_id=endpoint_id)
            if isinstance(outcome, DeniedFile):
                files_denied += 1
                denied_reasons[outcome.reason] = denied_reasons.get(outcome.reason, 0) + 1
                continue

            out_path = dst_dir / outcome.redacted_relpath
            out_path.parent.mkdir(parents=True, exist_ok=True)
            out_path.write_text(outcome.text, encoding="utf-8")
            files_sent += 1
            for k, v in outcome.spans_by_category.items():
                spans_total[k] = spans_total.get(k, 0) + v

        denied_summary = f"denied_files_count={files_denied}\n"
        (dst_dir / "TESTAGENT_DENIED.txt").write_text(denied_summary, encoding="utf-8")
        return WorkspacePrepStats(
            files_sent=files_sent,
            files_denied=files_denied,
            denied_reasons=denied_reasons,
            spans_by_category=spans_total,
            wordlist_notice=self.wordlist_notice,
        )
