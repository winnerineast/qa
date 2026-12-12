"""Local Microsoft Presidio + spaCy PII and infrastructure detector."""

from __future__ import annotations

import hashlib
import re
import threading
from typing import Any

from testagent.contracts import PresidioUnavailable
from testagent.privacy.filters.base import FilterContext, Span

_PII_ENTITIES = frozenset(
    {
        "PERSON",
        "EMAIL_ADDRESS",
        "PHONE_NUMBER",
        "CREDIT_CARD",
        "IBAN_CODE",
        "NRP",
        "LOCATION",
    }
)
_INFRA_ENTITIES = frozenset({"IP_ADDRESS", "URL", "CIDR", "FQDN_HOSTNAME"})
_ALL_ENTITIES = sorted(_PII_ENTITIES | _INFRA_ENTITIES)

_ENGINE_LOCK = threading.Lock()
_ENGINE_CACHE: dict[str, Any] = {}
_BATCH_ENGINE_CACHE: dict[str, Any] = {}
_RESULT_CACHE: dict[tuple[str, str, int, int], list[Span]] = {}
_HAS_ALPHA2_OR_DIGIT_RE = re.compile(r"[A-Za-z]{2}|\d")

_NRIC_RE = re.compile(r"\b([STFGM]\d{7}[A-Z])\b")
_NRIC_WEIGHTS = (2, 7, 6, 5, 4, 3, 2)
_NRIC_ST_LETTERS = "JZIHGFEDCBA"
_NRIC_FG_LETTERS = "XWUTRQPNMLK"
_NRIC_M_LETTERS = "XWUTRQPNJLK"


def is_valid_sg_nric_fin(token: str) -> bool:
    """Validate Singapore NRIC/FIN modulo-11 check letter."""
    if len(token) != 9:
        return False
    prefix = token[0].upper()
    digits_part = token[1:8]
    check = token[8].upper()
    if prefix not in "STFGM" or not digits_part.isdigit():
        return False
    total = sum(int(d) * w for d, w in zip(digits_part, _NRIC_WEIGHTS))
    if prefix in ("T", "G"):
        total += 4
    elif prefix == "M":
        total += 3
    rem = total % 11
    if prefix in ("S", "T"):
        expected = _NRIC_ST_LETTERS[rem]
    elif prefix in ("F", "G"):
        expected = _NRIC_FG_LETTERS[rem]
    else:
        expected = _NRIC_M_LETTERS[rem]
    return check == expected


_CIDR_RE = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}/(?:[0-9]|[12][0-9]|3[0-2])\b")
_FQDN_RE = re.compile(
    r"\b[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?"
    r"(?:\.[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?)*\."
    r"(?:local|internal|corp|lan|duckdns\.org|com|net|org|io|gov|edu)\b"
)
_WIN_USER_PATH_RE = re.compile(r"(?i)[A-Z]:\\Users\\([A-Za-z0-9._-]+)")
_AUTHOR_LINE_RE = re.compile(r"([A-Z][a-z]+(?:[ '-][A-Z][a-z]+){1,3})\s*<[^<>\s@]+@[^<>\s]+>")


def _build_analyzer(model_name: str) -> Any:
    try:
        from presidio_analyzer import AnalyzerEngine, Pattern, PatternRecognizer
        from presidio_analyzer.nlp_engine import NlpEngineProvider

        nlp_config = {
            "nlp_engine_name": "spacy",
            "models": [{"lang_code": "en", "model_name": model_name}],
        }
        nlp_engine = NlpEngineProvider(nlp_configuration=nlp_config).create_engine()
        analyzer = AnalyzerEngine(nlp_engine=nlp_engine, supported_languages=["en"])

        analyzer.registry.add_recognizer(
            PatternRecognizer(
                supported_entity="CIDR",
                patterns=[Pattern("cidr", _CIDR_RE.pattern, 0.85)],
            )
        )
        analyzer.registry.add_recognizer(
            PatternRecognizer(
                supported_entity="FQDN_HOSTNAME",
                patterns=[Pattern("fqdn", _FQDN_RE.pattern, 0.85)],
            )
        )
        return analyzer
    except Exception as exc:
        raise PresidioUnavailable(
            f"Failed to initialize Presidio with spaCy model '{model_name}': {type(exc).__name__}"
        ) from exc


def get_presidio_analyzer(model_name: str = "en_core_web_lg") -> Any:
    """Return cached local Presidio AnalyzerEngine or raise PresidioUnavailable."""
    with _ENGINE_LOCK:
        engine = _ENGINE_CACHE.get(model_name)
        if engine is None:
            engine = _build_analyzer(model_name)
            _ENGINE_CACHE[model_name] = engine
        return engine


def get_presidio_batch_analyzer(model_name: str = "en_core_web_lg") -> Any:
    """Return cached Presidio BatchAnalyzerEngine or raise PresidioUnavailable."""
    analyzer = get_presidio_analyzer(model_name)
    with _ENGINE_LOCK:
        batch = _BATCH_ENGINE_CACHE.get(model_name)
        if batch is None:
            try:
                from presidio_analyzer import BatchAnalyzerEngine

                batch = BatchAnalyzerEngine(analyzer_engine=analyzer)
            except Exception as exc:
                raise PresidioUnavailable(
                    f"Failed to initialize Presidio BatchAnalyzerEngine: {type(exc).__name__}"
                ) from exc
            _BATCH_ENGINE_CACHE[model_name] = batch
        return batch


class PresidioFilter:
    """Detects PII and infrastructure identifiers using local Presidio + custom rules."""

    name = "presidio"
    categories = ("pii", "infra_identifier")
    languages = ("*",)

    def __init__(self, *, score_threshold: float = 0.5) -> None:
        self.score_threshold = score_threshold

    def _strip_region_syntax(self, region_text: str, offset: int) -> tuple[str, int]:
        lead = 0
        for prefix in ("//", "#", "/*", '"""', "'''", '"', "'", "`"):
            if region_text.startswith(prefix):
                lead = len(prefix)
                break
        tail = 0
        for suffix in ("*/", '"""', "'''", '"', "'", "`"):
            if lead < len(region_text) and region_text.endswith(suffix) and len(region_text) - lead >= len(suffix):
                tail = len(suffix)
                break
        end_idx = len(region_text) - tail if tail else len(region_text)
        return region_text[lead:end_idx], offset + lead

    def _scan_region_regexes(
        self,
        region_text: str,
        offset: int,
        clean_text: str,
        clean_offset: int,
    ) -> list[Span]:
        spans: list[Span] = []
        for m in _NRIC_RE.finditer(region_text):
            if is_valid_sg_nric_fin(m.group(1)):
                spans.append(Span(offset + m.start(1), offset + m.end(1), "pii", "SG_NRIC_FIN"))

        for m in _WIN_USER_PATH_RE.finditer(region_text):
            spans.append(Span(offset + m.start(1), offset + m.end(1), "pii", "WINDOWS_USER_PATH"))

        for m in _AUTHOR_LINE_RE.finditer(clean_text):
            spans.append(Span(clean_offset + m.start(1), clean_offset + m.end(1), "pii", "PERSON_AUTHOR_LINE"))
        return spans

    def detect(self, text: str, lang: str, ctx: FilterContext) -> list[Span]:
        batch_engine = get_presidio_batch_analyzer(ctx.presidio_model)
        regions = ctx.text_regions if ctx.text_regions is not None else [(0, len(text))]
        if not regions:
            return []

        file_hash = ctx.file_sha256 or hashlib.sha256(text.encode("utf-8", errors="replace")).hexdigest()[:16]
        all_spans: list[Span] = []
        uncached_ner: list[tuple[int, int, str, int, list[Span]]] = []

        for start, end in regions:
            if end <= start:
                continue
            cache_key = (file_hash, ctx.presidio_model, start, end)
            cached = _RESULT_CACHE.get(cache_key)
            if cached is not None:
                all_spans.extend(cached)
                continue

            region_text = text[start:end]
            clean_text, clean_offset = self._strip_region_syntax(region_text, start)
            reg_spans = self._scan_region_regexes(region_text, start, clean_text, clean_offset)
            if not _HAS_ALPHA2_OR_DIGIT_RE.search(clean_text):
                if len(_RESULT_CACHE) > 2048:
                    _RESULT_CACHE.clear()
                _RESULT_CACHE[cache_key] = reg_spans
                all_spans.extend(reg_spans)
                continue
            uncached_ner.append((start, end, clean_text, clean_offset, reg_spans))

        if uncached_ner:
            batch_results = batch_engine.analyze_iterator(
                [item[2] for item in uncached_ner],
                language="en",
                batch_size=64,
                entities=_ALL_ENTITIES,
                score_threshold=self.score_threshold,
            )
            for (start, end, _clean, clean_offset, reg_spans), results in zip(uncached_ner, batch_results):
                region_spans = list(reg_spans)
                for res in results:
                    matched = _clean[res.start : res.end]
                    if res.entity_type == "URL":
                        if "://" not in matched and "/" not in matched and not _FQDN_RE.fullmatch(matched):
                            continue
                    elif res.entity_type in ("PERSON", "LOCATION", "NRP"):
                        if "_" in matched:
                            continue
                    cat = "infra_identifier" if res.entity_type in _INFRA_ENTITIES else "pii"
                    region_spans.append(
                        Span(clean_offset + res.start, clean_offset + res.end, cat, res.entity_type)
                    )
                if len(_RESULT_CACHE) > 2048:
                    _RESULT_CACHE.clear()
                _RESULT_CACHE[(file_hash, ctx.presidio_model, start, end)] = region_spans
                all_spans.extend(region_spans)

        return all_spans
