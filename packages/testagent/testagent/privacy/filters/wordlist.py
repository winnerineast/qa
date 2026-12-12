"""Custom business-term wordlist detector (category: `business_term`)."""

from __future__ import annotations

import re

from testagent.paths import resolve_file_ref
from testagent.privacy.filters.base import FilterContext, Span


def load_wordlist(ref: str | None) -> tuple[list[str], str | None]:
    """Load non-empty, non-comment wordlist terms from a profile ref."""
    if not ref:
        return [], "no wordlist configured"
    path = resolve_file_ref(ref)
    if not path.exists():
        return [], f"no wordlist configured (missing {path.name})"
    terms: list[str] = []
    for line in path.read_text(encoding="utf-8").splitlines():
        cleaned = line.strip()
        if cleaned and not cleaned.startswith("#"):
            terms.append(cleaned)
    terms.sort(key=len, reverse=True)
    return terms, None


class WordlistFilter:
    """Detects custom client/project terms across prose, comments, and identifiers."""

    name = "wordlist"
    categories = ("business_term",)
    languages = ("*",)

    def detect(self, text: str, lang: str, ctx: FilterContext) -> list[Span]:
        if not ctx.wordlist_terms:
            return []
        spans: list[Span] = []
        for term in ctx.wordlist_terms:
            if len(term) < 2:
                continue
            escaped = re.escape(term)
            # Match whole word, snake segment (`_term_`), or CamelCase boundary (`myTermHandler`).
            pat = re.compile(
                rf"(?<![A-Za-z0-9]){escaped}(?![A-Za-z0-9])"
                rf"|(?<=[a-z0-9_]){escaped}(?=[A-Z0-9_]|$)"
                rf"|(?<=_){escaped}(?=[A-Za-z0-9_]|$)",
                re.IGNORECASE,
            )
            for m in pat.finditer(text):
                spans.append(Span(m.start(), m.end(), "business_term", "wordlist_term"))
        return spans
