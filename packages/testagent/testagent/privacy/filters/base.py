"""Common filter protocol, span types, and line-offset utilities."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import NamedTuple, Protocol


class Span(NamedTuple):
    """Character-offset span within a single document text."""

    start: int
    end: int
    category: str
    kind: str


@dataclass
class FilterContext:
    """Shared context passed to privacy filters for a file or repository."""

    project_symbols: set[str] = field(default_factory=set)
    external_allowlist: set[str] = field(default_factory=set)
    wordlist_terms: list[str] = field(default_factory=list)
    presidio_model: str = "en_core_web_lg"
    text_regions: list[tuple[int, int]] | None = None
    file_sha256: str = ""


class Filter(Protocol):
    """Protocol for privacy span detectors."""

    name: str
    categories: tuple[str, ...]
    languages: tuple[str, ...]

    def detect(self, text: str, lang: str, ctx: FilterContext) -> list[Span] | None:
        """Detect sensitive spans in `text`, or return None if parser failed."""
        ...


def build_line_starts(text: str) -> list[int]:
    """Return 0-based character offsets where each 1-based line begins."""
    starts = [0]
    for line in text.splitlines(keepends=True):
        starts.append(starts[-1] + len(line))
    return starts


def rowcol_to_offset(line_starts: list[int], row_1based: int, col: int) -> int:
    """Convert tokenize (1-based row, 0-based char col) to 0-based string offset."""
    idx = max(0, min(row_1based - 1, len(line_starts) - 1))
    return line_starts[idx] + col


def byte_to_char_map(text: str) -> list[int]:
    """Map UTF-8 byte offsets (0..len(utf8_bytes)) to Python str char offsets."""
    mapping = [0] * (len(text.encode("utf-8")) + 1)
    b_pos = 0
    for c_pos, ch in enumerate(text):
        b_len = len(ch.encode("utf-8"))
        for k in range(b_len):
            mapping[b_pos + k] = c_pos
        b_pos += b_len
    mapping[b_pos] = len(text)
    return mapping
