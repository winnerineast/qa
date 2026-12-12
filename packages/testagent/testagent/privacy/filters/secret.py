"""Native secret and high-entropy token detector (category: `secret`)."""

from __future__ import annotations

from collections import Counter
import math
import re

from testagent.privacy.filters.base import FilterContext, Span

_PEM_RE = re.compile(
    r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z0-9 ]*PRIVATE KEY-----"
)
_JWT_RE = re.compile(r"\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b")
_PREFIX_SECRET_RES = (
    ("openai_key", re.compile(r"\bsk-[A-Za-z0-9_-]{20,}\b")),
    ("aws_key", re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b")),
    ("github_token", re.compile(r"\b(?:ghp_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,})\b")),
    ("gitlab_token", re.compile(r"\bglpat-[A-Za-z0-9_-]{20,}\b")),
    ("slack_token", re.compile(r"\bxox[baprs]-[A-Za-z0-9-]{10,}\b")),
    ("google_key", re.compile(r"\bAIza[0-9A-Za-z_-]{35}\b")),
)
_BEARER_RE = re.compile(r"\bBearer\s+([A-Za-z0-9._~+/=-]{20,})")
_URI_CREDS_RE = re.compile(r"[a-zA-Z][a-zA-Z0-9+.-]*://([^:/\s@]+:[^@/\s]+)@")
_KV_SECRET_RE = re.compile(
    r"(?i)\b(?:password|passwd|secret|api_key|token)\s*[:=]\s*([\"']?)([^\s\"',;}{)]{6,})"
)
_HEX_RE = re.compile(r"(?<![A-Za-z0-9_:])([0-9a-fA-F]{32,})(?![A-Za-z0-9_])")
_B64_RE = re.compile(r"(?<![A-Za-z0-9_/+=-])([A-Za-z0-9+/]{40,}={0,2})(?![A-Za-z0-9_/+-])")

_PLACEHOLDER_PREFIXES = ("<<", "[SECRET_", "ta_v_", "p_", "${", "<")


def _shannon_entropy(s: str) -> float:
    if not s:
        return 0.0
    counts = Counter(s)
    n = len(s)
    return -sum((c / n) * math.log2(c / n) for c in counts.values())


def _is_architectural_identifier(token: str) -> bool:
    if "_" in token or "-" in token:
        parts = [p for p in re.split(r"[_-]+", token) if p]
        if len(parts) >= 3 and sum(1 for p in parts if p.isalpha()) >= 2:
            return True
    if "/" in token or token.endswith((".py", ".js", ".md", ".toml", ".json", ".txt")):
        return True
    return False


def _is_placeholder(val: str) -> bool:
    low = val.lower()
    if low in {"none", "null", "true", "false", "changeme", "placeholder", "example"}:
        return True
    if val.startswith(_PLACEHOLDER_PREFIXES):
        return True
    if val.startswith("os.environ") or val.startswith("environ"):
        return True
    return False


class SecretFilter:
    """Detects credentials, API keys, private keys, and high-entropy tokens."""

    name = "secret"
    categories = ("secret",)
    languages = ("*",)

    def detect(self, text: str, lang: str, ctx: FilterContext) -> list[Span]:
        spans: list[Span] = []

        for m in _PEM_RE.finditer(text):
            spans.append(Span(m.start(), m.end(), "secret", "pem_key"))
        for m in _JWT_RE.finditer(text):
            spans.append(Span(m.start(), m.end(), "secret", "jwt"))
        for kind, pat in _PREFIX_SECRET_RES:
            for m in pat.finditer(text):
                spans.append(Span(m.start(), m.end(), "secret", kind))
        for m in _BEARER_RE.finditer(text):
            if not _is_placeholder(m.group(1)):
                spans.append(Span(m.start(1), m.end(1), "secret", "bearer_token"))
        for m in _URI_CREDS_RE.finditer(text):
            spans.append(Span(m.start(1), m.end(1), "secret", "uri_creds"))
        for m in _KV_SECRET_RE.finditer(text):
            quote = m.group(1)
            val = m.group(2)
            if not quote and (
                re.fullmatch(r"[a-z_]+", val)
                or re.fullmatch(r"[A-Za-z_][A-Za-z0-9_.]*\([^)]*", val)
            ):
                continue
            if not _is_placeholder(val) and not _is_architectural_identifier(val):
                spans.append(Span(m.start(2), m.end(2), "secret", "kv_secret"))
        for m in _HEX_RE.finditer(text):
            tok = m.group(1)
            prefix_slice = text[max(0, m.start(1) - 7) : m.start(1)].lower()
            if prefix_slice.endswith("sha256:"):
                continue
            if _shannon_entropy(tok) > 3.0:
                spans.append(Span(m.start(1), m.end(1), "secret", "high_entropy_hex"))
        for m in _B64_RE.finditer(text):
            tok = m.group(1)
            if _is_architectural_identifier(tok):
                continue
            if _shannon_entropy(tok) > 4.0:
                spans.append(Span(m.start(1), m.end(1), "secret", "high_entropy_b64"))

        return spans
