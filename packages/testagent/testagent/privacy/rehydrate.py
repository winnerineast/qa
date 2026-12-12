"""Reversible rehydration of pseudonymized findings, text, and patches."""

from __future__ import annotations

from dataclasses import dataclass, field
import re
from typing import Any

from testagent.contracts import UnresolvedTokens
from testagent.privacy.vault import TokenVault

_TOKEN_RE = re.compile(
    r"ta_v_[a-z2-7]{6,20}"
    r"|<<(C|S|PII|INFRA|TERM)_[a-z2-7]{6,20}>>"
    r"|(?<![A-Za-z0-9_])p_[a-z2-7]{6,20}(?![A-Za-z0-9_])"
    r"|\[SECRET_[a-z2-7]{6,20}\]"
)
_IDENT_RE = re.compile(r"\b[A-Za-z_][A-Za-z0-9_]*\b")


@dataclass
class RehydrationResult:
    """Result of restoring vault tokens inside text."""

    text: str
    unresolved_tokens: list[str] = field(default_factory=list)
    restored_count: int = 0


@dataclass
class PatchRehydrationResult:
    """Result of restoring a unified diff patch and tracking newly coined symbols."""

    diff: str
    new_symbols: list[str] = field(default_factory=list)
    restored_count: int = 0


class Rehydrator:
    """Restores pseudonym tokens back to original values via local TokenVault."""

    def __init__(self, vault: TokenVault) -> None:
        self.vault = vault

    def text(self, s: str) -> RehydrationResult:
        unresolved: list[str] = []
        restored = 0

        def _repl(match: re.Match[str]) -> str:
            nonlocal restored
            tok = match.group(0)
            entry = self.vault.lookup(tok)
            if entry is None:
                unresolved.append(tok)
                return tok
            restored += 1
            return entry[2]

        out = _TOKEN_RE.sub(_repl, s)
        return RehydrationResult(text=out, unresolved_tokens=sorted(set(unresolved)), restored_count=restored)

    def finding(self, data: dict[str, Any]) -> tuple[dict[str, Any], list[str]]:
        """Rehydrate common text fields of a finding dictionary."""
        out = dict(data)
        unresolved: set[str] = set()
        for key in ("path", "symbol", "title", "explanation", "detail"):
            val = out.get(key)
            if isinstance(val, str):
                res = self.text(val)
                out[key] = res.text
                unresolved.update(res.unresolved_tokens)
        return out, sorted(unresolved)

    def patch(self, diff_text: str, *, original_files: dict[str, str] | None = None) -> PatchRehydrationResult:
        """Restore paths and tokens in a unified diff; fail closed on any unknown token."""
        orig_corpus = "\n".join((original_files or {}).values())
        orig_idents = set(_IDENT_RE.findall(orig_corpus))

        unresolved: set[str] = set()
        restored_total = 0
        out_lines: list[str] = []
        added_lines: list[str] = []

        for line in diff_text.splitlines(keepends=True):
            res = self.text(line)
            restored_total += res.restored_count
            unresolved.update(res.unresolved_tokens)
            out_lines.append(res.text)
            if res.text.startswith("+") and not res.text.startswith("+++"):
                added_lines.append(res.text[1:])

        if unresolved:
            raise UnresolvedTokens(sorted(unresolved))

        new_syms: set[str] = set()
        if original_files is not None:
            for added in added_lines:
                for ident in _IDENT_RE.findall(added):
                    if ident not in orig_idents:
                        new_syms.add(ident)

        return PatchRehydrationResult(
            diff="".join(out_lines),
            new_symbols=sorted(new_syms),
            restored_count=restored_total,
        )
