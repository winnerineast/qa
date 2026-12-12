"""Local-only SQLite token vault with keyring-backed HMAC salt."""

from __future__ import annotations

import base64
import hashlib
import hmac
from pathlib import Path
import secrets
import sqlite3
from typing import Any

import keyring

from testagent.contracts import utc_now_iso
from testagent.paths import get_vault_db_path

_KEYRING_SERVICE = "testagent"

_DDL = """
CREATE TABLE IF NOT EXISTS tokens (
    token TEXT PRIMARY KEY,
    category TEXT NOT NULL,
    kind TEXT NOT NULL,
    original TEXT NOT NULL,
    created_at TEXT NOT NULL,
    UNIQUE(category, original)
);
CREATE INDEX IF NOT EXISTS idx_tokens_original ON tokens(original);
"""


def resolve_or_create_vault_salt(target: str) -> bytes:
    """Load per-target HMAC salt from OS keyring or generate and persist one (never plaintext)."""
    user = f"{target}-salt"
    try:
        existing = keyring.get_password(_KEYRING_SERVICE, user)
        if existing:
            return bytes.fromhex(existing)
        raw = secrets.token_bytes(32)
        keyring.set_password(_KEYRING_SERVICE, user, raw.hex())
        return raw
    except Exception as exc:
        raise RuntimeError(
            f"OS keyring unavailable for vault salt ({_KEYRING_SERVICE}/{user}): {type(exc).__name__}"
        ) from exc


def format_token(category: str, hash_part: str) -> str:
    """Format a deterministic ASCII token matching the category's syntax constraints."""
    if category == "code_identifier":
        return f"ta_v_{hash_part}"
    if category == "comment_doc_literal":
        return f"<<C_{hash_part}>>"
    if category == "string_literal":
        return f"<<S_{hash_part}>>"
    if category == "pii":
        return f"<<PII_{hash_part}>>"
    if category == "infra_identifier":
        return f"<<INFRA_{hash_part}>>"
    if category == "business_term":
        return f"<<TERM_{hash_part}>>"
    if category == "file_path":
        return f"p_{hash_part}"
    if category == "secret":
        return f"[SECRET_{hash_part}]"
    raise ValueError(f"Unsupported vault token category: '{category}'")


class TokenVault:
    """Local-only deterministic reversible pseudonym vault."""

    def __init__(
        self,
        target: str,
        *,
        db_path: Path | None = None,
        salt: bytes | None = None,
    ) -> None:
        self.target = target
        self.db_path = db_path or get_vault_db_path(target)
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self._salt = salt if salt is not None else resolve_or_create_vault_salt(target)
        self._conn = sqlite3.connect(str(self.db_path))
        self._conn.row_factory = sqlite3.Row
        self._conn.execute("PRAGMA journal_mode=WAL")
        self._conn.executescript(_DDL)
        self._conn.commit()

    def close(self) -> None:
        self._conn.close()

    def __enter__(self) -> "TokenVault":
        return self

    def __exit__(self, *args: Any) -> None:
        self.close()

    def _digest_b32(self, category: str, original: str) -> str:
        mac = hmac.new(self._salt, f"{category}|{original}".encode("utf-8"), hashlib.sha256).digest()
        return base64.b32encode(mac).decode("ascii").rstrip("=").lower()

    def get_or_create(self, category: str, original: str, *, kind: str = "") -> str:
        """Return stable token for `(category, original)`, extending hash on collision."""
        existing = self._conn.execute(
            "SELECT token FROM tokens WHERE category = ? AND original = ?",
            (category, original),
        ).fetchone()
        if existing is not None:
            return str(existing["token"])

        b32 = self._digest_b32(category, original)
        tok_kind = kind or category
        for length in (6, 8, 10, 12, 16, 20):
            candidate = format_token(category, b32[:length])
            collision = self._conn.execute(
                "SELECT category, original FROM tokens WHERE token = ?",
                (candidate,),
            ).fetchone()
            if collision is None:
                self._conn.execute(
                    "INSERT INTO tokens (token, category, kind, original, created_at) VALUES (?, ?, ?, ?, ?)",
                    (candidate, category, tok_kind, original, utc_now_iso()),
                )
                self._conn.commit()
                return candidate
        raise RuntimeError(f"Exhausted hash lengths generating token for category={category}")

    def lookup(self, token: str) -> tuple[str, str, str] | None:
        """Return `(category, kind, original)` for a token, or None if unknown."""
        row = self._conn.execute(
            "SELECT category, kind, original FROM tokens WHERE token = ?",
            (token,),
        ).fetchone()
        if row is None:
            return None
        return str(row["category"]), str(row["kind"]), str(row["original"])

    def originals_for_categories(self, categories: set[str]) -> list[tuple[str, str]]:
        """Return `(category, original)` rows for the requested categories, longest first."""
        if not categories:
            return []
        placeholders = ",".join("?" for _ in categories)
        rows = self._conn.execute(
            f"SELECT category, original FROM tokens WHERE category IN ({placeholders})",
            tuple(sorted(categories)),
        ).fetchall()
        pairs = [(str(r["category"]), str(r["original"])) for r in rows]
        pairs.sort(key=lambda item: len(item[1]), reverse=True)
        return pairs
