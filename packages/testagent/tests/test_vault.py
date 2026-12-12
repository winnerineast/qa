"""Tests for TokenVault determinism, salt isolation, and collision extension."""

from __future__ import annotations

from pathlib import Path

from testagent.privacy.vault import TokenVault


def test_vault_determinism_salt_and_collision(tmp_path: Path) -> None:
    db = tmp_path / "v.db"
    salt_a = b"a" * 32
    salt_b = b"b" * 32

    with TokenVault("demo", db_path=db, salt=salt_a) as v1:
        t1 = v1.get_or_create("code_identifier", "build_graph")
        t2 = v1.get_or_create("code_identifier", "build_graph")
        assert t1 == t2
        assert t1.startswith("ta_v_")
        assert len(t1) == len("ta_v_") + 6
        assert v1.lookup(t1) == ("code_identifier", "code_identifier", "build_graph")

    # Re-open same DB and salt -> identical token
    with TokenVault("demo", db_path=db, salt=salt_a) as v2:
        assert v2.get_or_create("code_identifier", "build_graph") == t1

    # Different salt -> different token
    with TokenVault("demo2", db_path=tmp_path / "v2.db", salt=salt_b) as v3:
        t_other = v3.get_or_create("code_identifier", "build_graph")
        assert t_other != t1

    # Collision extension: force a pre-existing colliding token at len 6
    with TokenVault("demo", db_path=tmp_path / "v3.db", salt=salt_a) as v4:
        b32 = v4._digest_b32("code_identifier", "alpha_sym")
        colliding_6 = f"ta_v_{b32[:6]}"
        v4._conn.execute(
            "INSERT INTO tokens (token, category, kind, original, created_at) VALUES (?, ?, ?, ?, ?)",
            (colliding_6, "code_identifier", "code_identifier", "unrelated_sym", "now"),
        )
        v4._conn.commit()
        extended = v4.get_or_create("code_identifier", "alpha_sym")
        assert extended == f"ta_v_{b32[:8]}"
