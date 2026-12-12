"""Tests for fail-closed EgressAuditor checks and false-positive avoidance."""

from __future__ import annotations

from pathlib import Path

import pytest

from testagent.contracts import AuditBlocked, CommandsConfig, ModelTask, TargetProfile, Tier
from testagent.privacy.auditor import EgressAuditor, EgressGuard
from testagent.privacy.filters import build_python_project_symbols
from testagent.privacy.matrix import PermissionMatrix
from testagent.privacy.pipeline import DeniedFile, FilterPipeline
from testagent.privacy.vault import TokenVault


def test_auditor_blocks_leaked_originals_secrets_emails_and_spares_external_names(tmp_path: Path) -> None:
    file_a = (
        "def inspect_widget(widget_id):\n"
        "    # note about normal operation\n"
        "    return widget_id\n"
    )
    file_b = "def shared_helper():\n    return 1\n"
    prof = TargetProfile(
        name="demo",
        repo=str(tmp_path),
        commands=CommandsConfig(full_suite=["pytest"], targeted=["pytest"]),
    )
    matrix = PermissionMatrix.load()
    syms = build_python_project_symbols({"a.py": file_a, "b.py": file_b})

    with TokenVault("demo", db_path=tmp_path / "v.db", salt=b"a" * 32) as vault:
        pipe = FilterPipeline(
            matrix=matrix,
            vault=vault,
            profile=prof,
            project_symbols=syms,
            wordlist_terms=["AcmeClientCo"],
        )
        auditor = EgressAuditor(
            matrix=matrix,
            wordlist_terms=["AcmeClientCo"],
            presidio_model=prof.presidio_model,
        )

        # (a) Clean T3-prepared payload passes.
        prep = pipe.prepare_file("a.py", file_a, Tier.T3_PUBLIC)
        assert not isinstance(prep, DeniedFile)
        auditor.check(
            prep.text,
            Tier.T3_PUBLIC,
            replaced_originals=prep.replaced_originals,
        )

        # (b) Injecting a replaced code_identifier original back -> AuditBlocked("code_identifier", >=1)
        with pytest.raises(AuditBlocked) as exc_id:
            auditor.check(
                prep.text + "\n# leaked inspect_widget\n",
                Tier.T3_PUBLIC,
                replaced_originals=prep.replaced_originals,
            )
        assert exc_id.value.category == "code_identifier"
        assert exc_id.value.count >= 1

        # (c) Secret canary -> blocked
        with pytest.raises(AuditBlocked) as exc_sec:
            auditor.check(
                prep.text + "\nsk-TESTCANARY0123456789abcdef\n",
                Tier.T3_PUBLIC,
                replaced_originals=prep.replaced_originals,
            )
        assert exc_sec.value.category == "secret"

        # (d) Email canary at T2 -> blocked
        with pytest.raises(AuditBlocked) as exc_pii:
            auditor.check(
                "contact jordan.example@example.org",
                Tier.T2_ENTERPRISE,
            )
        assert exc_pii.value.category == "pii"

        # (e) Same email at T0 -> passes (pii is raw at T0)
        auditor.check("contact jordan.example@example.org", Tier.T0_LOCAL)

        # (f) Name defined in file B (`shared_helper`) is NOT blocked when only file A is in payload.
        file_a_with_shared = file_a + "\n# calls shared_helper externally\n"
        prep_a2 = pipe.prepare_file("a.py", file_a_with_shared, Tier.T3_PUBLIC)
        assert not isinstance(prep_a2, DeniedFile)
        # At T3, shared_helper IS tokenized because it's in project_symbols; simulate a payload
        # where `shared_helper` wasn't in file A's replaced_originals (e.g. external name in A).
        auditor.check(
            "def f(): return shared_helper()",
            Tier.T3_PUBLIC,
            replaced_originals=prep.replaced_originals,
        )


def test_egress_guard_windows_large_files_by_line(tmp_path: Path) -> None:
    prof = TargetProfile(
        name="win_demo",
        repo=str(tmp_path),
        commands=CommandsConfig(full_suite=["pytest"], targeted=["pytest"]),
    )
    matrix = PermissionMatrix.load()
    many_lines = "\n".join(f"x_{i} = {i}" for i in range(1, 501)) + "\n"
    with TokenVault("win_demo", db_path=tmp_path / "vw.db", salt=b"b" * 32) as vault:
        pipe = FilterPipeline(matrix=matrix, vault=vault, profile=prof)
        auditor = EgressAuditor(matrix=matrix, presidio_model=prof.presidio_model)
        guard = EgressGuard(pipeline=pipe, auditor=auditor, file_reader=lambda _p: many_lines)
        ep = type("Ep", (), {"id": "local", "tier": Tier.T0_LOCAL})()
        task = ModelTask(
            role="review",
            prompt="Inspect focus line",
            payload_files=["big.py"],
            max_file_chars=240,
            focus_lines={"big.py": 250},
        )
        prepared = guard.prepare(task, ep)  # type: ignore[arg-type]
        assert "/500)" in prepared.task.prompt
        assert "(L" in prepared.task.prompt
        assert "x_250 = 250" in prepared.task.prompt
        assert "x_1 = 1" not in prepared.task.prompt
        assert "x_500 = 500" not in prepared.task.prompt
        assert len(prepared.task.prompt) < 400


def test_egress_guard_window_header_does_not_collide_with_lines_identifier_at_t3(tmp_path: Path) -> None:
    prof = TargetProfile(
        name="win_t3",
        repo=str(tmp_path),
        commands=CommandsConfig(full_suite=["pytest"], targeted=["pytest"]),
    )
    matrix = PermissionMatrix.load()
    src = "def process_records():\n    lines = ['a', 'b']\n" + "".join(
        f"    item_{i} = lines[0]\n" for i in range(1, 60)
    )
    with TokenVault("win_t3", db_path=tmp_path / "vt3.db", salt=b"c" * 32) as vault:
        pipe = FilterPipeline(matrix=matrix, vault=vault, profile=prof, project_symbols={"process_records"})
        auditor = EgressAuditor(matrix=matrix, presidio_model=prof.presidio_model)
        guard = EgressGuard(pipeline=pipe, auditor=auditor, file_reader=lambda _p: src)
        ep = type("Ep", (), {"id": "codex-cli", "tier": Tier.T3_PUBLIC})()
        task = ModelTask(
            role="review",
            prompt="Inspect attached file",
            payload_files=["mod.py"],
            max_file_chars=400,
            focus_lines={"mod.py": 30},
        )
        prepared = guard.prepare(task, ep)  # type: ignore[arg-type]
        assert "/61)" in prepared.task.prompt


def test_egress_guard_includes_python_header_context_at_t3(tmp_path: Path) -> None:
    prof = TargetProfile(
        name="hdr_t3",
        repo=str(tmp_path),
        commands=CommandsConfig(full_suite=["pytest"], targeted=["pytest"]),
    )
    matrix = PermissionMatrix.load()
    body_lines = "".join(f"    item_{i} = item_{i - 1}\n" if i > 1 else "    item_1 = ALL_SUPPORTED_EXTS\n" for i in range(1, 140))
    src = (
        "from pathlib import Path\n"
        'ALL_SUPPORTED_EXTS = {".py", ".md"}\n\n'
        "def process_items():\n"
        f"{body_lines}"
        "    return item_139\n"
    )
    syms = build_python_project_symbols({"mod.py": src})
    with TokenVault("hdr_t3", db_path=tmp_path / "vhdr.db", salt=b"h" * 32) as vault:
        pipe = FilterPipeline(matrix=matrix, vault=vault, profile=prof, project_symbols=syms)
        auditor = EgressAuditor(matrix=matrix, presidio_model=prof.presidio_model)
        guard = EgressGuard(pipeline=pipe, auditor=auditor, file_reader=lambda _p: src)
        ep = type("Ep", (), {"id": "codex-cli", "tier": Tier.T3_PUBLIC})()
        prepared = guard.prepare(
            ModelTask(
                role="review",
                prompt="Inspect focus line",
                payload_files=["mod.py"],
                max_file_chars=1200,
                focus_lines={"mod.py": 135},
            ),
            ep,  # type: ignore[arg-type]
        )
        tok_const = vault.get_or_create("code_identifier", "ALL_SUPPORTED_EXTS")
        assert "from pathlib import Path" in prepared.task.prompt
        assert tok_const in prepared.task.prompt
        assert "L1..L" in prepared.task.prompt
        assert "ALL_SUPPORTED_EXTS" not in prepared.task.prompt

