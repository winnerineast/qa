"""Offline tests for v0.4 Milestone U1 UI contracts, FeatureMap schema, and privacy guards."""

from __future__ import annotations

from pathlib import Path

from pydantic import ValidationError
import pytest

from testagent.contracts import (
    AuditBlocked,
    CommandsConfig,
    FeatureMap,
    ModelEndpoint,
    ModelTask,
    Repro,
    TargetProfile,
    Tier,
    UiConfig,
    UiFormFieldSchema,
    UiStateNode,
    UiTransitionEdge,
    is_loopback_host,
)
from testagent.paths import get_repo_root
from testagent.privacy import EgressAuditor, EgressGuard, FilterPipeline, PermissionMatrix, TokenVault
from testagent.store import FindingsStore


def test_ui_config_defaults_loopback_and_strict_schema() -> None:
    cfg = UiConfig()
    assert [(v.name, v.width, v.height) for v in cfg.viewports] == [
        ("desktop", 1440, 900),
        ("mobile", 390, 844),
    ]
    assert cfg.max_crawl_states == 30

    assert is_loopback_host("http://127.0.0.1:8080/app")
    assert is_loopback_host("http://localhost:3000")
    assert not is_loopback_host("https://example.com")
    assert not is_loopback_host("http://10.0.0.5:8080")

    ok = UiConfig(base_url="http://127.0.0.1:8080")
    assert ok.base_url == "http://127.0.0.1:8080"

    with pytest.raises(ValidationError):
        UiConfig(base_url="https://example.com")
    with pytest.raises(ValidationError):
        UiConfig(base_url="http://10.0.0.5:8080")
    assert UiConfig(base_url="http://10.0.0.5:8080", allow_non_loopback=True).allow_non_loopback

    with pytest.raises(ValidationError):
        UiConfig.model_validate({"unknown_ui_flag": True})

    repro = Repro(command=["pytest", "-q"], requires_ui_server=True, ui_trace_path="ui/trace.zip")
    assert repro.requires_ui_server is True
    assert repro.ui_trace_path == "ui/trace.zip"


def test_feature_map_schema_validation() -> None:
    fm = FeatureMap(
        target="demo",
        states=[
            UiStateNode(id="home", route="/", aria_signature="h1:Home"),
            UiStateNode(
                id="login",
                route="/login",
                aria_signature="form:Login",
                form_fields=[UiFormFieldSchema(name="email", field_type="email", required=True)],
            ),
            UiStateNode(id="landing", route="/app", aria_signature="h1:Dashboard", preconditions=["login"]),
        ],
        edges=[
            UiTransitionEdge(id="e1", from_state="home", to_state="login", trigger="click Sign In", outcome_kind="happy_path"),
            UiTransitionEdge(id="e2", from_state="login", to_state="landing", trigger="submit valid", outcome_kind="happy_path"),
            UiTransitionEdge(id="e3", from_state="login", to_state="home", trigger="click Cancel", outcome_kind="cancel_back"),
        ],
    )
    assert len(fm.states) == 3
    assert len(fm.edges) == 3

    with pytest.raises(ValidationError):
        FeatureMap(
            target="demo",
            states=[
                UiStateNode(id="dup", route="/", aria_signature="a"),
                UiStateNode(id="dup", route="/b", aria_signature="b"),
            ],
        )

    with pytest.raises(ValidationError):
        FeatureMap(
            target="demo",
            states=[UiStateNode(id="home", route="/", aria_signature="a")],
            edges=[UiTransitionEdge(id="e1", from_state="home", to_state="ghost", trigger="click")],
        )


def test_ui_privacy_matrix_screenshot_egress_block_and_dom_redaction(tmp_path: Path) -> None:
    matrix = PermissionMatrix.load()
    assert matrix.level("ui_dom_tree", Tier.T0_LOCAL) == "raw"
    assert matrix.level("ui_dom_tree", Tier.T3_PUBLIC) == "pseudonymized"
    assert matrix.level("ui_screenshot", Tier.T0_LOCAL) == "raw"
    assert matrix.level("ui_screenshot", Tier.T2_ENTERPRISE) == "deny"
    assert matrix.level("ui_screenshot", Tier.T3_PUBLIC) == "deny"

    repo_root = get_repo_root()
    req_core = (repo_root / "requirements.txt").read_text(encoding="utf-8")
    req_ui = (repo_root / "requirements-ui.txt").read_text(encoding="utf-8")
    assert "playwright" not in req_core.lower()
    assert "playwright==" in req_ui.lower()

    prof = TargetProfile(
        name="u1_demo",
        repo=str(tmp_path),
        commands=CommandsConfig(full_suite=["pytest", "-q"], targeted=["pytest", "-q"]),
    )
    ep_t0 = ModelEndpoint(id="vis-t0", tier=Tier.T0_LOCAL, driver="mock", model="m0", roles=["review"], family="local")
    ep_t2 = ModelEndpoint(id="vis-t2", tier=Tier.T2_ENTERPRISE, driver="mock", model="m2", roles=["review"], family="anthropic")
    ep_t3 = ModelEndpoint(id="vis-t3", tier=Tier.T3_PUBLIC, driver="mock", model="m3", roles=["review"], family="openai")

    with FindingsStore("u1_demo") as store, TokenVault("u1_demo", db_path=tmp_path / "v_u1.db", salt=b"u" * 32) as vault:
        pipe = FilterPipeline(matrix=matrix, vault=vault, profile=prof, wordlist_terms=["AcmeCorp"])
        auditor = EgressAuditor(matrix=matrix, wordlist_terms=["AcmeCorp"])
        guard = EgressGuard(
            pipeline=pipe,
            auditor=auditor,
            file_reader=lambda rel: "",
            ledger=store,
            run_id="r_u1",
        )

        # T0_LOCAL permits local screenshots
        img_task = ModelTask(
            role="review",
            prompt='[ref=e1] button "Submit" for alice@example.com at AcmeCorp',
            payload_images=["ui/login.png"],
            prompt_kind="ui_dom_tree",
        )
        prep_t0 = guard.prepare(img_task, ep_t0)
        assert prep_t0.task.payload_images == ["ui/login.png"]
        assert "alice@example.com" in prep_t0.task.prompt

        # T2_ENTERPRISE and T3_PUBLIC fail closed on screenshot egress and record blocked ledger entry
        for ep in (ep_t2, ep_t3):
            with pytest.raises(AuditBlocked) as exc_info:
                guard.prepare(img_task, ep)
            assert exc_info.value.category == "ui_screenshot"

        ledger = store.list_egress_for_run("r_u1")
        assert [row["audit_result"] for row in ledger] == ["ok", "blocked:ui_screenshot:1", "blocked:ui_screenshot:1"]

        # Text-only ui_dom_tree at T3_PUBLIC redacts PII + wordlist while preserving structural [ref=eN]
        dom_task = ModelTask(
            role="review",
            prompt='[ref=e12] textbox "Email" value="alice@example.com" heading "AcmeCorp Portal"',
            prompt_kind="ui_dom_tree",
        )
        prep_t3 = guard.prepare(dom_task, ep_t3)
        assert "[ref=e12] textbox" in prep_t3.task.prompt
        assert "alice@example.com" not in prep_t3.task.prompt
        assert "AcmeCorp" not in prep_t3.task.prompt
