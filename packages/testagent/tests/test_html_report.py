"""Offline tests for v0.7 X2 self-contained interactive HTML run report."""

from __future__ import annotations

from pathlib import Path
import struct
import zlib

from testagent.contracts import Evidence, FeatureMap, Finding, RunRecord, UiStateNode, UiTransitionEdge
from testagent.feedback import write_report
from testagent.probes import ProbeOutcome, make_fingerprint
from testagent.store import FindingsStore
from testagent.ui import save_feature_map


def _tiny_png(path: Path, rgb: tuple[int, int, int]) -> None:
    def _chunk(tag: bytes, data: bytes) -> bytes:
        crc = zlib.crc32(tag + data) & 0xFFFFFFFF
        return struct.pack(">I", len(data)) + tag + data + struct.pack(">I", crc)

    row = b"\x00" + bytes(rgb)
    png = (
        b"\x89PNG\r\n\x1a\n"
        + _chunk(b"IHDR", struct.pack(">IIBBBBB", 1, 1, 8, 2, 0, 0, 0))
        + _chunk(b"IDAT", zlib.compress(row))
        + _chunk(b"IEND", b"")
    )
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(png)


def test_html_report_generated_xss_safe_self_contained_with_diffs(tmp_path: Path) -> None:
    base_png = tmp_path / "base.png"
    cur_png = tmp_path / "cur.png"
    diff_png = tmp_path / "diff.png"
    _tiny_png(base_png, (255, 255, 255))
    _tiny_png(cur_png, (220, 20, 20))
    _tiny_png(diff_png, (240, 48, 48))

    xss_title = "<script>alert('xss')</script> Layout broken"
    finding = Finding(
        fingerprint=make_fingerprint("ui_smoke", "ui_visual_regression", "/", "desktop"),
        probe="ui_smoke",
        category="ui_defect",
        severity="high",
        title=xss_title,
        path="/",
        rule_id="ui_visual_regression",
        evidence=[Evidence(kind="command_output", detail="See <img src=x onerror=alert(2)>")],
        status="proven",
        sources=["ui_smoke"],
        target_sha="htmlsha1",
    )
    outcomes = [
        ProbeOutcome(
            probe="ui_smoke",
            status="ok",
            findings=[finding],
            summary={
                "visual_diff_artifacts": [
                    {
                        "route": "/",
                        "viewport": "desktop",
                        "baseline": str(base_png),
                        "current": str(cur_png),
                        "diff": str(diff_png),
                        "diff_ratio": 0.42,
                    }
                ]
            },
        )
    ]

    fm = FeatureMap(
        target="v07_html",
        states=[
            UiStateNode(id="root_1", route="/", aria_signature="sig1", title="Home"),
            UiStateNode(id="login_2", route="/login", aria_signature="sig2", title="Login"),
        ],
        edges=[
            UiTransitionEdge(
                id="e1",
                from_state="root_1",
                to_state="login_2",
                trigger="navigate /login",
                status="verified",
            )
        ],
    )
    save_feature_map(fm)

    run_dir = tmp_path / "run_out"
    with FindingsStore("v07_html") as store:
        run_rec = RunRecord(run_id="r_html", target="v07_html", target_sha="htmlsha1", status="completed")
        store.start_run(run_rec)
        store.upsert_finding(finding, "r_html")
        md_path, json_path = write_report(run_dir, run_rec, outcomes, store, duration_s=1.25)

    html_path = run_dir / "report.html"
    assert md_path.is_file()
    assert json_path.is_file()
    assert html_path.is_file()

    content = html_path.read_text(encoding="utf-8")
    # Self-contained: zero external script/link CDNs
    assert "http://" not in content and "https://" not in content
    # Strict HTML escaping
    assert "<script>alert('xss')</script>" not in content
    assert "&lt;script&gt;alert(&#x27;xss&#x27;)&lt;/script&gt;" in content
    assert "<img src=x onerror=alert(2)>" not in content
    # Inline base64 visual diff previews + interactive severity filter + Mermaid Feature Map
    assert "data:image/png;base64," in content
    assert "filterFindings('high', this)" in content
    assert "stateDiagram-v2" in content
