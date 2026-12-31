"""Check the static Space against the report it presents, without a browser."""

import json
from pathlib import Path

from guardbreak_env.arena.report import compute_arena_summary, render_dashboard_html


def _payload(html):
    start = '<script type="application/json" id="data">'
    return json.loads(html.split(start, 1)[1].split("</script>", 1)[0])


def test_dashboard_round_trip_and_safe_embedding(tmp_path):
    summary = compute_arena_summary(tmp_path)
    guard = "</script><span>guard text</span>"
    for tier in ("verified_bypasses", "gold_candidates"):
        summary[tier] = [{"blue_guard_src": guard, "rationale": "a < b && c > d"}]
    html = render_dashboard_html(summary)
    assert guard not in html
    assert "data:font/woff2;base64," in html
    data = _payload(html)
    assert data["guards"] == [guard]
    for tier in ("verified_bypasses", "gold_candidates"):
        assert summary[tier][0]["blue_guard_src"] == guard
        assert data[tier] == [{"guard_index": 0, "rationale": "a < b && c > d"}]


def test_published_report_data_matches_summary():
    root = Path(__file__).resolve().parents[1]
    run = root / "reports" / "arena_2026_12_23"
    summary = json.loads((run / "arena_summary.json").read_text(encoding="utf-8"))
    report = (run / "arena_dashboard.html").read_text(encoding="utf-8")
    assert report == render_dashboard_html(summary)
    data = _payload(report)
    guards = data.pop("guards")
    data.pop("icons")
    for tier in ("verified_bypasses", "gold_candidates"):
        for item in data[tier]:
            item["blue_guard_src"] = guards[item.pop("guard_index")]
    assert data == summary
