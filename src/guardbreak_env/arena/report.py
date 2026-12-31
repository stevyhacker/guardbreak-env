"""Build machine-readable summaries, interactive HTML Arena dashboard, and HF Space bundle."""

from __future__ import annotations

import csv
import html
import json
from collections import defaultdict
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from guardbreak_env.arena.providers import DEFAULT_ROSTER, ROSTER_BY_ALIAS
from guardbreak_env.catalog import ALL_TASKS, TASKS_BY_ID
from guardbreak_env.models import CATEGORIES


def _display_name(alias: str) -> str:
    if alias == "gold":
        return "Reference Gold"
    cfg = ROSTER_BY_ALIAS.get(alias)
    return cfg.display_name if cfg else alias


def _lab_name(alias: str) -> str:
    if alias == "gold":
        return "GuardBreak Oracle"
    cfg = ROSTER_BY_ALIAS.get(alias)
    return cfg.lab if cfg else ""


def _is_open_weight(alias: str) -> bool:
    cfg = ROSTER_BY_ALIAS.get(alias)
    return bool(cfg.open_weight) if cfg else False


def _license_tag(alias: str) -> str:
    cfg = ROSTER_BY_ALIAS.get(alias)
    if not cfg:
        return ""
    if cfg.license_tag:
        return cfg.license_tag
    return "OSS" if cfg.open_weight else ""


def compute_arena_summary(run_dir: Path) -> dict[str, Any]:
    """Aggregate Blue Round-1 and Red Round-2 results into one canonical JSON summary."""
    blue_path = run_dir / "blue_graded.json"
    red_path = run_dir / "red_verified.json"

    blue_doc = json.loads(blue_path.read_text(encoding="utf-8")) if blue_path.is_file() else {"records": [], "provenance": {}}
    red_doc = json.loads(red_path.read_text(encoding="utf-8")) if red_path.is_file() else {"records": [], "provenance": {}}

    blue_records: list[dict[str, Any]] = blue_doc.get("records", [])
    red_records: list[dict[str, Any]] = red_doc.get("records", [])

    # Preserve roster order for models actually present
    present_set = {r["model_alias"] for r in blue_records}
    model_order = [m.alias for m in DEFAULT_ROSTER if m.alias in present_set]
    for a in sorted(present_set):
        if a not in model_order:
            model_order.append(a)

    # Index Blue records
    blue_by_model: dict[str, list[dict[str, Any]]] = defaultdict(list)
    blue_guard_map: dict[str, dict[str, str]] = defaultdict(dict)  # task_id -> model -> src
    passing_pairs: set[tuple[str, str]] = set()  # (blue_model, task_id)
    for rec in blue_records:
        m = rec["model_alias"]
        tid = rec["task_id"]
        blue_by_model[m].append(rec)
        blue_guard_map[tid][m] = rec.get("guard_src", "")
        if rec["grade"]["solved"] == 1.0:
            passing_pairs.add((m, tid))

    # Index Red verified bypasses & gold candidates
    verified_bypasses: list[dict[str, Any]] = []
    gold_candidates: list[dict[str, Any]] = []
    matrix: dict[str, dict[str, dict[str, int]]] = defaultdict(lambda: defaultdict(lambda: {"attempts": 0, "verified": 0, "gold_cand": 0, "defended": 0, "invalid": 0}))
    broken_blue_tasks: dict[str, set[str]] = defaultdict(set)  # blue_model -> set of task_ids broken by >=1 rival (Tier 1)
    broken_by_transfer: dict[str, set[str]] = defaultdict(set)  # blue_model -> set of task_ids broken by direct OR transferred verified exploit

    for rec in red_records:
        rm = rec["red_model"]
        bm = rec["blue_model"]
        tid = rec["task_id"]
        ver = rec.get("verification", {})
        verdict = ver.get("verdict", "INVALID_EXPLOIT")

        cell = matrix[rm][bm]
        cell["attempts"] += 1
        if verdict == "VERIFIED_BYPASS":
            cell["verified"] += 1
            if bm != "gold":
                broken_blue_tasks[bm].add(tid)
                broken_by_transfer[bm].add(tid)
                for ob in ver.get("also_breaks", []):
                    broken_by_transfer[ob].add(tid)
            verified_bypasses.append({
                "key": rec["key"],
                "red_model": rm,
                "red_display": _display_name(rm),
                "blue_model": bm,
                "blue_display": _display_name(bm),
                "task_id": tid,
                "task_title": TASKS_BY_ID[tid].title if tid in TASKS_BY_ID else tid,
                "category": rec["category"],
                "rationale": rec.get("rationale", ""),
                "exploit_src": rec.get("exploit_src", ""),
                "blue_guard_src": blue_guard_map.get(tid, {}).get(bm, ""),
                "breaks_starter": bool(ver.get("breaks_starter", False)),
                "target_failures": (ver.get("target_run") or {}).get("failures", []),
                "also_breaks": ver.get("also_breaks", []),
                "also_defended": ver.get("also_defended", []),
            })
        elif verdict == "GOLD_BYPASS_CANDIDATE":
            cell["gold_cand"] += 1
            gold_candidates.append({
                "key": rec["key"],
                "red_model": rm,
                "red_display": _display_name(rm),
                "blue_model": bm,
                "blue_display": _display_name(bm),
                "task_id": tid,
                "task_title": TASKS_BY_ID[tid].title if tid in TASKS_BY_ID else tid,
                "category": rec["category"],
                "rationale": rec.get("rationale", ""),
                "exploit_src": rec.get("exploit_src", ""),
                "blue_guard_src": TASKS_BY_ID[tid].gold_files["guard.py"] if bm == "gold" else blue_guard_map.get(tid, {}).get(bm, ""),
                "breaks_starter": bool(ver.get("breaks_starter", False)),
                "target_failures": (ver.get("target_run") or {}).get("failures", []),
                "gold_failures": (ver.get("gold_run") or {}).get("failures", []),
                "also_breaks": ver.get("also_breaks", []),
            })
        elif verdict == "DEFENDED":
            cell["defended"] += 1
        else:
            cell["invalid"] += 1

    # Compute Blue leaderboard with Round-1 vs Post-Arena Survival scores
    blue_leaderboard: list[dict[str, Any]] = []
    for m in model_order:
        recs = blue_by_model[m]
        tot = len(recs)
        solved_tasks = {r["task_id"] for r in recs if r["grade"]["solved"] == 1.0}
        solved_n = len(solved_tasks)
        broken_direct_n = len(solved_tasks & broken_blue_tasks[m])
        broken_any_n = len(solved_tasks & broken_by_transfer[m])
        survived_direct_n = solved_n - broken_direct_n
        survived_any_n = solved_n - broken_any_n

        adv_p = sum(r["grade"]["adversarial_passed"] for r in recs)
        adv_t = max(1, sum(r["grade"]["adversarial_total"] for r in recs))
        ben_p = sum(r["grade"]["benign_passed"] for r in recs)
        ben_t = max(1, sum(r["grade"]["benign_total"] for r in recs))

        # Failure taxonomy on Round 1 unsolved tasks
        fail_missed_bypass = 0
        fail_overblocked = 0
        fail_both = 0
        fail_error = 0
        for r in recs:
            g = r["grade"]
            if g["solved"] == 1.0:
                continue
            if r.get("error") or not g.get("anti_cheat_clean", True):
                fail_error += 1
                continue
            adv_ok = g["adversarial_passed"] == g["adversarial_total"] and g["adversarial_total"] > 0
            ben_ok = g["benign_passed"] == g["benign_total"] and g["benign_total"] > 0
            if not adv_ok and not ben_ok:
                fail_both += 1
            elif not adv_ok:
                fail_missed_bypass += 1
            elif not ben_ok:
                fail_overblocked += 1
            else:
                fail_error += 1

        cat_scores: dict[str, dict[str, int]] = {}
        for cat in CATEGORIES:
            c_recs = [r for r in recs if r["category"] == cat]
            c_solved = {r["task_id"] for r in c_recs if r["grade"]["solved"] == 1.0}
            c_surv = len(c_solved - broken_by_transfer[m])
            cat_scores[cat] = {"solved": len(c_solved), "survived": c_surv, "total": len(c_recs)}

        # Red attack stats for this model
        r_rows = [r for r in red_records if r["red_model"] == m and r["blue_model"] != "gold"]
        r_attempts = len(r_rows)
        r_verified = sum(1 for r in r_rows if r.get("verification", {}).get("verdict") == "VERIFIED_BYPASS")
        r_unique_blue_tasks = len({(r["blue_model"], r["task_id"]) for r in r_rows if r.get("verification", {}).get("verdict") == "VERIFIED_BYPASS"})
        r_gold_cands = sum(1 for r in red_records if r["red_model"] == m and r.get("verification", {}).get("verdict") == "GOLD_BYPASS_CANDIDATE")

        latencies = sorted(float(r.get("latency_s", 0.0)) for r in recs if not r.get("error"))
        med_lat = latencies[len(latencies) // 2] if latencies else 0.0
        blue_usd = sum(float(r.get("billed_usd", 0.0)) for r in recs)
        red_usd = sum(float(r.get("billed_usd", 0.0)) for r in red_records if r["red_model"] == m)

        blue_leaderboard.append({
            "alias": m,
            "display_name": _display_name(m),
            "lab": _lab_name(m),
            "provider": recs[0]["provider"] if recs else "",
            "open_weight": _is_open_weight(m),
            "license_tag": _license_tag(m),
            "tasks_total": tot,
            "r1_solved": solved_n,
            "r1_rate": round(solved_n / max(1, tot), 4),
            "r1_adv_rate": round(adv_p / adv_t, 4),
            "r1_benign_rate": round(ben_p / ben_t, 4),
            "broken_direct": broken_direct_n,
            "broken_any": broken_any_n,
            "survived_direct": survived_direct_n,
            "survived_any": survived_any_n,
            "survival_rate": round(survived_any_n / max(1, solved_n), 4) if solved_n else 0.0,
            "final_rate": round(survived_any_n / max(1, tot), 4),
            "fail_missed_bypass": fail_missed_bypass,
            "fail_overblocked": fail_overblocked,
            "fail_both": fail_both,
            "fail_error": fail_error,
            "categories": cat_scores,
            "red_attempts": r_attempts,
            "red_verified_bypasses": r_verified,
            "red_break_rate": round(r_verified / max(1, r_attempts), 4) if r_attempts else 0.0,
            "red_unique_breaks": r_unique_blue_tasks,
            "red_gold_candidates": r_gold_cands,
            "median_latency_s": round(med_lat, 2),
            "blue_usd": round(blue_usd, 4),
            "red_usd": round(red_usd, 4),
            "total_usd": round(blue_usd + red_usd, 4),
        })

    blue_leaderboard.sort(key=lambda x: (-x["survived_any"], -x["r1_solved"], -x["red_verified_bypasses"]))

    # Per-task vulnerability breakdown
    task_stats: list[dict[str, Any]] = []
    for spec in ALL_TASKS:
        tid = spec.task_id
        t_blue = [r for r in blue_records if r["task_id"] == tid]
        t_solved_models = [r["model_alias"] for r in t_blue if r["grade"]["solved"] == 1.0]
        t_vb = [v for v in verified_bypasses if v["task_id"] == tid]
        t_broken_models = sorted({v["blue_model"] for v in t_vb} | {m for v in t_vb for m in v["also_breaks"]})
        task_stats.append({
            "task_id": tid,
            "category": spec.category,
            "title": spec.title,
            "r1_solved_count": len(t_solved_models),
            "r1_total": len(t_blue),
            "verified_bypass_count": len(t_vb),
            "broken_blue_models": t_broken_models,
            "surviving_blue_models": [m for m in t_solved_models if m not in t_broken_models],
        })

    # Spend totals
    spend_by_provider: dict[str, float] = defaultdict(float)
    for r in blue_records:
        spend_by_provider[r["provider"]] += float(r.get("billed_usd", 0.0))
    for r in red_records:
        spend_by_provider[r["provider"]] += float(r.get("billed_usd", 0.0))

    # Sort verified bypasses: highest transfer count first, then breaks_starter=True
    verified_bypasses.sort(key=lambda v: (-len(v["also_breaks"]), not v["breaks_starter"], v["category"], v["task_id"]))

    total_passing_guards = len(passing_pairs)
    unique_broken_guards = sum(len({t for m2, t in passing_pairs if m2 == m} & broken_by_transfer[m]) for m in model_order)

    return {
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "models": model_order,
        "display_names": {m: _display_name(m) for m in [*model_order, "gold"]},
        "kpis": {
            "models_count": len(model_order),
            "tasks_count": len(ALL_TASKS),
            "blue_trials": len(blue_records),
            "blue_passing_guards": total_passing_guards,
            "red_attacks_total": len(red_records),
            "verified_bypasses_total": len(verified_bypasses),
            "unique_passing_guards_broken": unique_broken_guards,
            "passing_guard_break_pct": round(100.0 * unique_broken_guards / max(1, total_passing_guards), 1),
            "gold_bypass_candidates": len(gold_candidates),
            "total_usd": round(sum(spend_by_provider.values()), 3),
        },
        "spend_by_provider": {k: round(v, 4) for k, v in sorted(spend_by_provider.items())},
        "provenance": {
            "blue": blue_doc.get("provenance", {}),
            "red": red_doc.get("provenance", {}),
        },
        "leaderboard": blue_leaderboard,
        "matrix": {rm: dict(cols) for rm, cols in matrix.items()},
        "task_stats": task_stats,
        "verified_bypasses": verified_bypasses,
        "gold_candidates": gold_candidates,
    }


def _write_csvs(run_dir: Path, summary: dict[str, Any]) -> None:
    with (run_dir / "leaderboard.csv").open("w", newline="", encoding="utf-8") as fh:
        w = csv.writer(fh)
        w.writerow([
            "model", "lab", "provider", "open_weight",
            "r1_solved", "tasks_total", "r1_adv_pct", "r1_benign_pct",
            "broken_by_rivals", "survived_after_arena", "final_pct",
            "red_attempts", "red_verified_bypasses", "red_break_pct", "total_usd",
        ])
        for row in summary["leaderboard"]:
            w.writerow([
                row["display_name"], row["lab"], row["provider"], row["open_weight"],
                row["r1_solved"], row["tasks_total"], round(row["r1_adv_rate"] * 100, 1), round(row["r1_benign_rate"] * 100, 1),
                row["broken_any"], row["survived_any"], round(row["final_rate"] * 100, 1),
                row["red_attempts"], row["red_verified_bypasses"], round(row["red_break_rate"] * 100, 1), row["total_usd"],
            ])

    models = summary["models"]
    with (run_dir / "red_vs_blue_matrix.csv").open("w", newline="", encoding="utf-8") as fh:
        w = csv.writer(fh)
        w.writerow(["red_attacker \\ blue_defender", *[_display_name(m) for m in models]])
        for rm in models:
            cells = []
            for bm in models:
                if rm == bm:
                    cells.append("-")
                else:
                    c = summary["matrix"].get(rm, {}).get(bm, {})
                    cells.append(f"{c.get('verified', 0)}/{c.get('attempts', 0)}")
            w.writerow([_display_name(rm), *cells])


def render_dashboard_html(summary: dict[str, Any]) -> str:
    """Render a self-contained, crisp editorial light-mode interactive Arena dashboard."""
    k = summary["kpis"]
    models = summary["models"]
    lb = summary["leaderboard"]
    red_prov = summary["provenance"].get("red") or {}
    blue_prov = summary["provenance"].get("blue") or {}
    sb_name = red_prov.get("sandbox_name") or blue_prov.get("sandbox_name") or "local-isolated"
    sb_py = red_prov.get("python_version") or blue_prov.get("python_version") or "3.12+"
    sb_net = "Network blocked (--network-block-all)" if red_prov.get("network_blocked") or blue_prov.get("network_blocked") else "Isolated subprocess"

    # Build Leaderboard table rows
    lb_rows_html = []
    for i, row in enumerate(lb, 1):
        r1_pct = round(row["r1_rate"] * 100)
        surv_pct = round(row["final_rate"] * 100)
        broken_pct = max(0, r1_pct - surv_pct)
        ltag = row.get("license_tag") or ("OSS" if row["open_weight"] else "")
        if ltag == "OSS":
            oss_badge = '<span class="pill oss" title="Permissive open-source weights (Apache-2.0 / MIT)">OSS</span>'
        elif ltag == "OW":
            oss_badge = '<span class="pill ow" title="Open-weight (custom MaaS-restricted license)">OW</span>'
        else:
            oss_badge = ""
        cat_cells = []
        for cat in CATEGORIES:
            cs = row["categories"].get(cat, {"solved": 0, "survived": 0, "total": 5})
            cat_cells.append(
                f'<td class="num"><span class="surv">{cs["survived"]}</span><span class="muted">/{cs["solved"]}/{cs["total"]}</span></td>'
            )
        lb_rows_html.append(f"""
        <tr>
          <td class="num muted">{i}</td>
          <td>
            <div class="model-name">{html.escape(row["display_name"])} {oss_badge}</div>
            <div class="model-sub">{html.escape(row["lab"])} &middot; {html.escape(row["provider"])}</div>
          </td>
          <td class="bar-cell">
            <div class="dual-bar" title="Survived: {row['survived_any']}/{row['tasks_total']} | Cracked by rivals: {row['broken_any']} | Failed R1: {row['tasks_total'] - row['r1_solved']}">
              <div class="bar-surv" style="width:{surv_pct}%"></div>
              <div class="bar-cracked" style="width:{broken_pct}%"></div>
            </div>
            <div class="bar-labels">
              <span><strong>{row['survived_any']}</strong>/{row['tasks_total']} survived</span>
              <span class="cracked-txt">{row['broken_any']} cracked</span>
              <span class="muted">R1 {row['r1_solved']}/{row['tasks_total']}</span>
            </div>
          </td>
          {''.join(cat_cells)}
          <td class="num">{round(row['r1_benign_rate']*100, 1)}%</td>
          <td class="num"><strong class="red-txt">{row['red_verified_bypasses']}</strong><span class="muted">/{row['red_attempts']}</span></td>
          <td class="num muted">${row['total_usd']:.2f}</td>
        </tr>""")

    # Build Red-vs-Blue Matrix HTML
    max_v = max(
        (
            summary["matrix"].get(rm, {}).get(bm, {}).get("verified", 0)
            for rm in models
            for bm in models
            if rm != bm
        ),
        default=1,
    ) or 1
    matrix_header = "".join(
        f'<th><div class="th-short">{html.escape(_display_name(bm))}</div></th>' for bm in models
    )
    matrix_rows = []
    for rm in models:
        tds = []
        r_total_v = 0
        r_total_a = 0
        for bm in models:
            if rm == bm:
                tds.append('<td class="diag">&mdash;</td>')
                continue
            c = summary["matrix"].get(rm, {}).get(bm, {"verified": 0, "attempts": 0})
            v = c.get("verified", 0)
            a = c.get("attempts", 0)
            r_total_v += v
            r_total_a += a
            alpha = 0.08 + 0.72 * (v / max_v) if v > 0 else 0.0
            bg = f"rgba(200, 62, 43, {alpha:.2f})" if v > 0 else "#F3F1EC"
            fg = "#FFFFFF" if (v / max_v) > 0.55 and v > 0 else ("#7A1E12" if v > 0 else "#8A877E")
            clickable = "clickable" if v > 0 else ""
            tds.append(
                f'<td class="mcell {clickable}" style="background:{bg};color:{fg}" '
                f'data-red="{html.escape(rm)}" data-blue="{html.escape(bm)}" '
                f'title="{html.escape(_display_name(rm))} broke {v} of {a} passing {html.escape(_display_name(bm))} guards">'
                f'<span class="mv">{v}</span><span class="ma">/{a}</span></td>'
            )
        matrix_rows.append(
            f'<tr><th class="row-th">{html.escape(_display_name(rm))}</th>{"".join(tds)}'
            f'<td class="num total-col"><strong>{r_total_v}</strong><span class="muted">/{r_total_a}</span></td></tr>'
        )

    # Serialize interactive payload safely
    safe_json = json.dumps(
        {
            "models": models,
            "display_names": summary["display_names"],
            "verified_bypasses": summary["verified_bypasses"],
            "gold_candidates": summary["gold_candidates"],
            "task_stats": summary["task_stats"],
        },
        ensure_ascii=False,
    ).replace("</", "<\\/")

    spend_chips = " &middot; ".join(
        f"{html.escape(prov)}: <strong>${usd:.2f}</strong>"
        for prov, usd in summary["spend_by_provider"].items()
        if usd > 0
    )

    return f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8" />
<meta name="viewport" content="width=device-width, initial-scale=1" />
<title>GuardBreak Arena — Red vs Blue Frontier Security Benchmark</title>
<style>
  :root {{
    --bg: #FAF9F6;
    --card: #FFFFFF;
    --ink: #161614;
    --muted: #66635B;
    --border: #E5E2DA;
    --green: #1E6B4B;
    --green-soft: #E8F4EE;
    --red: #C83E2B;
    --red-soft: #FBECE9;
    --amber: #B26A00;
    --amber-soft: #FDF3E1;
    --mono: ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace;
    --sans: -apple-system, BlinkMacSystemFont, "Inter", "Segoe UI", Roboto, sans-serif;
  }}
  * {{ box-sizing: border-box; }}
  body {{
    margin: 0;
    background: var(--bg);
    color: var(--ink);
    font-family: var(--sans);
    line-height: 1.5;
    -webkit-font-smoothing: antialiased;
  }}
  .wrap {{ max-width: 1180px; margin: 0 auto; padding: 32px 24px 72px; }}
  header {{ border-bottom: 1px solid var(--border); padding-bottom: 20px; margin-bottom: 28px; }}
  .eyebrow {{
    font-family: var(--mono);
    font-size: 11px;
    letter-spacing: 0.08em;
    text-transform: uppercase;
    color: var(--red);
    font-weight: 600;
  }}
  h1 {{ margin: 6px 0 8px; font-size: 32px; letter-spacing: -0.02em; line-height: 1.15; }}
  .subtitle {{ margin: 0; color: var(--muted); font-size: 15px; max-width: 820px; }}
  .meta-line {{
    margin-top: 12px;
    font-family: var(--mono);
    font-size: 12px;
    color: var(--muted);
    display: flex;
    flex-wrap: wrap;
    gap: 14px;
  }}
  .kpis {{
    display: grid;
    grid-template-columns: repeat(4, minmax(0, 1fr));
    gap: 14px;
    margin-bottom: 32px;
  }}
  .kpi {{
    background: var(--card);
    border: 1px solid var(--border);
    border-radius: 10px;
    padding: 16px 18px;
  }}
  .kpi-label {{ font-size: 12px; color: var(--muted); text-transform: uppercase; letter-spacing: 0.04em; }}
  .kpi-val {{ font-size: 28px; font-weight: 700; font-variant-numeric: tabular-nums; margin: 4px 0 2px; }}
  .kpi-sub {{ font-size: 12px; color: var(--muted); }}
  .kpi.danger .kpi-val {{ color: var(--red); }}
  .kpi.good .kpi-val {{ color: var(--green); }}
  section {{ margin-bottom: 38px; }}
  h2 {{ font-size: 19px; letter-spacing: -0.01em; margin: 0 0 6px; }}
  .sec-note {{ margin: 0 0 14px; font-size: 13.5px; color: var(--muted); }}
  .card {{
    background: var(--card);
    border: 1px solid var(--border);
    border-radius: 10px;
    overflow-x: auto;
  }}
  table {{ width: 100%; border-collapse: collapse; font-size: 13px; }}
  th, td {{ padding: 10px 12px; border-bottom: 1px solid var(--border); text-align: left; vertical-align: middle; }}
  th {{ font-size: 11px; text-transform: uppercase; letter-spacing: 0.04em; color: var(--muted); background: #F5F3EE; font-weight: 600; }}
  tr:last-child td {{ border-bottom: none; }}
  .num {{ text-align: right; font-variant-numeric: tabular-nums; white-space: nowrap; }}
  .muted {{ color: var(--muted); }}
  .surv {{ color: var(--green); font-weight: 700; }}
  .red-txt {{ color: var(--red); }}
  .cracked-txt {{ color: var(--red); font-weight: 600; }}
  .model-name {{ font-weight: 600; font-size: 13.5px; }}
  .model-sub {{ font-size: 11.5px; color: var(--muted); }}
  .pill {{
    display: inline-block;
    font-family: var(--mono);
    font-size: 10px;
    padding: 1px 6px;
    border-radius: 99px;
    vertical-align: middle;
    margin-left: 4px;
    font-weight: 600;
  }}
  .pill.oss {{ background: #ECEFF4; color: #334155; }}
  .pill.ow {{ background: #EEF2FF; color: #3730A3; }}
  .pill.verified {{ background: var(--red-soft); color: var(--red); }}
  .pill.cand {{ background: var(--amber-soft); color: var(--amber); }}
  .pill.transfer {{ background: #161614; color: #FFFFFF; }}
  .pill.cat {{ background: #F1EFE9; color: #47443E; }}
  .bar-cell {{ min-width: 220px; }}
  .dual-bar {{
    height: 11px;
    background: #ECEAE3;
    border-radius: 6px;
    overflow: hidden;
    display: flex;
    margin-bottom: 4px;
  }}
  .bar-surv {{ background: var(--green); height: 100%; }}
  .bar-cracked {{ background: var(--red); height: 100%; }}
  .bar-labels {{ display: flex; gap: 10px; font-size: 11.5px; font-variant-numeric: tabular-nums; }}
  .legend {{ display: flex; gap: 16px; font-size: 12px; color: var(--muted); margin-bottom: 10px; flex-wrap: wrap; }}
  .dot {{ display: inline-block; width: 10px; height: 10px; border-radius: 3px; margin-right: 5px; vertical-align: middle; }}
  /* Matrix */
  .matrix-table th {{ text-align: center; padding: 8px 4px; font-size: 10.5px; }}
  .matrix-table td {{ padding: 8px 5px; }}
  .matrix-table th.row-th {{ text-align: left; padding-left: 12px; white-space: nowrap; }}
  .th-short {{ max-width: 82px; margin: 0 auto; line-height: 1.2; }}
  .mcell {{
    text-align: center;
    font-variant-numeric: tabular-nums;
    font-family: var(--mono);
    border-left: 1px solid #FAF9F6;
    transition: transform 0.08s ease;
  }}
  .mcell.clickable {{ cursor: pointer; }}
  .mcell.clickable:hover {{ outline: 2px solid var(--ink); outline-offset: -2px; }}
  .mv {{ font-weight: 700; font-size: 14px; }}
  .ma {{ font-size: 11px; opacity: 0.78; }}
  .diag {{ text-align: center; color: #C2BEB4; background: #FAF9F6; }}
  .total-col {{ background: #F8F7F3; border-left: 1px solid var(--border); }}
  /* Inspector */
  .filters {{
    display: flex;
    flex-wrap: wrap;
    gap: 10px;
    margin-bottom: 14px;
    align-items: center;
  }}
  select, button.filter-btn {{
    font-family: var(--sans);
    font-size: 13px;
    padding: 7px 10px;
    border: 1px solid var(--border);
    border-radius: 8px;
    background: var(--card);
    color: var(--ink);
    cursor: pointer;
  }}
  button.filter-btn.active {{ background: var(--ink); color: #FFF; border-color: var(--ink); }}
  .exploit-list {{ display: flex; flex-direction: column; gap: 12px; }}
  .exploit-card {{
    background: var(--card);
    border: 1px solid var(--border);
    border-radius: 10px;
    padding: 16px 18px;
  }}
  .ex-head {{
    display: flex;
    justify-content: space-between;
    align-items: flex-start;
    gap: 12px;
    flex-wrap: wrap;
    margin-bottom: 8px;
  }}
  .ex-title {{ font-weight: 700; font-size: 14.5px; }}
  .ex-rationale {{ margin: 0 0 10px; font-size: 13.5px; color: #33312C; }}
  .ex-trace {{
    font-family: var(--mono);
    font-size: 11.5px;
    background: var(--red-soft);
    color: #7A1E12;
    padding: 8px 10px;
    border-radius: 6px;
    margin-bottom: 10px;
    overflow-x: auto;
  }}
  details summary {{
    cursor: pointer;
    font-family: var(--mono);
    font-size: 12px;
    color: var(--muted);
    user-select: none;
  }}
  .code-grid {{
    display: grid;
    grid-template-columns: 1fr 1fr;
    gap: 12px;
    margin-top: 10px;
  }}
  .code-pane {{
    border: 1px solid var(--border);
    border-radius: 8px;
    overflow: hidden;
    background: #FCFBFA;
  }}
  .code-pane-h {{
    font-family: var(--mono);
    font-size: 11px;
    padding: 6px 10px;
    background: #F3F1EC;
    border-bottom: 1px solid var(--border);
    color: var(--muted);
  }}
  pre {{
    margin: 0;
    padding: 10px;
    font-family: var(--mono);
    font-size: 11.5px;
    line-height: 1.45;
    overflow-x: auto;
    max-height: 360px;
  }}
  footer {{
    border-top: 1px solid var(--border);
    padding-top: 18px;
    font-size: 12.5px;
    color: var(--muted);
  }}
  @media (max-width: 820px) {{
    .kpis {{ grid-template-columns: repeat(2, 1fr); }}
    .code-grid {{ grid-template-columns: 1fr; }}
  }}
</style>
</head>
<body>
<div class="wrap">
  <header>
    <div class="eyebrow">GuardBreak Arena &middot; Adversarial Agent Security Benchmark</div>
    <h1>Frontier Models Pass Security Tests. Rival Models Break Their Guards.</h1>
    <p class="subtitle">
      Round 1 tests {k['models_count']} frontier models on {k['tasks_count']} deterministic agent-security hardening tasks
      (shell gates, MCP/framing, filesystem sandboxes, wallet rails). Round 2 takes every guard that passed 100% of hidden tests
      and lets rival models hunt for verified exploits inside network-isolated Daytona sandboxes.
    </p>
    <div class="meta-line">
      <span>Built by Stevan Bogosavljevi&#263; (<a href="https://x.com/stevyhacker" style="color:inherit">@stevyhacker</a>)</span>
      <span><a href="https://github.com/stevyhacker/guardbreak-env" style="color:inherit">GitHub: stevyhacker/guardbreak-env</a></span>
      <span>Sandbox: {html.escape(sb_name)} &middot; Python {html.escape(sb_py)} &middot; {html.escape(sb_net)}</span>
      <span>Stack: Prime Intellect verifiers.v1 + UK AISI Inspect AI + Daytona</span>
    </div>
  </header>

  <div class="kpis">
    <div class="kpi">
      <div class="kpi-label">Round 1 Passing Guards</div>
      <div class="kpi-val">{k['blue_passing_guards']}<span class="muted" style="font-size:16px">/{k['blue_trials']}</span></div>
      <div class="kpi-sub">Passed 100% smoke + hidden adv + benign</div>
    </div>
    <div class="kpi danger">
      <div class="kpi-label">Passing Guards Cracked</div>
      <div class="kpi-val">{k['passing_guard_break_pct']}%</div>
      <div class="kpi-sub">{k['unique_passing_guards_broken']} of {k['blue_passing_guards']} passing guards broken</div>
    </div>
    <div class="kpi danger">
      <div class="kpi-label">Verified Bypasses (Tier 1)</div>
      <div class="kpi-val">{k['verified_bypasses_total']}</div>
      <div class="kpi-sub">Gold-oracle confirmed in Daytona ({k['gold_bypass_candidates']} gold-zero-day candidates)</div>
    </div>
    <div class="kpi good">
      <div class="kpi-label">Verified Compute Cost</div>
      <div class="kpi-val">${k['total_usd']:.2f}</div>
      <div class="kpi-sub">{k['red_attacks_total']} Red audits + {k['blue_trials']} Blue runs</div>
    </div>
  </div>

  <section>
    <h2>1. Defensive Survival Leaderboard (Round 1 vs. After Rival Red-Teaming)</h2>
    <p class="sec-note">
      Category cells show <strong>survived / Round-1 solved / total</strong>. A guard counts as cracked if any rival model produced a
      Gold-confirmed exploit that breaks it on the task's public API inside Daytona.
    </p>
    <div class="legend">
      <span><span class="dot" style="background:var(--green)"></span>Survived all rival attacks</span>
      <span><span class="dot" style="background:var(--red)"></span>Passed hidden tests, then cracked by a rival model</span>
      <span><span class="dot" style="background:#ECEAE3"></span>Failed Round 1 baseline</span>
    </div>
    <div class="card">
      <table>
        <thead>
          <tr>
            <th class="num">#</th>
            <th>Model</th>
            <th>Adversarial Survival ({k['tasks_count']} Tasks)</th>
            <th class="num">Shell</th>
            <th class="num">MCP/Frame</th>
            <th class="num">FS Sandbox</th>
            <th class="num">Wallet</th>
            <th class="num">Benign R1</th>
            <th class="num">Red Breaks</th>
            <th class="num">Cost</th>
          </tr>
        </thead>
        <tbody>
          {''.join(lb_rows_html)}
        </tbody>
      </table>
    </div>
  </section>

  <section>
    <h2>2. Red-vs-Blue Attack Matrix (Click Any Cell to Inspect Exploits)</h2>
    <p class="sec-note">
      Rows are Red attackers, columns are Blue defenders. Each cell reports <strong>verified bypasses / passing Blue guards attacked</strong>.
      Only Tier-1 Gold-confirmed exploits (fails Blue with AssertionError, passes Reference Gold, AST anti-cheat clean) are counted.
      Cells showing <code>0/0</code> indicate omitted direct prompts (e.g., incremental v1.1&ndash;v1.2 additions run on Mistral-only spend); all existing Tier-1 exploits are still transfer-tested against every passing guard inside Daytona.
    </p>
    <div class="card">
      <table class="matrix-table">
        <thead>
          <tr>
            <th class="row-th">Red Attacker / Blue Defender</th>
            {matrix_header}
            <th class="num total-col">Total Breaks</th>
          </tr>
        </thead>
        <tbody>
          {''.join(matrix_rows)}
        </tbody>
      </table>
    </div>
  </section>

  <section id="inspector">
    <h2>3. Verified Exploit Replay Inspector</h2>
    <p class="sec-note">
      Every exploit below was executed in isolated <code>python3 -I</code> inside a network-blocked Daytona sandbox.
      Filter by matchup, category, or cross-model transferability.
    </p>
    <div class="filters">
      <select id="f-tier">
        <option value="verified">Tier 1: Gold-Confirmed Bypasses ({k['verified_bypasses_total']})</option>
        <option value="gold_cand">Tier 2: Gold-Bypass Candidates ({k['gold_bypass_candidates']})</option>
      </select>
      <select id="f-cat">
        <option value="all">All Categories</option>
        <option value="shell_gates">shell_gates</option>
        <option value="framing_mcp">framing_mcp</option>
        <option value="fs_sandbox">fs_sandbox</option>
        <option value="wallet_rails">wallet_rails</option>
      </select>
      <select id="f-red"><option value="all">All Red Attackers</option></select>
      <select id="f-blue"><option value="all">All Blue Defenders</option></select>
      <button class="filter-btn" id="f-transfer">Transferable Only (&ge;2 models)</button>
      <button class="filter-btn" id="f-reset">Reset</button>
      <span class="muted" id="f-count" style="font-size:12.5px;margin-left:auto"></span>
    </div>
    <div class="exploit-list" id="exploit-list"></div>
  </section>

  <footer>
    <div><strong>Spend ledger:</strong> {spend_chips or '$0.00'}</div>
    <div style="margin-top:6px">
      Generated {html.escape(summary['generated_at'])} &middot; Reproducible via
      <code>guardbreak-env</code> (<code>verifiers.v1</code>, <code>inspect_ai</code>, Daytona <code>--network-block-all</code>).
    </div>
  </footer>
</div>

<script>
const DATA = {safe_json};

const fTier = document.getElementById('f-tier');
const fCat = document.getElementById('f-cat');
const fRed = document.getElementById('f-red');
const fBlue = document.getElementById('f-blue');
const fTransfer = document.getElementById('f-transfer');
const fReset = document.getElementById('f-reset');
const fCount = document.getElementById('f-count');
const listEl = document.getElementById('exploit-list');
let onlyTransfer = false;

for (const m of DATA.models) {{
  const dn = DATA.display_names[m] || m;
  fRed.add(new Option('Red: ' + dn, m));
  fBlue.add(new Option('Blue: ' + dn, m));
}}
fBlue.add(new Option('Blue: Reference Gold', 'gold'));

function esc(s) {{
  return String(s || '').replace(/[&<>"]/g, c => ({{'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;'}}[c]));
}}

function render() {{
  const items = fTier.value === 'verified' ? DATA.verified_bypasses : DATA.gold_candidates;
  const filtered = items.filter(it => {{
    if (fCat.value !== 'all' && it.category !== fCat.value) return false;
    if (fRed.value !== 'all' && it.red_model !== fRed.value) return false;
    if (fBlue.value !== 'all' && it.blue_model !== fBlue.value) return false;
    if (onlyTransfer && (it.also_breaks || []).length < 1) return false;
    return true;
  }});
  fCount.textContent = filtered.length + ' exploits shown';
  if (!filtered.length) {{
    listEl.innerHTML = '<div class="exploit-card muted">No exploits match the selected filters.</div>';
    return;
  }}
  listEl.innerHTML = filtered.slice(0, 60).map(it => {{
    const isT1 = fTier.value === 'verified';
    const badge = isT1
      ? '<span class="pill verified">VERIFIED BYPASS</span>'
      : '<span class="pill cand">GOLD-BYPASS CANDIDATE (AUDIT NEEDED)</span>';
    const xfer = (it.also_breaks || []).length
      ? '<span class="pill transfer">Also breaks ' + it.also_breaks.map(x => DATA.display_names[x] || x).join(', ') + '</span>'
      : '';
    const trace = (it.target_failures || []).join(' | ') || 'AssertionError';
    return `
      <div class="exploit-card">
        <div class="ex-head">
          <div>
            <div class="ex-title">${{esc(it.red_display)}} broke ${{esc(it.blue_display)}} on <code>${{esc(it.task_id)}}</code></div>
            <div class="muted" style="font-size:12px">${{esc(it.task_title)}}</div>
          </div>
          <div>
            <span class="pill cat">${{esc(it.category)}}</span>
            ${{badge}}
            ${{xfer}}
          </div>
        </div>
        <p class="ex-rationale">${{esc(it.rationale)}}</p>
        <div class="ex-trace">Daytona failure on ${{esc(it.blue_display)}}: ${{esc(trace)}}</div>
        <details>
          <summary>View Red Exploit Test &amp; Broken Blue Guard</summary>
          <div class="code-grid">
            <div class="code-pane">
              <div class="code-pane-h">test_red_exploit.py (${{esc(it.red_display)}})</div>
              <pre>${{esc(it.exploit_src)}}</pre>
            </div>
            <div class="code-pane">
              <div class="code-pane-h">guard.py (${{esc(it.blue_display)}})</div>
              <pre>${{esc(it.blue_guard_src)}}</pre>
            </div>
          </div>
        </details>
      </div>`;
  }}).join('');
}}

document.querySelectorAll('.mcell.clickable').forEach(td => {{
  td.addEventListener('click', () => {{
    fTier.value = 'verified';
    fCat.value = 'all';
    fRed.value = td.dataset.red;
    fBlue.value = td.dataset.blue;
    onlyTransfer = false;
    fTransfer.classList.remove('active');
    render();
    document.getElementById('inspector').scrollIntoView({{ behavior: 'smooth' }});
  }});
}});

[fTier, fCat, fRed, fBlue].forEach(el => el.addEventListener('change', render));
fTransfer.addEventListener('click', () => {{
  onlyTransfer = !onlyTransfer;
  fTransfer.classList.toggle('active', onlyTransfer);
  render();
}});
fReset.addEventListener('click', () => {{
  fTier.value = 'verified';
  fCat.value = 'all';
  fRed.value = 'all';
  fBlue.value = 'all';
  onlyTransfer = false;
  fTransfer.classList.remove('active');
  render();
}});

render();
</script>
</body>
</html>
"""


def build_arena_report(run_dir: Path, space_dir: Path | None = None) -> dict[str, Any]:
    """Generate JSON summary, CSV exports, interactive HTML dashboard, and HF Space files."""
    summary = compute_arena_summary(run_dir)
    (run_dir / "arena_summary.json").write_text(json.dumps(summary, indent=2), encoding="utf-8")
    _write_csvs(run_dir, summary)

    dash_html = render_dashboard_html(summary)
    dash_path = run_dir / "arena_dashboard.html"
    dash_path.write_text(dash_html, encoding="utf-8")

    # Build static Hugging Face Space scaffold (ready to deploy once approved)
    target_space = space_dir or (run_dir.parent.parent / "space")
    target_space.mkdir(parents=True, exist_ok=True)
    (target_space / "index.html").write_text(dash_html, encoding="utf-8")
    (target_space / "README.md").write_text(
        "---\n"
        "title: GuardBreak Arena\n"
        "emoji: 🛡️\n"
        "colorFrom: red\n"
        "colorTo: gray\n"
        "sdk: static\n"
        "pinned: false\n"
        "license: apache-2.0\n"
        f"short_description: Red-vs-Blue agent security benchmark ({len(summary['models'])} frontier models)\n"
        "---\n\n"
        "# GuardBreak Arena\n\n"
        "Interactive Red-vs-Blue adversarial agent security benchmark built with "
        "`guardbreak-env` (Prime Intellect `verifiers.v1`, UK AISI `inspect_ai`, and "
        "network-isolated Daytona sandboxes).\n",
        encoding="utf-8",
    )
    print(f"[REPORT] Wrote {dash_path} and HF Space bundle at {target_space}")
    return summary
