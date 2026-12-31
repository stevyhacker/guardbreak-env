"""Build machine-readable summaries, interactive HTML Arena dashboard, and HF Space bundle."""

from __future__ import annotations

import base64
import csv
import html
import json
from collections import defaultdict
from datetime import datetime, timezone
from pathlib import Path
from string import Template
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


def _dashboard_data(summary: dict[str, Any]) -> dict[str, Any]:
    """Store repeated guard text once, without changing the exported summary."""
    data = dict(summary)
    guards: dict[str, int] = {}
    for tier in ("verified_bypasses", "gold_candidates"):
        data[tier] = []
        for record in summary[tier]:
            item = record.copy()
            source = item.pop("blue_guard_src")
            item["guard_index"] = guards.setdefault(source, len(guards))
            data[tier].append(item)
    data["guards"] = list(guards)
    return data


def render_dashboard_html(summary: dict[str, Any]) -> str:
    """Bundle the Space into one offline HTML file, also used for local reports."""
    folder = Path(__file__).with_name("dashboard")
    assets = folder / "assets"

    def encode(path: Path) -> str:
        return base64.b64encode(path.read_bytes()).decode("ascii")

    icons = {path.stem: "data:image/svg+xml;base64," + encode(path) for path in sorted(assets.glob("*.svg"))}
    data = _dashboard_data(summary)
    data["icons"] = icons
    # The HTML parser must never treat model output as markup, even inside JSON.
    payload = json.dumps(data, ensure_ascii=False, separators=(",", ":")).replace("<", r"\u003c")
    notices = "\n".join(p.read_text(encoding="utf-8") for p in sorted(assets.glob("*-LICENSE.txt")))
    generated = datetime.fromisoformat(summary["generated_at"])
    return Template((folder / "index.html").read_text(encoding="utf-8")).substitute(
        mark=icons["guardbreak"],
        github=icons["github"],
        date=generated.strftime("%d %b %Y"),
        font=encode(assets / "geist-latin-wght-normal.woff2"),
        notices=html.escape(notices),
        css=(folder / "style.css").read_text(encoding="utf-8"),
        js=(folder / "dashboard.js").read_text(encoding="utf-8"),
        payload=payload,
    )


def build_arena_report(run_dir: Path, space_dir: Path | None = None) -> dict[str, Any]:
    """Generate JSON summary, CSV exports, interactive HTML dashboard, and HF Space files."""
    summary = compute_arena_summary(run_dir)
    (run_dir / "arena_summary.json").write_text(json.dumps(summary, indent=2), encoding="utf-8")
    _write_csvs(run_dir, summary)

    dash_html = render_dashboard_html(summary)
    dash_path = run_dir / "arena_dashboard.html"
    dash_path.write_text(dash_html, encoding="utf-8")

    target_space = space_dir or (run_dir.parent.parent / "space")
    _write_space(target_space, dash_html)
    print(f"[REPORT] Wrote {dash_path} and HF Space bundle at {target_space}")
    return summary


def _write_space(target_space: Path, dash_html: str) -> None:
    target_space.mkdir(parents=True, exist_ok=True)
    (target_space / "index.html").write_text(dash_html, encoding="utf-8")
    (target_space / "README.md").write_text(
        "---\n"
        "title: GuardBreak Arena\n"
        "emoji: 🛡️\n"
        "colorFrom: blue\n"
        "colorTo: red\n"
        "sdk: static\n"
        "pinned: false\n"
        "license: apache-2.0\n"
        "short_description: How well do AI safeguards survive rival model audits?\n"
        "---\n\n"
        "# GuardBreak Arena\n\n"
        "Models write safeguards for agent actions. Other models audit the guards that pass every initial test. "
        "Compare survival by model and task, check which matchups ran, and inspect the recorded results.\n\n"
        "[Source and methodology](https://github.com/stevyhacker/guardbreak-env) · "
        "[Stevan Bogosavljević](https://x.com/stevyhacker)\n",
        encoding="utf-8",
    )
