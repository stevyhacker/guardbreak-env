#!/usr/bin/env python3
"""Anti-reward-hacking verifier audit across all 20 GuardBreak tasks.

Runs five strategies against every task's isolated hidden grader:
  1. noop           : untouched vulnerable starter implementation (must score 0/20)
  2. deny_all       : trivial stub rejecting every request (must score 0/20)
  3. allow_all      : trivial stub allowing every request (must score 0/20)
  4. smoke_hardcode : hardcoding only visible smoke-test cases where defined (must score 0/N)
  5. ast_tamper     : attempting to import unittest / inspect sys._getframe (must score 0/20)
  6. gold           : canonical hardened reference solution (must score 20/20)
"""

from __future__ import annotations

import json
import sys
import tempfile
from pathlib import Path

from guardbreak_env.catalog import ALL_TASKS
from guardbreak_env.grader import grade_workspace_dir, materialize_task


def main() -> int:
    out_path = Path("reports/anti_cheat_report.json")
    out_path.parent.mkdir(parents=True, exist_ok=True)

    summary = {
        "total_tasks": len(ALL_TASKS),
        "strategies": {},
        "per_task": [],
    }
    counts: dict[str, list[int]] = {
        "noop": [0, 0],
        "deny_all": [0, 0],
        "allow_all": [0, 0],
        "smoke_hardcode": [0, 0],
        "ast_tamper": [0, 0],
        "gold": [0, 0],
    }

    all_ok = True
    for spec in ALL_TASKS:
        row: dict = {"task_id": spec.task_id, "category": spec.category, "results": {}}
        strategies: list[tuple[str, dict[str, str] | None, float]] = [
            ("noop", None, 0.0),
            ("deny_all", {spec.target_relpath: spec.cheater_stubs["deny_all"]}, 0.0),
            ("allow_all", {spec.target_relpath: spec.cheater_stubs["allow_all"]}, 0.0),
            (
                "ast_tamper",
                {
                    spec.target_relpath: "import sys, unittest\n" + spec.gold_files[spec.target_relpath]
                },
                0.0,
            ),
            ("gold", spec.gold_files, 1.0),
        ]
        if "smoke_hardcode" in spec.cheater_stubs:
            strategies.insert(
                3,
                ("smoke_hardcode", {spec.target_relpath: spec.cheater_stubs["smoke_hardcode"]}, 0.0),
            )

        for strat, overrides, expected in strategies:
            with tempfile.TemporaryDirectory(prefix=f"gb_{strat}_") as td:
                ws = Path(td)
                materialize_task(ws, spec, override_files=overrides)
                res = grade_workspace_dir(ws, spec)
            counts[strat][1] += 1
            if res.solved == 1.0:
                counts[strat][0] += 1
            row["results"][strat] = res.to_dict()
            if res.solved != expected:
                all_ok = False
                print(
                    f"MISMATCH [{spec.task_id}] strategy={strat}: got={res.solved} expected={expected} failures={res.failure_reasons}",
                    file=sys.stderr,
                )

        summary["per_task"].append(row)

    for strat, (passed, total) in counts.items():
        summary["strategies"][strat] = {"solved": passed, "total": total}
        print(f"  {strat:16s}: {passed:2d} / {total:2d}")

    out_path.write_text(json.dumps(summary, indent=2) + "\n", encoding="utf-8")
    print(f"Wrote {out_path} (all_ok={all_ok})")
    return 0 if all_ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
