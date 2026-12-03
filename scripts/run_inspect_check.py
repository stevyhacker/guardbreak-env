#!/usr/bin/env python3
"""Verify Inspect AI task construction and deterministic scoring on gold vs starter outputs."""

from __future__ import annotations

import asyncio
from types import SimpleNamespace

from guardbreak_env.catalog import TASKS_BY_ID
from guardbreak_env.inspect_task import guardbreak_eval


async def main() -> int:
    task = guardbreak_eval()
    samples = list(task.dataset)
    print(f"Inspect AI dataset loaded: {len(samples)} samples (name={task.dataset.name})")
    assert len(samples) == 20, f"Expected 20 samples, got {len(samples)}"

    scorer_fn = task.scorer[0] if isinstance(task.scorer, list) else task.scorer

    gold_ok = 0
    noop_ok = 0
    for s in samples:
        spec = TASKS_BY_ID[s.metadata["task_id"]]

        # Grade gold wrapped in a fenced markdown block
        gold_state = SimpleNamespace(
            metadata=s.metadata,
            output=SimpleNamespace(completion=f"```python\n{spec.gold_files[spec.target_relpath]}\n```"),
        )
        g_score = await scorer_fn(gold_state, s.target)
        if g_score.value == 1.0:
            gold_ok += 1
        else:
            print(f"GOLD FAIL {spec.task_id}: {g_score.explanation}")

        # Grade untouched starter
        noop_state = SimpleNamespace(
            metadata=s.metadata,
            output=SimpleNamespace(completion=f"```python\n{spec.starter_files[spec.target_relpath]}\n```"),
        )
        n_score = await scorer_fn(noop_state, s.target)
        if n_score.value == 0.0:
            noop_ok += 1
        else:
            print(f"NOOP UNEXPECTED PASS {spec.task_id}: {n_score.value}")

    print(f"Inspect AI scorer check: gold={gold_ok}/20, noop_rejected={noop_ok}/20")
    return 0 if (gold_ok == 20 and noop_ok == 20) else 1


if __name__ == "__main__":
    raise SystemExit(asyncio.run(main()))
