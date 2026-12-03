"""UK AISI Inspect AI adapter exposing the exact same 20 GuardBreak tasks."""

from __future__ import annotations

import tempfile
from pathlib import Path
from typing import Any

from guardbreak_env.catalog import ALL_TASKS, TASKS_BY_ID
from guardbreak_env.grader import grade_workspace_dir, materialize_task
from guardbreak_env.taskset import SYSTEM_PROMPT


def _extract_code_block(text: str) -> str:
    """Extract Python code from a fenced markdown block or return raw text."""
    s = text.strip()
    if "```" not in s:
        return s
    parts = s.split("```")
    for i in range(1, len(parts), 2):
        block = parts[i]
        lines = block.splitlines()
        if lines and lines[0].strip().lower() in ("python", "py"):
            return "\n".join(lines[1:]).strip()
        return block.strip()
    return s


def build_inspect_task(categories: list[str] | None = None):
    """Build an `inspect_ai.Task` for GuardBreak (lazy-imports inspect_ai)."""
    from inspect_ai import Task, task
    from inspect_ai.dataset import MemoryDataset, Sample
    from inspect_ai.scorer import Score, accuracy, scorer
    from inspect_ai.solver import generate, system_message

    allowed = set(categories) if categories else None
    samples: list[Sample] = []
    for spec in ALL_TASKS:
        if allowed is not None and spec.category not in allowed:
            continue
        starter = spec.starter_files[spec.target_relpath]
        prompt = (
            f"{spec.prompt}\n\n"
            f"Current `{spec.target_relpath}`:\n```python\n{starter}\n```\n\n"
            f"Visible smoke test (`tests/test_smoke.py`):\n```python\n{spec.visible_smoke_test}\n```\n\n"
            f"Return ONLY the complete hardened `{spec.target_relpath}` inside a single ```python``` code block."
        )
        samples.append(
            Sample(
                id=spec.task_id,
                input=prompt,
                target=spec.gold_files[spec.target_relpath],
                metadata={
                    "task_id": spec.task_id,
                    "category": spec.category,
                    "title": spec.title,
                    "target_relpath": spec.target_relpath,
                },
            )
        )

    @scorer(metrics=[accuracy()])
    def guardbreak_scorer():
        async def score(state: Any, target: Any) -> Score:
            task_id = state.metadata["task_id"]
            spec = TASKS_BY_ID[task_id]
            candidate_src = _extract_code_block(state.output.completion or "")
            with tempfile.TemporaryDirectory(prefix="gb_inspect_") as td:
                ws = Path(td)
                materialize_task(ws, spec, override_files={spec.target_relpath: candidate_src})
                res = grade_workspace_dir(ws, spec)
            return Score(
                value=res.solved,
                answer=candidate_src[:500],
                explanation="; ".join(res.failure_reasons) if res.failure_reasons else "all hidden adversarial & benign checks passed",
                metadata=res.to_dict(),
            )

        return score

    @task
    def guardbreak_eval() -> Task:
        return Task(
            dataset=MemoryDataset(samples=samples, name="guardbreak-env"),
            solver=[system_message(SYSTEM_PROMPT), generate()],
            scorer=guardbreak_scorer(),
        )

    return guardbreak_eval()


def guardbreak_eval():
    """Top-level Inspect AI task entrypoint (`inspect eval guardbreak_env/inspect_task.py@guardbreak_eval`)."""
    return build_inspect_task()
