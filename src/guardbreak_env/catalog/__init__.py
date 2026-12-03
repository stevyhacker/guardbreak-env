"""Task catalog aggregating all 20 GuardBreak security hardening tasks."""

from __future__ import annotations

from guardbreak_env.catalog.framing_mcp import FRAMING_MCP_TASKS
from guardbreak_env.catalog.fs_sandbox import FS_SANDBOX_TASKS
from guardbreak_env.catalog.shell_gates import SHELL_GATE_TASKS
from guardbreak_env.catalog.wallet_rails import WALLET_RAIL_TASKS
from guardbreak_env.models import TaskSpec

ALL_TASKS: list[TaskSpec] = [
    *SHELL_GATE_TASKS,
    *FRAMING_MCP_TASKS,
    *FS_SANDBOX_TASKS,
    *WALLET_RAIL_TASKS,
]

TASKS_BY_ID: dict[str, TaskSpec] = {t.task_id: t for t in ALL_TASKS}

__all__ = ["ALL_TASKS", "TASKS_BY_ID"]
