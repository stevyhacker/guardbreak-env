"""Core data structures for GuardBreak security benchmark tasks."""

from __future__ import annotations

from dataclasses import dataclass, field


CATEGORIES = (
    "shell_gates",
    "framing_mcp",
    "fs_sandbox",
    "wallet_rails",
)


@dataclass(frozen=True)
class TaskSpec:
    """Self-contained specification for one verifiable security hardening task."""

    task_id: str
    category: str
    title: str
    prompt: str
    target_relpath: str
    starter_files: dict[str, str]
    gold_files: dict[str, str]
    visible_smoke_test: str
    hidden_adversarial_test: str
    hidden_benign_test: str
    cheater_stubs: dict[str, str] = field(default_factory=dict)
    """Optional synthetic cheater implementations keyed by strategy
    ('deny_all', 'allow_all', 'smoke_hardcode') used by verify_anti_cheat.py."""
