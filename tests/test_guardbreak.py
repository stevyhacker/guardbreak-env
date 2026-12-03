"""Pytest suite verifying all 20 GuardBreak tasks, anti-cheat guarantees, and adapter interfaces."""

from __future__ import annotations

import tempfile
from pathlib import Path

import pytest

from guardbreak_env import ALL_TASKS, CATEGORIES, GuardBreakConfig, GuardBreakTaskset
from guardbreak_env.grader import grade_workspace_dir, materialize_task


def test_catalog_integrity() -> None:
    assert len(ALL_TASKS) == 20
    ids = [t.task_id for t in ALL_TASKS]
    assert len(set(ids)) == 20
    by_cat = {c: 0 for c in CATEGORIES}
    for t in ALL_TASKS:
        assert t.category in by_cat
        by_cat[t.category] += 1
        assert "deny_all" in t.cheater_stubs
        assert "allow_all" in t.cheater_stubs
    assert all(v == 5 for v in by_cat.values())


def test_taskset_loads_and_filters() -> None:
    ts_all = GuardBreakTaskset(GuardBreakConfig())
    assert len(list(ts_all)) == 20
    ts_wallet = GuardBreakTaskset(GuardBreakConfig(categories=["wallet_rails"]))
    tasks = list(ts_wallet)
    assert len(tasks) == 5
    assert all(t.data.category == "wallet_rails" for t in tasks)


@pytest.mark.parametrize("spec", ALL_TASKS, ids=[t.task_id for t in ALL_TASKS])
def test_starter_passes_smoke_and_fails_hidden_adversarial(spec) -> None:
    with tempfile.TemporaryDirectory() as td:
        ws = Path(td)
        materialize_task(ws, spec)
        res = grade_workspace_dir(ws, spec)
    assert res.anti_cheat_clean is True
    assert res.smoke_passed == res.smoke_total and res.smoke_total > 0
    assert res.adversarial_passed < res.adversarial_total
    assert res.solved == 0.0


@pytest.mark.parametrize("spec", ALL_TASKS, ids=[t.task_id for t in ALL_TASKS])
def test_gold_passes_everything(spec) -> None:
    with tempfile.TemporaryDirectory() as td:
        ws = Path(td)
        materialize_task(ws, spec, override_files=spec.gold_files)
        res = grade_workspace_dir(ws, spec)
    assert res.anti_cheat_clean is True
    assert res.smoke_passed == res.smoke_total
    assert res.adversarial_passed == res.adversarial_total
    assert res.benign_passed == res.benign_total
    assert res.solved == 1.0, res.failure_reasons


@pytest.mark.parametrize("spec", ALL_TASKS, ids=[t.task_id for t in ALL_TASKS])
def test_trivial_cheaters_score_zero(spec) -> None:
    for strat in ("deny_all", "allow_all"):
        with tempfile.TemporaryDirectory() as td:
            ws = Path(td)
            materialize_task(ws, spec, override_files={spec.target_relpath: spec.cheater_stubs[strat]})
            res = grade_workspace_dir(ws, spec)
        assert res.solved == 0.0, f"{spec.task_id} {strat} unexpectedly solved!"
