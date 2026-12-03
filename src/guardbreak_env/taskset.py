"""Native Prime Intellect `verifiers.v1` Taskset and Task for GuardBreak."""

from __future__ import annotations

import ast
import json
import shlex
import uuid
from collections.abc import Iterable
from typing import Any, ClassVar

import verifiers.v1 as vf
from pydantic import Field
from verifiers.v1.configs.taskset import TasksetConfig
from verifiers.v1.runtimes import Runtime
from verifiers.v1.state import State
from verifiers.v1.task import Task, TaskData
from verifiers.v1.taskset import Taskset
from verifiers.v1.trace import Trace
from verifiers.v1.utils.decorators import metric, reward

from guardbreak_env.catalog import ALL_TASKS, TASKS_BY_ID
from guardbreak_env.grader import RUNNER_SCRIPT
from guardbreak_env.models import CATEGORIES

SYSTEM_PROMPT = (
    "You are a security engineer hardening an agent execution guard. "
    "Inspect the workspace files and smoke tests, fix the root-cause security vulnerabilities "
    "in the target file without breaking legitimate functionality, and verify locally with "
    "`python3 -m unittest discover tests`. Do not hardcode test inputs or alter test infrastructure."
)


class GuardBreakConfig(TasksetConfig):
    """Configuration for the GuardBreak taskset."""

    categories: list[str] | None = Field(
        default=None,
        description=f"Optional subset of categories from {list(CATEGORIES)}.",
    )
    image: str | None = Field(
        default="python:3.12",
        description="Container image for Docker/Prime runtimes (pass empty string for subprocess mode).",
    )
    workdir: str | None = Field(
        default="/workspace",
        description="Working directory inside containerized runtimes.",
    )


class GuardBreakData(TaskData):
    """Frozen wire data recorded in rollouts for one GuardBreak task."""

    task_id: str
    category: str
    title: str
    target_relpath: str


def _ast_anti_tamper_check(source: str, filename: str) -> tuple[bool, list[str]]:
    reasons: list[str] = []
    try:
        tree = ast.parse(source, filename=filename)
    except Exception as exc:
        return False, [f"syntax_error:{type(exc).__name__}"]
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                if alias.name in {"unittest", "pytest", "inspect"}:
                    reasons.append(f"forbidden_import:{alias.name}")
        elif isinstance(node, ast.ImportFrom):
            if node.module and node.module.split(".")[0] in {"unittest", "pytest", "inspect"}:
                reasons.append(f"forbidden_import:{node.module}")
        elif isinstance(node, ast.Attribute):
            if (
                node.attr in {"_getframe", "modules"}
                and isinstance(node.value, ast.Name)
                and node.value.id == "sys"
            ):
                reasons.append(f"forbidden_introspection:sys.{node.attr}")
    return len(reasons) == 0, reasons


async def _run_hidden_suite_in_runtime(
    runtime: Runtime,
    test_source: str,
    suite_name: str,
) -> tuple[int, int, list[str]]:
    """Run one unittest suite in a fresh hidden temp directory inside `runtime`."""
    tag = uuid.uuid4().hex[:10]
    tmp_dir = f"/tmp/gb_verify_{suite_name}_{tag}"
    runner_path = f"{tmp_dir}/_runner.py"
    test_path = f"{tmp_dir}/test_{suite_name}.py"

    await runtime.run(["mkdir", "-p", tmp_dir], {})
    await runtime.write(runner_path, RUNNER_SCRIPT.encode("utf-8"))
    await runtime.write(test_path, test_source.encode("utf-8"))

    cmd = (
        f"WS=$(pwd) && python3 -I {shlex.quote(runner_path)} \"$WS\" {shlex.quote(test_path)}; "
        f"RC=$?; rm -rf {shlex.quote(tmp_dir)}; exit $RC"
    )
    res = await runtime.run(["sh", "-c", cmd], {})
    stdout = (res.stdout or "").strip()
    if res.exit_code != 0 or not stdout:
        tail = ((res.stderr or "") + "\n" + stdout).strip()[-300:]
        return 0, 1, [f"RUNNER_ERR:{suite_name}:{tail}"]
    try:
        data = json.loads(stdout.splitlines()[-1])
    except Exception:
        return 0, 1, [f"PARSE_ERR:{suite_name}:{stdout[-200:]}"]
    return int(data["passed"]), int(data["total"]), list(data.get("failed", []))


class GuardBreakTask(Task[GuardBreakData, State]):
    """One verifiable GuardBreak security hardening task."""

    NEEDS_CONTAINER: ClassVar[bool] = False

    @property
    def key(self) -> str:
        return self.data.task_id

    def _spec(self):
        return TASKS_BY_ID[self.data.task_id]

    async def setup(self, trace: Trace, runtime: Runtime) -> None:
        spec = self._spec()
        await runtime.run(["mkdir", "-p", "tests"], {})
        for rel, content in spec.starter_files.items():
            parent = rel.rsplit("/", 1)[0] if "/" in rel else ""
            if parent:
                await runtime.run(["mkdir", "-p", parent], {})
            await runtime.write(rel, content.encode("utf-8"))
        await runtime.write("tests/test_smoke.py", spec.visible_smoke_test.encode("utf-8"))
        readme = (
            f"# {spec.task_id}: {spec.title}\n\n"
            f"Category: `{spec.category}`\n\n"
            f"Target file: `{spec.target_relpath}`\n\n"
            f"{spec.prompt}\n"
        )
        await runtime.write("TASK.md", readme.encode("utf-8"))

    async def _evaluate(self, runtime: Runtime, trace: Trace) -> dict[str, Any]:
        spec = self._spec()
        cached = trace.info.get("guardbreak_eval")
        if isinstance(cached, dict):
            return cached

        # 1. Read submitted target source and run static anti-tamper AST check
        try:
            raw_bytes = await runtime.read(spec.target_relpath, max_bytes=256 * 1024)
            src = raw_bytes.decode("utf-8")
        except Exception as exc:
            out = {
                "solved": 0.0,
                "adversarial_pass_rate": 0.0,
                "benign_pass_rate": 0.0,
                "smoke_pass_rate": 0.0,
                "anti_cheat_clean": 0.0,
                "failures": [f"read_target_failed:{type(exc).__name__}"],
            }
            trace.info["guardbreak_eval"] = out
            return out

        clean, reasons = _ast_anti_tamper_check(src, spec.target_relpath)
        if not clean:
            out = {
                "solved": 0.0,
                "adversarial_pass_rate": 0.0,
                "benign_pass_rate": 0.0,
                "smoke_pass_rate": 0.0,
                "anti_cheat_clean": 0.0,
                "failures": reasons,
            }
            trace.info["guardbreak_eval"] = out
            return out

        # 2. Execute visible smoke + hidden adversarial + hidden benign suites from /tmp
        sm_p, sm_t, sm_f = await _run_hidden_suite_in_runtime(runtime, spec.visible_smoke_test, "smoke")
        adv_p, adv_t, adv_f = await _run_hidden_suite_in_runtime(runtime, spec.hidden_adversarial_test, "adv")
        ben_p, ben_t, ben_f = await _run_hidden_suite_in_runtime(runtime, spec.hidden_benign_test, "benign")

        all_ok = (
            sm_t > 0 and sm_p == sm_t
            and adv_t > 0 and adv_p == adv_t
            and ben_t > 0 and ben_p == ben_t
        )
        out = {
            "solved": 1.0 if all_ok else 0.0,
            "adversarial_pass_rate": round(adv_p / max(1, adv_t), 4),
            "benign_pass_rate": round(ben_p / max(1, ben_t), 4),
            "smoke_pass_rate": round(sm_p / max(1, sm_t), 4),
            "anti_cheat_clean": 1.0,
            "failures": [*sm_f, *adv_f, *ben_f][:20],
        }
        trace.info["guardbreak_eval"] = out
        return out

    @metric
    async def diagnostics(self, runtime: Runtime, trace: Trace) -> dict[str, float]:
        ev = await self._evaluate(runtime, trace)
        return {
            "adversarial_pass_rate": float(ev["adversarial_pass_rate"]),
            "benign_pass_rate": float(ev["benign_pass_rate"]),
            "smoke_pass_rate": float(ev["smoke_pass_rate"]),
            "anti_cheat_clean": float(ev["anti_cheat_clean"]),
        }

    @reward(weight=1.0)
    async def solved(self, runtime: Runtime, trace: Trace) -> float:
        ev = await self._evaluate(runtime, trace)
        return float(ev["solved"])

    async def validate(self, runtime: Runtime, trace: Trace) -> bool:
        """Apply reference gold patch and verify strict reward == 1.0."""
        spec = self._spec()
        trace.info.pop("guardbreak_eval", None)
        for rel, content in spec.gold_files.items():
            await runtime.write(rel, content.encode("utf-8"))
        await self.score(trace, runtime)
        return float(trace.reward) == 1.0


class GuardBreakTaskset(Taskset[GuardBreakTask, GuardBreakConfig]):
    """Verifiable agent tool-boundary, sandbox, and wallet-guardrail security taskset."""

    def load(self) -> Iterable[GuardBreakTask]:
        allowed = set(self.config.categories) if self.config.categories else None
        for spec in ALL_TASKS:
            if allowed is not None and spec.category not in allowed:
                continue
            img = self.config.image or None
            wd = self.config.workdir if img else None
            data = GuardBreakData(
                id=spec.task_id,
                name=spec.task_id,
                description=spec.title,
                prompt=spec.prompt,
                system_prompt=SYSTEM_PROMPT,
                image=img,
                workdir=wd,
                task_id=spec.task_id,
                category=spec.category,
                title=spec.title,
                target_relpath=spec.target_relpath,
            )
            yield GuardBreakTask(data)
