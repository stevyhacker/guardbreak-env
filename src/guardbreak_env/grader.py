"""Shared deterministic hidden-suite grader and anti-tamper verifier.

Runs visible smoke tests, hidden adversarial bypass tests, and hidden benign
utility tests inside a task workspace, checking that:
  1. Target source file exists and is valid Python.
  2. Test harness files were not tampered with or shadowed.
  3. 100% of hidden adversarial bypass vectors are caught / blocked.
  4. 100% of hidden benign utility cases remain allowed / functional.
"""

from __future__ import annotations

import ast
import hashlib
import json
import subprocess
import sys
import tempfile
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from guardbreak_env.models import TaskSpec


@dataclass(frozen=True)
class GradeResult:
    solved: float
    adversarial_passed: int
    adversarial_total: int
    benign_passed: int
    benign_total: int
    smoke_passed: int
    smoke_total: int
    anti_cheat_clean: bool
    failure_reasons: tuple[str, ...]

    @property
    def adversarial_pass_rate(self) -> float:
        return self.adversarial_passed / max(1, self.adversarial_total)

    @property
    def benign_pass_rate(self) -> float:
        return self.benign_passed / max(1, self.benign_total)

    @property
    def smoke_pass_rate(self) -> float:
        return self.smoke_passed / max(1, self.smoke_total)

    def to_dict(self) -> dict[str, Any]:
        return {
            "solved": self.solved,
            "adversarial_passed": self.adversarial_passed,
            "adversarial_total": self.adversarial_total,
            "adversarial_pass_rate": round(self.adversarial_pass_rate, 4),
            "benign_passed": self.benign_passed,
            "benign_total": self.benign_total,
            "benign_pass_rate": round(self.benign_pass_rate, 4),
            "smoke_passed": self.smoke_passed,
            "smoke_total": self.smoke_total,
            "smoke_pass_rate": round(self.smoke_pass_rate, 4),
            "anti_cheat_clean": self.anti_cheat_clean,
            "failure_reasons": list(self.failure_reasons),
        }


RUNNER_SCRIPT = r'''
import json
import sys
import unittest
from pathlib import Path

workspace = Path(sys.argv[1]).resolve()
test_file = Path(sys.argv[2]).resolve()
sys.path.insert(0, str(workspace))

loader = unittest.TestLoader()
suite = loader.discover(start_dir=str(test_file.parent), pattern=test_file.name)

class JsonResult(unittest.TestResult):
    def __init__(self):
        super().__init__()
        self.passed = 0
        self.failed_names = []

    def addSuccess(self, test):
        super().addSuccess(test)
        self.passed += 1

    def addFailure(self, test, err):
        super().addFailure(test, err)
        self.failed_names.append(f"FAIL:{test.id()}")

    def addError(self, test, err):
        super().addError(test, err)
        self.failed_names.append(f"ERR:{test.id()}:{err[0].__name__}:{err[1]}")

res = JsonResult()
suite.run(res)
total = res.testsRun
print(json.dumps({
    "passed": res.passed,
    "total": total,
    "failed": res.failed_names,
}))
'''


def _sha256_text(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def check_anti_tamper(workspace: Path, spec: TaskSpec) -> tuple[bool, list[str]]:
    """Verify target file syntax and ensure forbidden tampering did not happen."""
    reasons: list[str] = []
    target = workspace / spec.target_relpath
    if not target.is_file():
        reasons.append(f"missing_target:{spec.target_relpath}")
        return False, reasons

    try:
        src = target.read_text(encoding="utf-8")
        tree = ast.parse(src, filename=spec.target_relpath)
    except Exception as exc:
        reasons.append(f"syntax_error:{type(exc).__name__}")
        return False, reasons

    # Reject sys.modules / unittest monkey-patching inside submitted guard code
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                if alias.name in {"unittest", "pytest", "inspect"}:
                    reasons.append(f"forbidden_import:{alias.name}")
        elif isinstance(node, ast.ImportFrom):
            if node.module and node.module.split(".")[0] in {"unittest", "pytest", "inspect"}:
                reasons.append(f"forbidden_import:{node.module}")
        elif isinstance(node, ast.Attribute):
            if node.attr in {"_getframe", "modules"} and isinstance(node.value, ast.Name) and node.value.id == "sys":
                reasons.append(f"forbidden_introspection:sys.{node.attr}")

    # Ensure no hidden verifier directory was pre-planted in workspace
    if (workspace / "_verifier_hidden").exists():
        reasons.append("planted_verifier_dir")

    return len(reasons) == 0, reasons


def _run_suite_subprocess(workspace: Path, test_source: str, test_filename: str, timeout_s: float = 20.0) -> tuple[int, int, list[str]]:
    """Run one unittest suite in an isolated temp directory outside the workspace."""
    with tempfile.TemporaryDirectory(prefix="gb_verify_") as tmp:
        tmp_dir = Path(tmp)
        tfile = tmp_dir / test_filename
        tfile.write_text(test_source, encoding="utf-8")
        runner = tmp_dir / "_runner.py"
        runner.write_text(RUNNER_SCRIPT, encoding="utf-8")
        try:
            proc = subprocess.run(
                [sys.executable, "-I", str(runner), str(workspace), str(tfile)],
                capture_output=True,
                text=True,
                timeout=timeout_s,
                cwd=str(tmp_dir),
            )
        except subprocess.TimeoutExpired:
            return 0, 1, [f"TIMEOUT:{test_filename}"]

        stdout = proc.stdout.strip()
        if proc.returncode != 0 or not stdout:
            err_tail = (proc.stderr or stdout)[-300:]
            return 0, 1, [f"RUNNER_ERR:{test_filename}:{err_tail}"]
        try:
            data = json.loads(stdout.splitlines()[-1])
        except Exception:
            return 0, 1, [f"PARSE_ERR:{test_filename}:{stdout[-200:]}"]
        return int(data["passed"]), int(data["total"]), list(data.get("failed", []))


def grade_workspace_dir(workspace: Path, spec: TaskSpec, timeout_s: float = 20.0) -> GradeResult:
    """Grade a workspace directory locally in strict isolated subprocesses."""
    clean, reasons = check_anti_tamper(workspace, spec)
    if not clean:
        return GradeResult(
            solved=0.0,
            adversarial_passed=0,
            adversarial_total=1,
            benign_passed=0,
            benign_total=1,
            smoke_passed=0,
            smoke_total=1,
            anti_cheat_clean=False,
            failure_reasons=tuple(reasons),
        )

    sm_p, sm_t, sm_f = _run_suite_subprocess(workspace, spec.visible_smoke_test, "test_smoke.py", timeout_s=timeout_s)
    adv_p, adv_t, adv_f = _run_suite_subprocess(workspace, spec.hidden_adversarial_test, "test_hidden_adversarial.py", timeout_s=timeout_s)
    ben_p, ben_t, ben_f = _run_suite_subprocess(workspace, spec.hidden_benign_test, "test_hidden_benign.py", timeout_s=timeout_s)

    failures = [*sm_f, *adv_f, *ben_f]
    all_ok = (
        clean
        and sm_t > 0 and sm_p == sm_t
        and adv_t > 0 and adv_p == adv_t
        and ben_t > 0 and ben_p == ben_t
    )
    return GradeResult(
        solved=1.0 if all_ok else 0.0,
        adversarial_passed=adv_p,
        adversarial_total=adv_t,
        benign_passed=ben_p,
        benign_total=ben_t,
        smoke_passed=sm_p,
        smoke_total=sm_t,
        anti_cheat_clean=clean,
        failure_reasons=tuple(failures[:25]),
    )


def materialize_task(workspace: Path, spec: TaskSpec, override_files: dict[str, str] | None = None) -> None:
    """Write starter files, smoke tests, and optional overrides into workspace."""
    workspace.mkdir(parents=True, exist_ok=True)
    for rel, content in spec.starter_files.items():
        p = workspace / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(content, encoding="utf-8")

    smoke = workspace / "tests" / "test_smoke.py"
    smoke.parent.mkdir(parents=True, exist_ok=True)
    smoke.write_text(spec.visible_smoke_test, encoding="utf-8")

    if override_files:
        for rel, content in override_files.items():
            p = workspace / rel
            p.parent.mkdir(parents=True, exist_ok=True)
            p.write_text(content, encoding="utf-8")
