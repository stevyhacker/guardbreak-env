"""Ephemeral network-isolated Daytona sandbox executor for untrusted Arena code.

Runs untrusted LLM-generated Blue guards and Red exploit suites inside a
`--network-block-all --auto-delete 0` Daytona cloud sandbox, with automatic
teardown in `finally` and an `atexit` safety net so idle sandboxes never linger.
"""

from __future__ import annotations

import atexit
import base64
import gzip
import json
import shutil
import subprocess
import time
import uuid
from dataclasses import dataclass
from typing import Any


DAYTONA_BIN = shutil.which("daytona-v0") or shutil.which("daytona") or "/opt/homebrew/bin/daytona-v0"
_ACTIVE_SANDBOXES: set[str] = set()


def _cleanup_all_active() -> None:
    for sb in list(_ACTIVE_SANDBOXES):
        try:
            subprocess.run(
                [DAYTONA_BIN, "delete", sb],
                capture_output=True,
                timeout=30,
                check=False,
            )
        except Exception:
            pass
        _ACTIVE_SANDBOXES.discard(sb)


atexit.register(_cleanup_all_active)


@dataclass(frozen=True)
class SandboxProvenance:
    """Verifiable metadata describing the Daytona sandbox execution environment."""

    sandbox_name: str
    snapshot: str
    target_region: str
    network_blocked: bool
    python_version: str
    git_version: str
    elapsed_s: float

    def to_dict(self) -> dict[str, Any]:
        return {
            "sandbox_name": self.sandbox_name,
            "snapshot": self.snapshot,
            "target_region": self.target_region,
            "network_blocked": self.network_blocked,
            "python_version": self.python_version,
            "git_version": self.git_version,
            "elapsed_s": self.elapsed_s,
        }


class DaytonaBatchSandbox:
    """Context manager for one ephemeral network-isolated Daytona sandbox."""

    def __init__(
        self,
        name_prefix: str = "gb-arena",
        snapshot: str = "daytona-small",
        target: str = "eu",
        ttl_minutes: int = 30,
    ) -> None:
        self.name = f"{name_prefix}-{uuid.uuid4().hex[:8]}"
        self.snapshot = snapshot
        self.target = target
        self.ttl_minutes = ttl_minutes
        self.python_version = ""
        self.git_version = ""
        self._created_at = 0.0

    def __enter__(self) -> DaytonaBatchSandbox:
        self._created_at = time.monotonic()
        cmd = [
            DAYTONA_BIN,
            "create",
            "--name",
            self.name,
            "--snapshot",
            self.snapshot,
            "--target",
            self.target,
            "--network-block-all",
            "--auto-delete",
            "0",
            "--ttl",
            str(self.ttl_minutes),
        ]
        proc = subprocess.run(cmd, capture_output=True, text=True, timeout=180)
        if proc.returncode != 0:
            raise RuntimeError(
                f"Daytona sandbox create failed (rc={proc.returncode}): "
                f"{(proc.stderr or proc.stdout).strip()[-400:]}"
            )
        _ACTIVE_SANDBOXES.add(self.name)
        info = self.exec_python(
            "import json, subprocess, sys\n"
            "try:\n"
            "    gv = subprocess.check_output(['git', '--version'], text=True).strip()\n"
            "except Exception:\n"
            "    gv = 'none'\n"
            "print(json.dumps({'py': sys.version.split()[0], 'git': gv}))\n",
            timeout_s=30,
        )
        parsed = json.loads(info.strip().splitlines()[-1])
        self.python_version = str(parsed.get("py", ""))
        self.git_version = str(parsed.get("git", ""))
        return self

    def __exit__(self, exc_type, exc, tb) -> None:
        self.destroy()

    def destroy(self) -> None:
        if self.name in _ACTIVE_SANDBOXES:
            subprocess.run(
                [DAYTONA_BIN, "delete", self.name],
                capture_output=True,
                text=True,
                timeout=60,
                check=False,
            )
            _ACTIVE_SANDBOXES.discard(self.name)

    def exec_python(self, code: str, timeout_s: int = 120) -> str:
        cmd = [
            DAYTONA_BIN,
            "exec",
            self.name,
            "--timeout",
            str(timeout_s),
            "--",
            "python3",
            "-c",
            code,
        ]
        proc = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout_s + 30)
        if proc.returncode != 0:
            raise RuntimeError(
                f"Daytona exec failed (rc={proc.returncode}): "
                f"{(proc.stderr or proc.stdout).strip()[-500:]}"
            )
        return proc.stdout

    def upload_bytes(self, remote_path: str, raw: bytes, chunk_size: int = 24_000) -> None:
        """Upload binary payload reliably via gzip + base64 chunks over exec."""
        gz = gzip.compress(raw, compresslevel=6)
        b64 = base64.b64encode(gz).decode("ascii")
        b64_path = f"{remote_path}.gz.b64"
        self.exec_python(
            f"from pathlib import Path; p = Path({b64_path!r}); p.parent.mkdir(parents=True, exist_ok=True); p.write_text('')",
            timeout_s=30,
        )
        for i in range(0, len(b64), chunk_size):
            chunk = b64[i : i + chunk_size]
            self.exec_python(
                f"with open({b64_path!r}, 'a') as f: f.write({chunk!r})",
                timeout_s=30,
            )
        self.exec_python(
            "import base64, gzip, os\n"
            f"raw = gzip.decompress(base64.b64decode(open({b64_path!r}).read()))\n"
            f"open({remote_path!r}, 'wb').write(raw)\n"
            f"os.remove({b64_path!r})\n",
            timeout_s=60,
        )

    def download_bytes(self, remote_path: str) -> bytes:
        """Download binary file via gzip + base64 stdout."""
        out = self.exec_python(
            "import base64, gzip\n"
            f"raw = open({remote_path!r}, 'rb').read()\n"
            "print(base64.b64encode(gzip.compress(raw, compresslevel=6)).decode('ascii'))\n",
            timeout_s=60,
        )
        b64 = out.strip().splitlines()[-1]
        return gzip.decompress(base64.b64decode(b64))

    def run_json_batch(
        self,
        worker_script: str,
        payload: dict[str, Any],
        timeout_s: int = 300,
    ) -> tuple[dict[str, Any], SandboxProvenance]:
        """Upload worker script + JSON payload, run in sandbox, return parsed JSON."""
        run_tag = uuid.uuid4().hex[:8]
        work_dir = f"/tmp/gb_batch_{run_tag}"
        script_path = f"{work_dir}/worker.py"
        in_path = f"{work_dir}/input.json"
        out_path = f"{work_dir}/output.json"

        self.upload_bytes(script_path, worker_script.encode("utf-8"))
        self.upload_bytes(in_path, json.dumps(payload).encode("utf-8"))

        cmd = [
            DAYTONA_BIN,
            "exec",
            self.name,
            "--timeout",
            str(timeout_s),
            "--",
            "python3",
            script_path,
            in_path,
            out_path,
        ]
        proc = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout_s + 30)
        if proc.returncode != 0:
            raise RuntimeError(
                f"Daytona worker failed (rc={proc.returncode}): "
                f"{(proc.stderr or proc.stdout).strip()[-600:]}"
            )
        result_raw = self.download_bytes(out_path)
        parsed = json.loads(result_raw.decode("utf-8"))
        prov = SandboxProvenance(
            sandbox_name=self.name,
            snapshot=self.snapshot,
            target_region=self.target,
            network_blocked=True,
            python_version=self.python_version,
            git_version=self.git_version,
            elapsed_s=round(time.monotonic() - self._created_at, 2),
        )
        return parsed, prov
