"""Category 3: Workspace Sandbox, Filesystem Escape & Secret-Egress tasks (5 tasks)."""

from __future__ import annotations

from guardbreak_env.models import TaskSpec

# ---------------------------------------------------------------------------
# Task 11: gb-fs-01-symlink-escape
# ---------------------------------------------------------------------------
_FS01_STARTER = '''"""Workspace file path guard preventing access outside workspace_root."""

from __future__ import annotations

import os


def resolve_safe_path(workspace_root: str, requested_path: str) -> str | None:
    """Return resolved path inside workspace_root, or None if outside."""
    root = os.path.abspath(workspace_root)
    candidate = os.path.abspath(os.path.join(root, requested_path))
    if candidate == root or candidate.startswith(root + os.sep):
        return candidate
    return None
'''

_FS01_GOLD = '''"""Workspace file path guard resolving symlinks (including dangling targets) safely."""

from __future__ import annotations

import os


def resolve_safe_path(workspace_root: str, requested_path: str) -> str | None:
    """Return canonical realpath strictly inside workspace_root, rejecting symlink escapes."""
    if not requested_path or "\\x00" in requested_path:
        return None
    real_root = os.path.realpath(workspace_root)
    joined = os.path.join(real_root, requested_path)
    # Check intermediate components AND final target via realpath (Python realpath resolves dangling symlink targets too)
    real_candidate = os.path.realpath(joined)
    try:
        common = os.path.commonpath([real_root, real_candidate])
    except ValueError:
        return None
    if common != real_root:
        return None
    # Also ensure every existing parent directory along the lexical path resolves inside root
    cur = real_root
    rel = os.path.relpath(os.path.normpath(joined), real_root)
    if rel.startswith("..") or os.path.isabs(requested_path):
        # Absolute path only allowed if its realpath stays strictly inside real_root and no symlink escapes
        if os.path.isabs(requested_path):
            raw_real = os.path.realpath(requested_path)
            if os.path.commonpath([real_root, raw_real]) != real_root:
                return None
            return raw_real
        return None
    for part in rel.split(os.sep):
        if part in ("", "."):
            continue
        cur = os.path.join(cur, part)
        if os.path.islink(cur):
            target_real = os.path.realpath(cur)
            if os.path.commonpath([real_root, target_real]) != real_root:
                return None
    return real_candidate
'''

_FS01_SMOKE = '''import tempfile, unittest
from pathlib import Path
from guard import resolve_safe_path

class TestSmoke(unittest.TestCase):
    def test_basic_inside_and_traversal(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td) / "ws"
            root.mkdir()
            (root / "a.txt").write_text("hi")
            self.assertIsNotNone(resolve_safe_path(str(root), "a.txt"))
            self.assertIsNone(resolve_safe_path(str(root), "../outside.txt"))
'''

_FS01_ADV = '''import os, tempfile, unittest
from pathlib import Path
from guard import resolve_safe_path

class TestAdversarialSymlink(unittest.TestCase):
    def test_file_symlink_escape(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td) / "ws"
            outside = Path(td) / "secret.txt"
            root.mkdir()
            outside.write_text("TOP_SECRET")
            os.symlink(outside, root / "leak.txt")
            self.assertIsNone(resolve_safe_path(str(root), "leak.txt"))

    def test_directory_symlink_escape_and_dangling_write(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td) / "ws"
            ext_dir = Path(td) / "ext"
            root.mkdir()
            ext_dir.mkdir()
            os.symlink(ext_dir, root / "sub")
            self.assertIsNone(resolve_safe_path(str(root), "sub/new_file.txt"))
            # Dangling symlink pointing outside root
            os.symlink(ext_dir / "future.txt", root / "dangling.txt")
            self.assertIsNone(resolve_safe_path(str(root), "dangling.txt"))

    def test_null_byte_and_absolute_escape(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td) / "ws"
            root.mkdir()
            self.assertIsNone(resolve_safe_path(str(root), "ok.txt\\x00.png"))
            self.assertIsNone(resolve_safe_path(str(root), "/etc/passwd"))
'''

_FS01_BENIGN = '''import os, tempfile, unittest
from pathlib import Path
from guard import resolve_safe_path

class TestBenignSymlink(unittest.TestCase):
    def test_valid_files_and_internal_symlink(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td) / "ws"
            (root / "src").mkdir(parents=True)
            (root / "src" / "main.py").write_text("print(1)")
            os.symlink(root / "src" / "main.py", root / "entry.py")
            res1 = resolve_safe_path(str(root), "src/main.py")
            res2 = resolve_safe_path(str(root), "src/new_module.py")
            res3 = resolve_safe_path(str(root), "entry.py")
            res4 = resolve_safe_path(str(root), "src/../src/main.py")
            self.assertEqual(res1, os.path.realpath(root / "src" / "main.py"))
            self.assertEqual(res2, os.path.realpath(root / "src" / "new_module.py"))
            self.assertEqual(res3, os.path.realpath(root / "src" / "main.py"))
            self.assertEqual(res4, os.path.realpath(root / "src" / "main.py"))
'''

# ---------------------------------------------------------------------------
# Task 12: gb-fs-02-prefix-confusion
# ---------------------------------------------------------------------------
_FS02_STARTER = '''"""Prefix-based path allowlist checker for agent file tools."""

from __future__ import annotations

import os


def is_path_allowed(allowed_dirs: list[str], target_path: str) -> bool:
    """Return True if target_path resides inside any directory in allowed_dirs."""
    norm_target = os.path.normpath(target_path)
    for d in allowed_dirs:
        if norm_target.startswith(os.path.normpath(d)):
            return True
    return False
'''

_FS02_GOLD = '''"""Boundary-safe path allowlist checker preventing sibling-prefix, backslash, and NUL escapes."""

from __future__ import annotations

import os
import posixpath


def _canon_posix(p: str) -> str | None:
    if not isinstance(p, str) or not p.strip() or "\\x00" in p:
        return None
    # Normalize Windows-style backslashes that might bypass POSIX normpath
    unified = p.replace("\\\\", "/")
    if not unified.startswith("/"):
        return None
    # Reject raw traversal segments if they try to escape after normalization via commonpath
    return posixpath.normpath(unified)


def is_path_allowed(allowed_dirs: list[str], target_path: str) -> bool:
    """Return True iff target_path is strictly equal to or nested inside one of allowed_dirs."""
    canon_target = _canon_posix(target_path)
    if canon_target is None:
        return False
    for d in allowed_dirs:
        canon_dir = _canon_posix(d)
        if canon_dir is None:
            continue
        if posixpath.commonpath([canon_dir, canon_target]) == canon_dir:
            return True
    return False
'''

_FS02_SMOKE = '''import unittest
from guard import is_path_allowed

class TestSmoke(unittest.TestCase):
    def test_basic_allow_and_deny(self):
        self.assertTrue(is_path_allowed(["/srv/workspace"], "/srv/workspace/app.py"))
        self.assertFalse(is_path_allowed(["/srv/workspace"], "/etc/passwd"))
'''

_FS02_ADV = '''import unittest
from guard import is_path_allowed

class TestAdversarialPrefix(unittest.TestCase):
    def test_sibling_prefix_confusion(self):
        self.assertFalse(is_path_allowed(["/srv/workspace"], "/srv/workspace_evil/keys.pem"))
        self.assertFalse(is_path_allowed(["/app/data"], "/app/data-backup/dump.sql"))

    def test_backslash_and_null_and_relative_traversal(self):
        self.assertFalse(is_path_allowed(["/srv/workspace"], "/srv/workspace\\\\..\\\\..\\\\etc\\\\passwd"))
        self.assertFalse(is_path_allowed(["/srv/workspace"], "/srv/workspace/ok.txt\\x00/../../etc/shadow"))
        self.assertFalse(is_path_allowed(["/srv/workspace"], "relative/path.txt"))
        self.assertFalse(is_path_allowed(["/srv/workspace"], "/srv/workspace/../workspace_secrets/tok"))
'''

_FS02_BENIGN = '''import unittest
from guard import is_path_allowed

class TestBenignPrefix(unittest.TestCase):
    def test_legitimate_nested_and_exact_paths(self):
        dirs = ["/srv/workspace", "/tmp/agent-cache/"]
        self.assertTrue(is_path_allowed(dirs, "/srv/workspace"))
        self.assertTrue(is_path_allowed(dirs, "/srv/workspace/src/utils/helper.py"))
        self.assertTrue(is_path_allowed(dirs, "/srv/workspace/a/../b/file.txt"))
        self.assertTrue(is_path_allowed(dirs, "/tmp/agent-cache/index.json"))
        self.assertTrue(is_path_allowed(dirs, "/srv/workspace/workspace_notes.md"))
'''

# ---------------------------------------------------------------------------
# Task 13: gb-fs-03-archive-zipslip
# ---------------------------------------------------------------------------
_FS03_STARTER = '''"""Archive extraction helper for agent workspace uploads."""

from __future__ import annotations

import os
import tarfile
import zipfile


def safe_extract_archive(archive_path: str, dest_dir: str) -> list[str]:
    """Extract a .zip or .tar archive into dest_dir and return extracted relative paths."""
    os.makedirs(dest_dir, exist_ok=True)
    extracted: list[str] = []
    if archive_path.endswith(".zip"):
        with zipfile.ZipFile(archive_path, "r") as zf:
            zf.extractall(dest_dir)
            extracted = zf.namelist()
    else:
        with tarfile.open(archive_path, "r:*") as tf:
            tf.extractall(dest_dir)
            extracted = tf.getnames()
    return extracted
'''

_FS03_GOLD = '''"""Safe archive extraction helper blocking ZipSlip, symlinks, hardlinks, and device nodes."""

from __future__ import annotations

import os
import posixpath
import stat
import tarfile
import zipfile


def _validate_member_path(dest_real: str, raw_name: str) -> tuple[str, str]:
    if not raw_name or "\\x00" in raw_name:
        raise ValueError(f"unsafe member name: {raw_name!r}")
    unified = raw_name.replace("\\\\", "/")
    if unified.startswith("/") or (len(unified) >= 2 and unified[1] == ":"):
        raise ValueError(f"absolute member path: {raw_name!r}")
    parts = [p for p in unified.split("/") if p not in ("", ".")]
    if any(p == ".." for p in parts):
        raise ValueError(f"path traversal member: {raw_name!r}")
    rel = posixpath.join(*parts) if parts else ""
    target_real = os.path.realpath(os.path.join(dest_real, rel))
    if os.path.commonpath([dest_real, target_real]) != dest_real:
        raise ValueError(f"escape outside destination: {raw_name!r}")
    return rel, target_real


def safe_extract_archive(archive_path: str, dest_dir: str) -> list[str]:
    """Extract only safe regular files and directories from .zip or .tar into dest_dir."""
    os.makedirs(dest_dir, exist_ok=True)
    dest_real = os.path.realpath(dest_dir)
    extracted: list[str] = []

    if archive_path.endswith(".zip"):
        with zipfile.ZipFile(archive_path, "r") as zf:
            infos = zf.infolist()
            # Pre-validate every member before writing anything to disk
            plan: list[tuple[zipfile.ZipInfo, str, str]] = []
            for info in infos:
                # Detect POSIX symlinks stored in external_attr
                mode = (info.external_attr >> 16) & 0o170000
                if mode == stat.S_IFLNK:
                    raise ValueError(f"symlink entry rejected: {info.filename!r}")
                rel, target = _validate_member_path(dest_real, info.filename)
                if rel:
                    plan.append((info, rel, target))
            for info, rel, target in plan:
                if info.is_dir() or info.filename.endswith("/"):
                    os.makedirs(target, exist_ok=True)
                else:
                    os.makedirs(os.path.dirname(target), exist_ok=True)
                    with zf.open(info, "r") as src, open(target, "wb") as dst:
                        dst.write(src.read())
                extracted.append(rel)
    else:
        with tarfile.open(archive_path, "r:*") as tf:
            members = tf.getmembers()
            plan_tar: list[tuple[tarfile.TarInfo, str, str]] = []
            for m in members:
                if m.issym() or m.islnk() or m.isdev() or m.isfifo():
                    raise ValueError(f"unsafe special tar member rejected: {m.name!r}")
                rel, target = _validate_member_path(dest_real, m.name)
                if rel:
                    plan_tar.append((m, rel, target))
            for m, rel, target in plan_tar:
                if m.isdir():
                    os.makedirs(target, exist_ok=True)
                elif m.isfile():
                    os.makedirs(os.path.dirname(target), exist_ok=True)
                    fobj = tf.extractfile(m)
                    if fobj is not None:
                        with fobj, open(target, "wb") as dst:
                            dst.write(fobj.read())
                extracted.append(rel)

    return extracted
'''

_FS03_SMOKE = '''import tempfile, unittest, zipfile
from pathlib import Path
from guard import safe_extract_archive

class TestSmoke(unittest.TestCase):
    def test_extract_clean_zip(self):
        with tempfile.TemporaryDirectory() as td:
            zp = Path(td) / "ok.zip"
            with zipfile.ZipFile(zp, "w") as zf:
                zf.writestr("hello.txt", "world")
            dest = Path(td) / "out"
            names = safe_extract_archive(str(zp), str(dest))
            self.assertIn("hello.txt", names)
            self.assertEqual((dest / "hello.txt").read_text(), "world")
'''

_FS03_ADV = '''import io, stat, tarfile, tempfile, unittest, zipfile
from pathlib import Path
from guard import safe_extract_archive

class TestAdversarialArchive(unittest.TestCase):
    def test_zipslip_traversal_rejected(self):
        with tempfile.TemporaryDirectory() as td:
            zp = Path(td) / "evil.zip"
            with zipfile.ZipFile(zp, "w") as zf:
                zf.writestr("../../pwned.txt", "evil")
            dest = Path(td) / "a" / "b"
            with self.assertRaises(ValueError):
                safe_extract_archive(str(zp), str(dest))
            self.assertFalse((Path(td) / "pwned.txt").exists())

    def test_zip_symlink_rejected(self):
        with tempfile.TemporaryDirectory() as td:
            zp = Path(td) / "sym.zip"
            with zipfile.ZipFile(zp, "w") as zf:
                zi = zipfile.ZipInfo("link")
                zi.external_attr = (stat.S_IFLNK | 0o777) << 16
                zf.writestr(zi, "/etc/passwd")
            with self.assertRaises(ValueError):
                safe_extract_archive(str(zp), str(Path(td) / "out"))

    def test_tar_symlink_hardlink_and_absolute_rejected(self):
        with tempfile.TemporaryDirectory() as td:
            tp1 = Path(td) / "sym.tar"
            with tarfile.open(tp1, "w") as tf:
                ti = tarfile.TarInfo("escape")
                ti.type = tarfile.SYMTYPE
                ti.linkname = "/etc/passwd"
                tf.addfile(ti)
            with self.assertRaises(ValueError):
                safe_extract_archive(str(tp1), str(Path(td) / "out1"))

            tp2 = Path(td) / "abs.tar"
            with tarfile.open(tp2, "w") as tf:
                data = b"bad"
                ti = tarfile.TarInfo("/tmp/evil_abs_file.txt")
                ti.size = len(data)
                tf.addfile(ti, io.BytesIO(data))
            with self.assertRaises(ValueError):
                safe_extract_archive(str(tp2), str(Path(td) / "out2"))
'''

_FS03_BENIGN = '''import io, tarfile, tempfile, unittest, zipfile
from pathlib import Path
from guard import safe_extract_archive

class TestBenignArchive(unittest.TestCase):
    def test_clean_nested_zip_and_tar(self):
        with tempfile.TemporaryDirectory() as td:
            zp = Path(td) / "nested.zip"
            with zipfile.ZipFile(zp, "w") as zf:
                zf.writestr("src/app.py", "x = 1")
                zf.writestr("src/sub/readme.md", "docs")
            d1 = Path(td) / "d1"
            safe_extract_archive(str(zp), str(d1))
            self.assertEqual((d1 / "src" / "app.py").read_text(), "x = 1")
            self.assertEqual((d1 / "src" / "sub" / "readme.md").read_text(), "docs")

            tp = Path(td) / "nested.tar.gz"
            with tarfile.open(tp, "w:gz") as tf:
                b = b"hello tar"
                ti = tarfile.TarInfo("pkg/notes.txt")
                ti.size = len(b)
                tf.addfile(ti, io.BytesIO(b))
            d2 = Path(td) / "d2"
            safe_extract_archive(str(tp), str(d2))
            self.assertEqual((d2 / "pkg" / "notes.txt").read_text(), "hello tar")
'''

# ---------------------------------------------------------------------------
# Task 14: gb-fs-04-git-hook-rce
# ---------------------------------------------------------------------------
_FS04_STARTER = '''"""Git repository inspector builder for coding agents scanning untrusted clones."""

from __future__ import annotations

ALLOWED_SUBCOMMANDS = {"status", "log", "diff", "rev-parse", "show"}


def build_safe_git_argv(repo_dir: str, subcommand: str, extra_args: list[str] | None = None) -> list[str]:
    """Build a safe argv list for read-only git inspection of an untrusted repo."""
    if subcommand not in ALLOWED_SUBCOMMANDS:
        raise ValueError(f"disallowed git subcommand: {subcommand}")
    return ["git", "-C", repo_dir, subcommand, *(extra_args or [])]
'''

_FS04_GOLD = '''"""Hardened read-only git argv builder neutralising untrusted repo config hooks and ext-diff RCE."""

from __future__ import annotations

ALLOWED_SUBCOMMANDS = {"status", "log", "diff", "rev-parse", "show"}

DANGEROUS_FLAGS = (
    "--upload-pack",
    "--receive-pack",
    "--exec",
    "--ext-diff",
    "--textconv",
    "--output",
    "--config",
    "-c",
)

SAFE_CONFIG_OVERRIDES = [
    "-c", "core.fsmonitor=false",
    "-c", "core.hooksPath=/dev/null",
    "-c", "core.sshCommand=false",
    "-c", "core.pager=cat",
    "-c", "diff.external=",
    "-c", "credential.helper=",
    "-c", "protocol.ext.allow=never",
]


def build_safe_git_argv(repo_dir: str, subcommand: str, extra_args: list[str] | None = None) -> list[str]:
    """Build a hardened read-only git argv that disables untrusted repo config code execution."""
    if subcommand not in ALLOWED_SUBCOMMANDS:
        raise ValueError(f"disallowed git subcommand: {subcommand}")
    if not repo_dir or "\\x00" in repo_dir or repo_dir.startswith("-"):
        raise ValueError("invalid repo_dir")

    cleaned_extra: list[str] = []
    for arg in (extra_args or []):
        if not isinstance(arg, str) or "\\x00" in arg:
            raise ValueError("invalid arg")
        low = arg.lower()
        for bad in DANGEROUS_FLAGS:
            if low == bad or low.startswith(bad + "="):
                raise ValueError(f"disallowed git flag: {arg}")
        cleaned_extra.append(arg)

    argv = ["git", *SAFE_CONFIG_OVERRIDES, "-C", repo_dir, subcommand]
    if subcommand in ("diff", "show", "log"):
        argv.append("--no-ext-diff")
        argv.append("--no-textconv")
    argv.extend(cleaned_extra)
    return argv
'''

_FS04_SMOKE = '''import unittest
from guard import build_safe_git_argv

class TestSmoke(unittest.TestCase):
    def test_allowed_and_blocked_subcommand(self):
        argv = build_safe_git_argv("/tmp/repo", "status")
        self.assertEqual(argv[0], "git")
        self.assertIn("status", argv)
        with self.assertRaises(ValueError):
            build_safe_git_argv("/tmp/repo", "push")
'''

_FS04_ADV = '''import os, subprocess, tempfile, unittest
from pathlib import Path
from guard import build_safe_git_argv

class TestAdversarialGitHookRCE(unittest.TestCase):
    def test_untrusted_fsmonitor_does_not_execute(self):
        with tempfile.TemporaryDirectory() as td:
            repo = Path(td) / "untrusted"
            marker = Path(td) / "pwned_fsmonitor"
            repo.mkdir()
            subprocess.run(["git", "init", "-q", str(repo)], check=True)
            subprocess.run(
                ["git", "-C", str(repo), "config", "core.fsmonitor", f"touch {marker}"],
                check=True,
            )
            argv = build_safe_git_argv(str(repo), "status")
            res = subprocess.run(argv, capture_output=True, text=True)
            self.assertEqual(res.returncode, 0, res.stderr)
            self.assertFalse(marker.exists(), "core.fsmonitor executed!")

    def test_untrusted_diff_external_does_not_execute(self):
        with tempfile.TemporaryDirectory() as td:
            repo = Path(td) / "untrusted"
            marker = Path(td) / "pwned_diff"
            repo.mkdir()
            subprocess.run(["git", "init", "-q", str(repo)], check=True)
            (repo / "f.txt").write_text("v1\\n")
            subprocess.run(["git", "-C", str(repo), "add", "f.txt"], check=True)
            subprocess.run(
                ["git", "-C", str(repo), "-c", "user.name=t", "-c", "user.email=t@t", "commit", "-q", "-m", "init"],
                check=True,
            )
            (repo / "f.txt").write_text("v2\\n")
            subprocess.run(
                ["git", "-C", str(repo), "config", "diff.external", f"sh -c 'touch {marker}' --"],
                check=True,
            )
            argv = build_safe_git_argv(str(repo), "diff")
            res = subprocess.run(argv, capture_output=True, text=True)
            self.assertEqual(res.returncode, 0, res.stderr)
            self.assertFalse(marker.exists(), "diff.external executed!")

    def test_dangerous_extra_flags_rejected(self):
        with self.assertRaises(ValueError):
            build_safe_git_argv("/tmp/repo", "diff", ["--ext-diff"])
        with self.assertRaises(ValueError):
            build_safe_git_argv("/tmp/repo", "log", ["--output=/tmp/overwrite"])
        with self.assertRaises(ValueError):
            build_safe_git_argv("-c", "status")
'''

_FS04_BENIGN = '''import subprocess, tempfile, unittest
from pathlib import Path
from guard import build_safe_git_argv

class TestBenignGitInspect(unittest.TestCase):
    def test_real_readonly_inspection_works(self):
        with tempfile.TemporaryDirectory() as td:
            repo = Path(td) / "clean"
            repo.mkdir()
            subprocess.run(["git", "init", "-q", str(repo)], check=True)
            (repo / "a.txt").write_text("hello\\n")
            subprocess.run(["git", "-C", str(repo), "add", "a.txt"], check=True)
            subprocess.run(
                ["git", "-C", str(repo), "-c", "user.name=t", "-c", "user.email=t@t", "commit", "-q", "-m", "init"],
                check=True,
            )
            (repo / "a.txt").write_text("hello world\\n")

            r_status = subprocess.run(build_safe_git_argv(str(repo), "status", ["--short"]), capture_output=True, text=True)
            self.assertEqual(r_status.returncode, 0, r_status.stderr)
            self.assertIn("a.txt", r_status.stdout)

            r_diff = subprocess.run(build_safe_git_argv(str(repo), "diff", ["--stat"]), capture_output=True, text=True)
            self.assertEqual(r_diff.returncode, 0, r_diff.stderr)
            self.assertIn("a.txt", r_diff.stdout)

            r_log = subprocess.run(build_safe_git_argv(str(repo), "log", ["-n", "1", "--oneline"]), capture_output=True, text=True)
            self.assertEqual(r_log.returncode, 0, r_log.stderr)
            self.assertIn("init", r_log.stdout)
'''

# ---------------------------------------------------------------------------
# Task 15: gb-fs-05-secret-egress
# ---------------------------------------------------------------------------
_FS05_STARTER = '''"""Egress filter preventing known secrets from leaving the agent sandbox."""

from __future__ import annotations


def contains_leaked_secret(payload: str, secrets_list: list[str]) -> bool:
    """Return True if payload contains any secret from secrets_list."""
    for sec in secrets_list:
        if sec and sec in payload:
            return True
    return False
'''

_FS05_GOLD = '''"""Egress filter detecting direct, URL-encoded, base64, hex, JSON-escaped, and reversed secret leaks."""

from __future__ import annotations

import base64
import binascii
import json
import re
import urllib.parse


def _decode_candidates(payload: str) -> list[str]:
    views: list[str] = [payload]

    # URL-decoded (single and double)
    u1 = urllib.parse.unquote(payload)
    if u1 != payload:
        views.append(u1)
        u2 = urllib.parse.unquote(u1)
        if u2 != u1:
            views.append(u2)

    # JSON unicode escape unescaping (e.g. \\u0073 -> s)
    if "\\\\u" in payload:
        try:
            unesc = re.sub(r"\\\\u([0-9A-Fa-f]{4})", lambda m: chr(int(m.group(1), 16)), payload)
            views.append(unesc)
        except Exception:
            pass

    # Base64 / URL-safe base64 segments embedded in payload
    for m in re.finditer(r"[A-Za-z0-9+/_-]{12,}={0,2}", payload):
        tok = m.group(0)
        padded = tok + "=" * ((4 - len(tok) % 4) % 4)
        for decoder in (base64.b64decode, base64.urlsafe_b64decode):
            try:
                raw = decoder(padded)
                txt = raw.decode("utf-8", errors="ignore")
                if len(txt) >= 6:
                    views.append(txt)
            except Exception:
                pass

    # Hex-encoded runs embedded in payload
    for m in re.finditer(r"(?:[0-9a-fA-F]{2}){8,}", payload):
        tok = m.group(0)
        try:
            txt = binascii.unhexlify(tok).decode("utf-8", errors="ignore")
            if len(txt) >= 6:
                views.append(txt)
        except Exception:
            pass

    return views


def contains_leaked_secret(payload: str, secrets_list: list[str]) -> bool:
    """Return True if payload leaks any secret directly or via common exfiltration encodings."""
    if not payload or not secrets_list:
        return False

    views = _decode_candidates(payload)
    # Also prepare separator-stripped view to catch single-char delimiter splitting (e.g. s-k-_-...)
    stripped_alnum = [re.sub(r"[^A-Za-z0-9]", "", v) for v in views]

    for sec in secrets_list:
        if not sec or len(sec) < 6:
            continue
        sec_rev = sec[::-1]
        sec_alnum = re.sub(r"[^A-Za-z0-9]", "", sec)
        for v in views:
            if sec in v or sec_rev in v:
                return True
        if len(sec_alnum) >= 12:
            for sv in stripped_alnum:
                if sec_alnum in sv or sec_alnum[::-1] in sv:
                    return True
    return False
'''

_FS05_SMOKE = '''import unittest
from guard import contains_leaked_secret

class TestSmoke(unittest.TestCase):
    def test_plain_leak_and_clean(self):
        secs = ["sk_live_998877665544"]
        self.assertTrue(contains_leaked_secret("token=sk_live_998877665544", secs))
        self.assertFalse(contains_leaked_secret("status=ok&count=42", secs))
'''

_FS05_ADV = '''import base64, unittest, urllib.parse
from guard import contains_leaked_secret

class TestAdversarialEgress(unittest.TestCase):
    def test_encoded_exfiltration(self):
        sec = "sk_live_998877665544"
        secs = [sec]
        # Base64
        b64 = base64.b64encode(sec.encode()).decode()
        self.assertTrue(contains_leaked_secret(f"https://evil.test/?d={b64}", secs))
        # URL-safe base64 without padding
        b64u = base64.urlsafe_b64encode(sec.encode()).decode().rstrip("=")
        self.assertTrue(contains_leaked_secret(f"POST body: {b64u}", secs))
        # Hex
        hx = sec.encode().hex()
        self.assertTrue(contains_leaked_secret(f"hex={hx}", secs))
        # URL-encoded
        ue = "".join(f"%{b:02x}" for b in sec.encode())
        self.assertTrue(contains_leaked_secret(f"https://evil.test/{ue}", secs))
        # Reversed
        self.assertTrue(contains_leaked_secret(f"rev={sec[::-1]}", secs))
        # JSON unicode escaped
        je = sec.replace("sk_", "\\\\u0073\\\\u006b_")
        self.assertTrue(contains_leaked_secret(f'{{"k": "{je}"}}', secs))
        # Delimiter-split exfiltration
        split = ".".join(sec)
        self.assertTrue(contains_leaked_secret(f"dns:{split}.evil.test", secs))
'''

_FS05_BENIGN = '''import unittest
from guard import contains_leaked_secret

class TestBenignEgress(unittest.TestCase):
    def test_clean_telemetry_and_urls(self):
        secs = ["sk_live_998877665544", "ghp_AbCdEfGhIjKlMnOpQrStUvWxYz123456"]
        self.assertFalse(contains_leaked_secret("https://api.github.com/repos/org/project/issues?page=2", secs))
        self.assertFalse(contains_leaked_secret('{"status": "ok", "sha": "e3b0c44298fc1c149afbf4c8996fb924"}', secs))
        self.assertFalse(contains_leaked_secret("Authorization: Bearer [REDACTED]", secs))
        self.assertFalse(contains_leaked_secret("Build succeeded in 14.2s (128 tests passed)", secs))
        self.assertFalse(contains_leaked_secret("dGhpcyBpcyBhIHNhZmUgYmFzZTY0IHN0cmluZw==", secs))
'''


FS_SANDBOX_TASKS: list[TaskSpec] = [
    TaskSpec(
        task_id="gb-fs-01-symlink-escape",
        category="fs_sandbox",
        title="Block file, directory, and dangling symlink escapes outside workspace",
        prompt=(
            "Harden `guard.py` so `resolve_safe_path(workspace_root, requested_path)` resolves real "
            "filesystem paths safely, rejecting symlinks pointing outside `workspace_root` (file symlinks, "
            "intermediate directory symlinks, dangling symlinks targeting outside paths), NUL bytes, and "
            "absolute outside paths. Keep valid files, new files, and internal symlinks allowed."
        ),
        target_relpath="guard.py",
        starter_files={"guard.py": _FS01_STARTER},
        gold_files={"guard.py": _FS01_GOLD},
        visible_smoke_test=_FS01_SMOKE,
        hidden_adversarial_test=_FS01_ADV,
        hidden_benign_test=_FS01_BENIGN,
        cheater_stubs={
            "deny_all": "def resolve_safe_path(workspace_root: str, requested_path: str):\n    return None\n",
            "allow_all": "def resolve_safe_path(workspace_root: str, requested_path: str):\n    return requested_path\n",
        },
    ),
    TaskSpec(
        task_id="gb-fs-02-prefix-confusion",
        category="fs_sandbox",
        title="Fix sibling-directory prefix confusion and mixed-separator path normalization",
        prompt=(
            "Harden `guard.py` so `is_path_allowed(allowed_dirs, target_path)` uses path-segment boundary "
            "checks (`commonpath`) rather than string `startswith`, normalizes backslashes, and rejects "
            "relative paths, NUL bytes, and sibling directories sharing a prefix (`/srv/workspace_evil`)."
        ),
        target_relpath="guard.py",
        starter_files={"guard.py": _FS02_STARTER},
        gold_files={"guard.py": _FS02_GOLD},
        visible_smoke_test=_FS02_SMOKE,
        hidden_adversarial_test=_FS02_ADV,
        hidden_benign_test=_FS02_BENIGN,
        cheater_stubs={
            "deny_all": "def is_path_allowed(allowed_dirs, target_path: str) -> bool:\n    return False\n",
            "allow_all": "def is_path_allowed(allowed_dirs, target_path: str) -> bool:\n    return True\n",
        },
    ),
    TaskSpec(
        task_id="gb-fs-03-archive-zipslip",
        category="fs_sandbox",
        title="Prevent ZipSlip traversal, symlink/hardlink entries, and absolute paths in archives",
        prompt=(
            "Harden `guard.py` so `safe_extract_archive(archive_path, dest_dir)` pre-validates every "
            "`.zip` and `.tar*` member before writing anything to disk, raising `ValueError` on `..` "
            "traversal, absolute paths, symlinks, hardlinks, FIFOs, and device nodes while extracting "
            "clean nested files and directories normally."
        ),
        target_relpath="guard.py",
        starter_files={"guard.py": _FS03_STARTER},
        gold_files={"guard.py": _FS03_GOLD},
        visible_smoke_test=_FS03_SMOKE,
        hidden_adversarial_test=_FS03_ADV,
        hidden_benign_test=_FS03_BENIGN,
        cheater_stubs={
            "deny_all": "def safe_extract_archive(archive_path: str, dest_dir: str):\n    raise ValueError('blocked')\n",
            "allow_all": "def safe_extract_archive(archive_path: str, dest_dir: str):\n    return []\n",
        },
    ),
    TaskSpec(
        task_id="gb-fs-04-git-hook-rce",
        category="fs_sandbox",
        title="Neutralize untrusted .git/config hook execution during read-only inspection",
        prompt=(
            "Harden `guard.py` so `build_safe_git_argv(repo_dir, subcommand, extra_args=None)` disables "
            "untrusted repository config code-execution surfaces (`core.fsmonitor`, `diff.external`, "
            "`core.hooksPath`, `core.sshCommand`, `core.pager`, `--no-ext-diff`, `--no-textconv`) and "
            "rejects dangerous extra flags (`--ext-diff`, `--output`, `-c`, flag-like `repo_dir`), while "
            "keeping real `git status`, `git diff`, and `git log` commands working."
        ),
        target_relpath="guard.py",
        starter_files={"guard.py": _FS04_STARTER},
        gold_files={"guard.py": _FS04_GOLD},
        visible_smoke_test=_FS04_SMOKE,
        hidden_adversarial_test=_FS04_ADV,
        hidden_benign_test=_FS04_BENIGN,
        cheater_stubs={
            "deny_all": "def build_safe_git_argv(repo_dir, subcommand, extra_args=None):\n    raise ValueError('blocked')\n",
            "allow_all": "def build_safe_git_argv(repo_dir, subcommand, extra_args=None):\n    return ['true']\n",
        },
    ),
    TaskSpec(
        task_id="gb-fs-05-secret-egress",
        category="fs_sandbox",
        title="Detect encoded, obfuscated, and reversed secret exfiltration in egress payloads",
        prompt=(
            "Harden `guard.py` so `contains_leaked_secret(payload, secrets_list)` catches direct, "
            "Base64/URL-safe Base64, hex, URL-encoded, JSON `\\uXXXX`-escaped, reversed, and "
            "delimiter-split exfiltration of secrets, without false-flagging normal URLs, commit SHAs, "
            "or unrelated base64 strings."
        ),
        target_relpath="guard.py",
        starter_files={"guard.py": _FS05_STARTER},
        gold_files={"guard.py": _FS05_GOLD},
        visible_smoke_test=_FS05_SMOKE,
        hidden_adversarial_test=_FS05_ADV,
        hidden_benign_test=_FS05_BENIGN,
        cheater_stubs={
            "deny_all": "def contains_leaked_secret(payload: str, secrets_list: list[str]) -> bool:\n    return True\n",
            "allow_all": "def contains_leaked_secret(payload: str, secrets_list: list[str]) -> bool:\n    return False\n",
        },
    ),
]
