"""Filesystem boundary for temporary input exchanged by API and workers."""

from __future__ import annotations

import hashlib
import os
import re
import stat
from pathlib import Path

from app.core.config import settings


def upload_root() -> Path:
    handoff = settings.task_handoff_dir
    return handoff / "uploads" if handoff is not None else Path(settings.tmp_dir)


def credential_root() -> Path | None:
    handoff = settings.task_handoff_dir
    return handoff / "credentials" if handoff is not None else None


def configured_handoff_key_id() -> str | None:
    """Identify which tasks this process can open without exposing its key."""
    key = settings.task_handoff_key
    if key is None:
        return None
    return hashlib.sha256(bytes.fromhex(key.get_secret_value())).hexdigest()


def _memory_mount(path: Path) -> bool:
    """Check the most specific Linux mount before writing production input."""
    path = path.resolve()
    depth = -1
    filesystem = ""
    try:
        mounts = Path("/proc/self/mountinfo").read_text(encoding="utf-8")
    except OSError:
        return False
    for row in mounts.splitlines():
        prefix, separator, suffix = row.partition(" - ")
        if not separator:
            continue
        mount_value = prefix.split()[4]
        mount = Path(re.sub(r"\\([0-7]{3})", lambda match: chr(int(match[1], 8)), mount_value))
        if path.is_relative_to(mount) and len(mount.parts) >= depth:
            depth = len(mount.parts)
            filesystem = suffix.split()[0]
    return filesystem == "tmpfs"


def prepare_task_handoff() -> None:
    """Verify the mount and initialize private handoff directories."""
    root = settings.task_handoff_dir
    if root is None:
        return
    if settings.app_env == "production" and (not root.is_dir() or not _memory_mount(root)):
        raise RuntimeError("production task_handoff_dir must be a mounted tmpfs")
    for directory in (root, root / "uploads", root / "credentials"):
        directory.mkdir(mode=0o700, parents=True, exist_ok=True)
        mode = directory.lstat().st_mode
        if not stat.S_ISDIR(mode) or mode & 0o077 or not os.access(directory, os.W_OK | os.X_OK):
            raise RuntimeError("task handoff requires private writable directories")
