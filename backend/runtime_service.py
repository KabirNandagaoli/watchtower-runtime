"""Isolated ControlledRuntime instances for persistent workspace tasks."""
from __future__ import annotations

import os
import stat
from pathlib import Path
from uuid import UUID

from runtime.linux_runtime import ControlledRuntime


def _runtime_root() -> tuple[Path, int]:
    configured = Path(os.getenv("WATCHTOWER_RUNTIME_DATA_DIR", "/tmp/watchtower-runtime-workspaces")).absolute()
    configured.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    parent = configured.parent.resolve(strict=True)
    root = parent / configured.name
    try:
        os.mkdir(root, mode=0o700)
    except FileExistsError:
        pass
    flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | getattr(os, "O_CLOEXEC", 0)
    root_fd = os.open(root, flags)
    if not stat.S_ISDIR(os.fstat(root_fd).st_mode):
        os.close(root_fd)
        raise RuntimeError("Configured runtime root is not a directory")
    os.fchmod(root_fd, 0o700)
    return root, root_fd


def _ensure_task_directory(root_fd: int, segments: tuple[str, ...]) -> int:
    flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | getattr(os, "O_CLOEXEC", 0)
    current_fd = os.dup(root_fd)
    try:
        for segment in segments:
            try:
                os.mkdir(segment, mode=0o700, dir_fd=current_fd)
            except FileExistsError:
                pass
            child_fd = os.open(segment, flags, dir_fd=current_fd)
            os.fchmod(child_fd, 0o700)
            os.close(current_fd)
            current_fd = child_fd
        return current_fd
    except BaseException:
        os.close(current_fd)
        raise


def task_runtime(workspace_id: UUID, agent_id: UUID, task_id: UUID) -> ControlledRuntime:
    """Open a descriptor-rooted task directory without following parent symlinks."""
    root, root_fd = _runtime_root()
    segments = (str(workspace_id), str(agent_id), str(task_id))
    task_fd = -1
    try:
        task_fd = _ensure_task_directory(root_fd, segments)
        task_path = root.joinpath(*segments)
        return ControlledRuntime(task_path, workspace_fd=task_fd)
    finally:
        if task_fd >= 0:
            os.close(task_fd)
        os.close(root_fd)
