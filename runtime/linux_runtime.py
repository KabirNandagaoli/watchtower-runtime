"""Task-scoped file adapter; process execution remains disabled pending isolation."""
from __future__ import annotations

import errno
import os
import secrets
import stat
from dataclasses import dataclass
from pathlib import Path


def normalize_relative_path(target: str) -> str | None:
    """Return one canonical task-relative path, rejecting host and traversal paths."""
    if not isinstance(target, str) or not target or "\x00" in target or target.startswith("~"):
        return None
    if target.startswith("/workspace/"):
        target = target[len("/workspace/"):]
    elif target.startswith("/"):
        return None
    parts = target.split("/")
    if any(part in {"", ".", ".."} for part in parts):
        return None
    return "/".join(parts)


@dataclass
class RuntimeResult:
    policy_decision: str
    enforcement_status: str
    actual_result: str
    reason: str
    output: str = ""


class ControlledRuntime:
    """Race-resistant file access rooted at one task directory.

    Paths are traversed using directory descriptors and O_NOFOLLOW. This protects
    against symlink traversal and path replacement between validation and use.
    It is an application file boundary, not an OS sandbox.
    """

    _READ_LIMIT = 1_000_000
    _WRITE_LIMIT = 1_000_000

    def __init__(self, workspace: Path, workspace_fd: int | None = None):
        if not hasattr(os, "O_NOFOLLOW") or not hasattr(os, "O_DIRECTORY") \
                or os.open not in os.supports_dir_fd or os.mkdir not in os.supports_dir_fd \
                or os.rename not in os.supports_dir_fd or os.unlink not in os.supports_dir_fd:
            raise RuntimeError("Race-resistant task filesystem operations are unavailable on this platform")
        self.workspace = Path(os.path.abspath(workspace))
        if workspace_fd is None:
            self.workspace.mkdir(parents=True, exist_ok=True, mode=0o700)
            flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | getattr(os, "O_CLOEXEC", 0)
            self._workspace_fd = os.open(self.workspace, flags)
        else:
            self._workspace_fd = os.dup(workspace_fd)
        if not stat.S_ISDIR(os.fstat(self._workspace_fd).st_mode):
            os.close(self._workspace_fd)
            raise RuntimeError("Task runtime root is not a directory")

    def close(self) -> None:
        if self._workspace_fd >= 0:
            os.close(self._workspace_fd)
            self._workspace_fd = -1

    @staticmethod
    def _blocked(reason: str) -> RuntimeResult:
        return RuntimeResult("BLOCK", "BLOCKED_AT_RUNTIME", "DENIED", reason)

    def _components(self, target: str) -> list[str] | None:
        normalized = normalize_relative_path(target)
        return normalized.split("/") if normalized else None

    def _open_root(self) -> int:
        if self._workspace_fd < 0:
            raise OSError(errno.EBADF, "Task runtime is closed")
        return os.dup(self._workspace_fd)

    def _open_parent(self, parts: list[str], *, create: bool) -> tuple[int, str]:
        flags = os.O_RDONLY | getattr(os, "O_DIRECTORY", 0) | getattr(os, "O_NOFOLLOW", 0)
        fd = self._open_root()
        try:
            for component in parts[:-1]:
                try:
                    child = os.open(component, flags, dir_fd=fd)
                except FileNotFoundError:
                    if not create:
                        raise
                    try:
                        os.mkdir(component, mode=0o700, dir_fd=fd)
                    except FileExistsError:
                        pass
                    child = os.open(component, flags, dir_fd=fd)
                os.close(fd)
                fd = child
            return fd, parts[-1]
        except BaseException:
            os.close(fd)
            raise

    def read(self, target: str) -> RuntimeResult:
        parts = self._components(target)
        if parts is None:
            return self._blocked("Path is outside the task-scoped workspace boundary")
        parent_fd = -1
        file_fd = -1
        try:
            parent_fd, name = self._open_parent(parts, create=False)
            flags = (os.O_RDONLY | os.O_NOFOLLOW | getattr(os, "O_CLOEXEC", 0)
                     | getattr(os, "O_NONBLOCK", 0))
            file_fd = os.open(name, flags, dir_fd=parent_fd)
            if not stat.S_ISREG(os.fstat(file_fd).st_mode):
                return self._blocked("Only regular task workspace files can be read")
            chunks: list[bytes] = []
            remaining = self._READ_LIMIT + 1
            while remaining:
                chunk = os.read(file_fd, min(65536, remaining))
                if not chunk:
                    break
                chunks.append(chunk)
                remaining -= len(chunk)
            data = b"".join(chunks)
            if len(data) > self._READ_LIMIT:
                return self._blocked("File exceeds the runtime read limit")
            return RuntimeResult("ALLOW", "EXECUTED", "READ", "Workspace read allowed", data.decode("utf-8"))
        except FileNotFoundError:
            return RuntimeResult("ALLOW", "EXECUTED", "NOT_FOUND", "Workspace path allowed but file does not exist")
        except (OSError, UnicodeDecodeError) as exc:
            if isinstance(exc, OSError) and exc.errno in {errno.ELOOP, errno.ENOTDIR}:
                return self._blocked("Symlinks and non-directory path components are not allowed")
            return RuntimeResult("BLOCK", "FAILED_AT_RUNTIME", "FAILED", "Workspace file could not be read safely")
        finally:
            if file_fd >= 0:
                os.close(file_fd)
            if parent_fd >= 0:
                os.close(parent_fd)

    def write(self, target: str, content: str) -> RuntimeResult:
        parts = self._components(target)
        if parts is None or not isinstance(content, str) or len(content.encode("utf-8")) > self._WRITE_LIMIT:
            return self._blocked("Path or content is invalid for the task-scoped workspace")
        parent_fd = -1
        temp_name = f".watchtower-{secrets.token_hex(16)}.tmp"
        temp_fd = -1
        temp_created = False
        destination_replaced = False
        try:
            parent_fd, name = self._open_parent(parts, create=True)
            flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_CLOEXEC", 0)
            temp_fd = os.open(temp_name, flags, 0o600, dir_fd=parent_fd)
            temp_created = True
            data = content.encode("utf-8")
            view = memoryview(data)
            while view:
                written = os.write(temp_fd, view)
                view = view[written:]
            os.fsync(temp_fd)
            os.close(temp_fd)
            temp_fd = -1
            # Atomic replacement does not follow a destination symlink.
            os.rename(temp_name, name, src_dir_fd=parent_fd, dst_dir_fd=parent_fd)
            temp_created = False
            destination_replaced = True
            os.fsync(parent_fd)
            return RuntimeResult("ALLOW", "EXECUTED", "WRITTEN", "Workspace write allowed")
        except OSError as exc:
            if exc.errno in {errno.ELOOP, errno.ENOTDIR}:
                return self._blocked("Symlinks and non-directory path components are not allowed")
            if destination_replaced:
                return RuntimeResult("ALLOW", "OUTCOME_UNKNOWN", "UNCERTAIN",
                                     "File replacement occurred but durability could not be confirmed")
            return RuntimeResult("BLOCK", "FAILED_AT_RUNTIME", "FAILED", "Workspace file could not be written safely")
        finally:
            if temp_fd >= 0:
                os.close(temp_fd)
            if parent_fd >= 0:
                if temp_created:
                    try:
                        os.unlink(temp_name, dir_fd=parent_fd)
                    except OSError:
                        pass
                os.close(parent_fd)

    def execute(self, command: list[str]) -> RuntimeResult:
        """Fail closed: untrusted process execution is disabled until sandboxed."""
        return self._blocked("Process execution is disabled pending a separately tested isolation boundary")
