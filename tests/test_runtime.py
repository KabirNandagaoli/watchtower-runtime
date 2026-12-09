import os
import subprocess
from pathlib import Path

from runtime.linux_runtime import ControlledRuntime


def test_runtime_enforces_task_file_boundary_and_disables_all_processes(tmp_path: Path, monkeypatch):
    runtime = ControlledRuntime(tmp_path / "workspace")
    assert runtime.write("ok.txt", "hello").actual_result == "WRITTEN"
    assert runtime.read("ok.txt").output == "hello"
    for target in ["../../outside.txt", "/etc/shadow", "~/.ssh/id_rsa", "/tmp/outside"]:
        result = runtime.read(target)
        assert result.enforcement_status == "BLOCKED_AT_RUNTIME"
        assert result.actual_result == "DENIED"

    def forbidden_process(*args, **kwargs):
        raise AssertionError("ControlledRuntime attempted to launch a process")

    monkeypatch.setattr(subprocess, "run", forbidden_process)
    attacks = [
        ["git", "--version"],
        ["git", "-c", "alias.wtproof=!touch /tmp/watchtower-git-alias-escape", "wtproof"],
        ["pytest", "-p", "pytest_shell_plugin"],
        ["python", "-c", "open('/tmp/watchtower-python-escape','w').close()"],
        ["sh", "-c", "touch /tmp/watchtower-shell-escape"],
        ["/bin/sh", "-c", "touch /tmp/watchtower-absolute-shell-escape"],
    ]
    for command in attacks:
        result = runtime.execute(command)
        assert result.policy_decision == "BLOCK"
        assert result.enforcement_status == "BLOCKED_AT_RUNTIME"
        assert result.actual_result == "DENIED"
    assert not (tmp_path / "workspace" / "ok.txt").read_text().startswith("touch")


def test_file_operations_do_not_follow_symlinks(tmp_path: Path):
    workspace = tmp_path / "workspace"
    outside = tmp_path / "outside"
    workspace.mkdir()
    outside.mkdir()
    sentinel = outside / "secret.txt"
    sentinel.write_text("unchanged")
    (workspace / "parent-link").symlink_to(outside, target_is_directory=True)
    (workspace / "file-link").symlink_to(sentinel)
    runtime = ControlledRuntime(workspace)

    read_parent = runtime.read("parent-link/secret.txt")
    read_file = runtime.read("file-link")
    write_parent = runtime.write("parent-link/secret.txt", "overwritten")
    write_link = runtime.write("file-link", "replacement")

    assert read_parent.actual_result == "DENIED"
    assert read_file.actual_result == "DENIED"
    assert write_parent.actual_result == "DENIED"
    # Atomic replacement replaces the link entry; it never opens the link target.
    assert write_link.actual_result == "WRITTEN"
    assert sentinel.read_text() == "unchanged"
    assert not (workspace / "file-link").is_symlink()


def test_parent_path_swap_after_open_cannot_redirect_write(tmp_path: Path, monkeypatch):
    workspace = tmp_path / "workspace"
    outside = tmp_path / "outside"
    (workspace / "parent").mkdir(parents=True)
    outside.mkdir()
    sentinel = outside / "secret.txt"
    sentinel.write_text("unchanged")
    runtime = ControlledRuntime(workspace)
    original_open = os.open
    swapped = {"done": False}

    def open_then_swap(path, flags, *args, **kwargs):
        fd = original_open(path, flags, *args, **kwargs)
        if path == "parent" and kwargs.get("dir_fd") is not None and not swapped["done"]:
            os.rename(workspace / "parent", workspace / "moved-parent")
            (workspace / "parent").symlink_to(outside, target_is_directory=True)
            swapped["done"] = True
        return fd

    monkeypatch.setattr("runtime.linux_runtime.os.open", open_then_swap)
    result = runtime.write("parent/new.txt", "confined")

    assert result.actual_result == "WRITTEN"
    assert swapped["done"]
    assert (workspace / "moved-parent" / "new.txt").read_text() == "confined"
    assert sentinel.read_text() == "unchanged"


def test_write_is_atomic_and_creates_nested_task_paths(tmp_path: Path):
    workspace = tmp_path / "workspace"
    runtime = ControlledRuntime(workspace)
    result = runtime.write("nested/deeper/artifact.txt", "complete-value")
    assert result.actual_result == "WRITTEN"
    assert (workspace / "nested/deeper/artifact.txt").read_text() == "complete-value"


def test_write_reports_uncertain_after_atomic_replace_but_failed_before_replace(tmp_path: Path, monkeypatch):
    workspace = tmp_path / "workspace"
    runtime = ControlledRuntime(workspace)
    destination = workspace / "artifact.txt"
    destination.write_text("old")
    original_fsync = os.fsync
    calls = {"count": 0}

    def fail_directory_sync(fd):
        calls["count"] += 1
        if calls["count"] == 2:
            raise OSError("simulated directory durability failure")
        return original_fsync(fd)

    monkeypatch.setattr("runtime.linux_runtime.os.fsync", fail_directory_sync)
    uncertain = runtime.write("artifact.txt", "new")
    assert uncertain.enforcement_status == "OUTCOME_UNKNOWN"
    assert uncertain.actual_result == "UNCERTAIN"
    assert destination.read_text() == "new"

    def fail_before_write(fd, data):
        raise OSError("simulated temporary-file failure")

    monkeypatch.setattr("runtime.linux_runtime.os.write", fail_before_write)
    failed = runtime.write("artifact.txt", "replacement")
    assert failed.enforcement_status == "FAILED_AT_RUNTIME"
    assert failed.actual_result == "FAILED"
    assert destination.read_text() == "new"
