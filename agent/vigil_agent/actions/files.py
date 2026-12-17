"""File and directory actions: write, mkdir, delete, copy, move, chmod/chown.

Moved out of executor.py (which was 1,664 lines). These six actions change the
filesystem as root, so every path goes through ``_validate_mutation_path``
(strict=True): it refuses a path that goes through a symbolic link or sits
inside a directory a non-root user could change, and the operations themselves
go through descriptors opened with ``O_NOFOLLOW``. On top of that
``_validate_path`` refuses the pseudo-filesystems, ``_validate_write_path``
additionally refuses the sensitive files and the agent's own data directory,
config file and scripts directory (so a copy or a move destination gets the same
protection as a write), and ``_validate_delete_path`` refuses the paths whose
loss makes a host unbootable.
None of these handlers shell out, so only the plain executor helpers are
imported here; executor re-exports every name defined in this module.
"""

from __future__ import annotations

import os
import shutil

from .. import executor as ex
from ..config import AgentConfig
from ..executor import (
    ActionOutput,
    _open_nofollow,
    _parse_octal_mode,
    _set_mode_owner,
    _validate_delete_path,
    _validate_write_path,
)


def _write_all(fd: int, payload: bytes) -> None:
    """os.write may take fewer bytes than it is given; keep going."""
    view = memoryview(payload)
    while view:
        written = os.write(fd, view)
        view = view[written:]


def _write_file(params: dict, config: AgentConfig) -> str:
    path = _validate_write_path(params.get("path", ""), config, strict=True)
    content = params.get("content", "")
    if not isinstance(content, str):
        raise ValueError("content must be a string")

    # The parent was checked above and found missing or safe; root creates it.
    path.parent.mkdir(parents=True, exist_ok=True)
    mode = params.get("mode", "")
    if os.name != "posix":
        path.write_text(content)
        if mode:
            os.chmod(path, _parse_octal_mode(str(mode)))
    else:
        fd = _open_nofollow(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o644)
        try:
            _write_all(fd, content.encode("utf-8"))
            if mode:
                os.fchmod(fd, _parse_octal_mode(str(mode)))
        finally:
            os.close(fd)

    return ActionOutput(f"Wrote {len(content)} bytes to {path}",
                        {"path": str(path), "bytes": len(content)})


def _create_directory(params: dict, config: AgentConfig) -> str:
    path = ex._validate_mutation_path(params.get("path", ""), "path",
                                      allow_user_dirs=config.file_actions_allow_user_dirs)
    path.mkdir(parents=True, exist_ok=True)

    mode = str(params.get("mode", ""))
    owner = str(params.get("owner", ""))
    group = str(params.get("group", ""))
    if mode or owner or group:
        _set_mode_owner(path, mode, owner, group)

    return ActionOutput(f"Created directory {path}", {"path": str(path)})


def _delete_path(params: dict, config: AgentConfig) -> str:
    recursive = bool(params.get("recursive", False))
    path = _validate_delete_path(params.get("path", ""), recursive, config, strict=True)

    # The path check already refuses anything that resolves elsewhere; saying
    # it again here keeps "never delete through a symlink" legible at the one
    # place where a whole tree would go away.
    if os.path.islink(path):
        raise ValueError(f"Refusing to delete a symbolic link: {path}")

    if path.is_dir():
        if os.name == "posix":
            # rmtree walks with directory descriptors opened O_NOFOLLOW and
            # unlinks with AT_SYMLINK_NOFOLLOW on POSIX, so a link found inside
            # the tree is removed rather than followed out of it.
            assert shutil.rmtree.avoids_symlink_attacks
        shutil.rmtree(path)
        return ActionOutput(f"Deleted directory {path} (recursive)",
                            {"path": str(path), "recursive": recursive})
    else:
        path.unlink()
        return ActionOutput(f"Deleted {path}",
                            {"path": str(path), "recursive": recursive})


def _copy_file(params: dict, config: AgentConfig) -> str:
    allow_user_dirs = config.file_actions_allow_user_dirs
    src = ex._validate_mutation_path(params.get("src", ""), "src",
                                     allow_user_dirs=allow_user_dirs)
    # The destination is written to, so it gets the sensitive-file checks —
    # the path check alone would let a copy land on /etc/shadow.
    dest = _validate_write_path(params.get("dest", ""), config, strict=True)
    if not src.exists():
        raise ValueError(f"Source not found: {src}")

    if src.is_dir():
        # symlinks=True copies the links inside a tree as links instead of
        # following them, so nothing here writes through a target we did not check.
        shutil.copytree(src, dest, symlinks=True)
    else:
        dest.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(src, dest, follow_symlinks=False)
    return ActionOutput(f"Copied {src} -> {dest}", {"src": str(src), "dest": str(dest)})


def _move_file(params: dict, config: AgentConfig) -> str:
    # A move both writes the destination and removes the source, so both
    # ends go through the sensitive-path checks.
    src = _validate_write_path(params.get("src", ""), config, strict=True)
    dest = _validate_write_path(params.get("dest", ""), config, strict=True)
    if not src.exists():
        raise ValueError(f"Source not found: {src}")
    dest.parent.mkdir(parents=True, exist_ok=True)
    shutil.move(str(src), str(dest))
    return ActionOutput(f"Moved {src} -> {dest}", {"src": str(src), "dest": str(dest)})


def _set_permissions(params: dict, config: AgentConfig) -> str:
    path = ex._validate_mutation_path(params.get("path", ""), "path",
                                      allow_user_dirs=config.file_actions_allow_user_dirs)
    if not path.exists():
        raise ValueError(f"Path not found: {path}")

    mode = str(params.get("mode", ""))
    owner = str(params.get("owner", ""))
    group = str(params.get("group", ""))
    _set_mode_owner(path, mode, owner, group)

    parts = []
    if mode:
        parts.append(f"mode={mode}")
    if owner:
        parts.append(f"owner={owner}")
    if group:
        parts.append(f"group={group}")
    return ActionOutput(f"Set {', '.join(parts)} on {path}", {"path": str(path)})
