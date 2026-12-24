"""``folder_backup`` and ``folder_restore``: check the request and hand it to the
worker. As with volumes, the task only says that it was started."""

import os

from ..config import AgentConfig
from ..executor import ActionOutput, _validate_write_path
from ..volumes import folders, worker
from .volumes import _SEALED, _SHA256, _UUID, _text


def _folder_backup(params: dict, config: AgentConfig) -> ActionOutput:
    backups = params.get("backups")
    if not isinstance(backups, list) or not 1 <= len(backups) <= 100:
        raise ValueError("backups must be a list of 1 to 100")
    job = {"backups": [{"id": _text(spec, "id", _UUID), "path": _folder(spec, "path"),
                        "key": _text(spec, "key", _SEALED)} for spec in backups]}
    worker.submit(folders.back_up, config, job)
    return ActionOutput(f"Started the backup of {len(backups)} folder(s)")


def _folder_restore(params: dict, config: AgentConfig) -> ActionOutput:
    target = _folder(params, "target")
    # The same rule as for any file written as root: not into a folder another
    # account could change, and not over the agent's own files.
    _validate_write_path(target, config, strict=True)
    job = {
        "id": _text(params, "id", _UUID),
        "path": _folder(params, "path"),
        "target": target,
        "key": _text(params, "key", _SEALED),
        "sha256": _text(params, "sha256", _SHA256),
    }
    worker.submit(folders.restore, config, job)
    return ActionOutput(f"Started the restore of {job['path']} to {target}")


def _folder(params, name: str) -> str:
    value = params.get(name) if isinstance(params, dict) else None
    if not isinstance(value, str) or not 0 < len(value) <= 255 or "\0" in value \
            or not os.path.isabs(value) or ".." in value.replace("\\", "/").split("/"):
        raise ValueError(f"{name} must be the full path of a folder")
    return os.path.normpath(value)
