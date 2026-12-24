"""``volume_backup`` and ``volume_restore``: check the request and hand it to the
worker. The task only says that it was started; the result goes to the server when
there is one."""

import re

from ..config import AgentConfig
from ..executor import ActionOutput
from ..volumes import jobs, worker

_UUID = re.compile(r"[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}")
_NAME = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,254}")
_IMAGE = re.compile(r"[a-z0-9][a-z0-9._\-/:]{0,200}@sha256:[0-9a-f]{64}")
_SHA256 = re.compile(r"[0-9a-f]{64}")
_SEALED = re.compile(r"[A-Za-z0-9+/=]{1,400}")


def _volume_backup(params: dict, config: AgentConfig) -> ActionOutput:
    backups = params.get("backups")
    if not isinstance(backups, list) or not 1 <= len(backups) <= 100:
        raise ValueError("backups must be a list of 1 to 100")
    job = {
        "project": _text(params, "project", _NAME),
        "helper_image": _text(params, "helper_image", _IMAGE),
        "stop_services": params.get("stop_services") is True,
        "pre_hook": _hook(params.get("pre_hook")),
        "post_hook": _hook(params.get("post_hook")),
        "backups": [{"id": _text(spec, "id", _UUID), "volume": _text(spec, "volume", _NAME),
                     "key": _text(spec, "key", _SEALED)} for spec in backups],
    }
    worker.submit(jobs.back_up, config, job)
    return ActionOutput(f"Started the backup of {len(backups)} volume(s) of {job['project']}")


def _volume_restore(params: dict, config: AgentConfig) -> ActionOutput:
    job = {
        "id": _text(params, "id", _UUID),
        "project": _text(params, "project", _NAME),
        "volume": _text(params, "volume", _NAME),
        "target": _text(params, "target", _NAME),
        "in_place": params.get("in_place") is True,
        "helper_image": _text(params, "helper_image", _IMAGE),
        "key": _text(params, "key", _SEALED),
        "sha256": _text(params, "sha256", _SHA256),
    }
    worker.submit(jobs.restore, config, job)
    return ActionOutput(f"Started the restore of {job['volume']} of {job['project']}")


def _text(params, name: str, shape: re.Pattern) -> str:
    value = params.get(name) if isinstance(params, dict) else None
    if not isinstance(value, str) or not shape.fullmatch(value):
        raise ValueError(f"{name} is not valid")
    return value


def _hook(value) -> dict | None:
    if not value:
        return None
    argv = value.get("argv") if isinstance(value, dict) else None
    if not isinstance(argv, list) or not 1 <= len(argv) <= 32 \
            or not all(isinstance(arg, str) and arg and "\0" not in arg for arg in argv):
        raise ValueError("a hook needs a service and its arguments")
    return {"service": _text(value, "service", _NAME), "argv": argv}
