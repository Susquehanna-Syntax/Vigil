"""Steps that Vigil carries out itself: start a backup, change a password, lock a device.

They do nothing here. The agent reports the step, and the server then does what the
button on the page does, going by the task it signed and not by this report. What
follows reaches this machine as a signed task of its own, under its own settings in
agent.yml.
"""

from __future__ import annotations

from ..config import AgentConfig
from ..executor import ActionOutput

#: Each step with the params it cannot do without.
VIGIL_STEPS: dict[str, tuple[str, ...]] = {
    "run_backup": ("backup",),
    "restore_backup": ("backup",),
    "rotate_password": ("account",),
    "collect_recovery_keys": (),
    "rotate_recovery_keys": (),
    "scan_benchmark": (),
    "check_baseline": ("baseline",),
    "fix_baseline": ("baseline",),
    "disable_account": ("username",),
    "enable_account": ("username",),
    "lock_device": ("message",),
    "unlock_device": (),
    "request_wipe": (),
    "wake_host": ("host",),
}


def _asks(action: str, required: tuple[str, ...]):
    def handler(params: dict, _config: AgentConfig) -> ActionOutput:
        for name in required:
            if not str(params.get(name) or "").strip():
                raise ValueError(f"{action} needs a {name}")
        return ActionOutput(f"{action}: asked Vigil to do this", {"requested": True})
    return handler


HANDLERS = {action: _asks(action, required) for action, required in VIGIL_STEPS.items()}
