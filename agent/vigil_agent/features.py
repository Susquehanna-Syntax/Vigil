"""The task-language features this agent understands.

The server refuses to dispatch tasks that need a feature this list does not
name — an agent that cannot read a construct would silently misread it (a
pre-phase-04 agent would ignore ``relevant:`` and run the fix on every host
it is told to).
"""

import os
import shutil
import sys

# signed_v2 (SEC-4): the server signs when it sent a task and to which agent,
# and this agent refuses any task that is not signed that way.
# stack_source (2026.14.1): stack_deploy places a Git stack's source folder
# from a ticketed, sha256-checked archive.
# remote_sessions (2026.15.0): this agent knows how to open a live shell,
# container shell or RDP pipe when asked. Whether it *will* is its own config's
# business — the feature only says it understands being asked at all.
# stack_build (2026.15.1): stack_deploy and docker_compose_up take build: true
# and run ``up --build``, so a Git stack's new commit is rebuilt, not reused.
# update_guard (2026.17): update_agent has the new build prove itself before
# the swap, keeps the old binary until a check-in confirms the new one, rolls
# back if none does, and reports the outcome as ``agent_update``.
# device_checks (S9): this agent runs the signed device checks it is handed
# when its own agent.yml says ``poller: true``, and reports ``check_results``.
# service_watch (#101): the server may push a list of service names in the
# check-in response; this agent reports each one's state as a ``service/running``
# point. An agent without it is simply never sent the list. The state comes from
# systemd, Windows' service manager or launchd, so a host with none of them
# leaves it out (see ``supported``).
FEATURES = ("relevant", "branches", "boost", "signed_v2", "stack_source",
            "remote_sessions", "stack_build", "update_guard", "device_checks",
            "service_watch")


def _systemd_running() -> bool:
    """The test sd_booted(3) documents: is systemd this host's init?"""
    return os.path.isdir("/run/systemd/system") and shutil.which("systemctl") is not None


def supported() -> list[str]:
    """FEATURES, less what this host cannot do. The server shows a host as
    watched on this word, so one with no service manager we can ask leaves
    service_watch out rather than look watched and never report."""
    if sys.platform in ("win32", "darwin") or _systemd_running():
        return list(FEATURES)
    return [name for name in FEATURES if name != "service_watch"]
