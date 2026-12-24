"""The task-language features this agent understands.

The server refuses to dispatch tasks that need a feature this list does not
name — an agent that cannot read a construct would silently misread it (a
pre-phase-04 agent would ignore ``relevant:`` and run the fix on every host
it is told to).

One feature is not about the task language but about this host: ``docker_live``
says a live Docker session here would find an engine. That is why the check-in
asks :func:`advertised` rather than sending this tuple.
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
# wol_sender (2027.1 wol.1a): this agent can send a Wake-on-LAN magic packet to
# a peer on its subnet when asked (the ``wake_on_lan`` action), so the server
# offers "Wake" for offline hosts that share one of its subnets.
# device_lock / device_wipe_windows (2027.1, lock.1a): this agent knows the
# lost-device actions — lock/unlock anywhere, and the Windows-only MDM wipe.
# Whether it *will* run one is its own allow_device_lock / allow_device_wipe
# business, reported beside allow_reprovision; the feature only says it
# understands being asked at all.
# recovery_escrow (esc.1a): this agent knows the recovery_keys_collect action
# and will run it on hosts whose agent.yml says ``allow_recovery_escrow: true``
# — the feature only says it understands being asked, never that it will.
# service_watch (#101): the server may push a list of service names in the
# check-in response; this agent reports each one's state as a ``service/running``
# point. An agent without it is simply never sent the list. The state comes from
# systemd, Windows' service manager or launchd, so a host with none of them
# leaves it out (see ``advertised``).
# security_posture (2027.1.0): this agent reports antivirus, disk encryption
# and local administrator membership as ``security_posture`` on its check-in.
# accounts_inventory (acct.3): this agent reports local accounts and SSH key
# fingerprints as ``accounts_inventory`` on its hourly check-in refresh.
# backup_watch (#102.3): this agent reads agent-local Windows Server Backup and
# restic status and reports it to the corresponding job heartbeat.
# edge_proxy (dom.1, 2027.1): this agent can run ``edge_apply`` — join routed
# stack services to the vigil-edge network and load a Caddy config through
# the admin unix socket.
# edge_dns (dom.2, 2027.1): edge_apply can write the 0600 DNS token env file
# into the edge directory and recreate the edge container, which DNS-01
# routes need.


#: The task-language features: what this agent can *read*. Static, so these
#: are a constant.
# file_transfer (issue #98): fetch_file pulls a staged file through a
# one-time ticket in 8 MiB pieces and writes it only after the sha256 checks.
# container_update (2027.1): the container_update action pulls, recreates and
# health-waits a container, rolling it back to its old digest when the new
# build is unhealthy — what a windowed auto-update policy dispatches.
# log_ship (logs.2): this agent ships log lines and asks for the server's ship
# rules on check-in. Whether it actually ships is its own config.log_ship
# kill switch; the feature only says it speaks the protocol at all.
# log_tail (logs.3): this agent opens live log tails, under the same switch.
# macos_updates (2027.1): this agent knows the macos_update_scan action, which
# reads ``softwareupdate --list``.
# file_pull (issue #98): upload_file sends one file the server asked for. A
# feature of its own, so push can ship without pull.
# file_browse (98.3): this agent answers live file-browser requests on a
# ``files`` session — read-only list/stat/send over the session channel.
# Whether it *will* is the shell's own opt-in, made again per ticket.
# event_watch (issue #100): this agent takes Windows Event Log rules in the
# check-in response and reports ``eventlog/count`` points; on Windows it counts
# the pushed Event Log rules with Get-WinEvent.
# log_watch (issue #100, phase 2): this agent takes journald/syslog rules and
# reports ``logwatch/matches`` points on Linux and FreeBSD.
# baselines (cfg.1): baseline_check evaluates signed desired-state rules
# read-only and reports compliant, drift, error or n/a for each one.
# baselines_enforce (cfg.2): baseline_apply puts drifted rules right, only where
# agent.yml says allow_baseline_enforce.
FEATURES = ("relevant", "branches", "boost", "signed_v2", "stack_source",
            "remote_sessions", "stack_build", "update_guard", "device_checks",
            "wol_sender",
            "device_lock", "device_wipe_windows",
            "recovery_escrow",
            "service_watch", "security_posture", "accounts_inventory",
            "edge_proxy", "edge_dns",
            "file_transfer", "file_pull",
            "container_update",
            "log_ship", "log_tail", "macos_updates",
            "file_browse", "event_watch", "log_watch",
            "agent_key", "storage_health", "backup_watch", "baselines", "baselines_enforce")

#: What this host can *serve*, which changes between check-ins: see
#: ``advertised``. The server opens a live docker session only on a host whose
#: features carry ``docker_live``, so advertising it is how the Containers page
#: learns this host has an engine worth watching. Whether the agent actually
#: serves one is its own config's decision, made again per ticket.
DOCKER_LIVE = "docker_live"

#: This agent can set the local admin's password (Windows and Linux only).
#: Whether it will is its own allow_local_admin, reported beside it.
LOCAL_ADMIN = "local_admin"

#: This agent keeps Vigil's keys in a user's authorized_keys (not on Windows).
SSH_KEYS = "ssh_keys"

# After the constants: a probe module that grows to ask about features must not
# find this one half-initialised.
from . import engine_probe, rustdesk
from .config import FOLDER_ACTIONS, VOLUME_ACTIONS


def _systemd_running() -> bool:
    """The test sd_booted(3) documents: is systemd this host's init?"""
    return os.path.isdir("/run/systemd/system") and shutil.which("systemctl") is not None


def advertised(config=None) -> tuple[str, ...]:
    """What to send in a check-in's ``features``: FEATURES, adjusted for what
    this host can really do.

    ``service_watch`` is left out where there is no service manager we can ask.
    The server shows a host as watched on this word, so such a host must not
    look watched and never report.

    ``docker_live`` is added when *config* allows live Docker and an engine
    answers right now. ``rustdesk`` (issue #97) is added when agent.yml turned
    it on and this system can ask the person at the screen. ``volume_backup`` and
    ``volume_restore`` are added on a host with an engine whose agent.yml allows them, ``folder_backup`` and
    ``folder_restore`` on any host whose agent.yml does.

    ``signed_pq`` (pq.2) is added when this ``cryptography`` can check an
    ML-DSA-65 signature. An agent that advertised it and could not verify would
    have tasks signed for a language it cannot read; one that cannot advertise
    it keeps getting Ed25519-only signatures, exactly as before.

    ``log_ship`` and ``log_tail`` are dropped when *config*'s kill switch is
    off, so the server sends neither the ship rules nor a cursor set to an agent
    that will not read them, and offers no tail it would refuse."""
    from . import verify

    names = FEATURES
    if config is not None and not getattr(config, "log_ship", True):
        names = tuple(name for name in names if name not in ("log_ship", "log_tail"))
    if not (sys.platform in ("win32", "darwin") or _systemd_running()):
        names = tuple(name for name in names if name != "service_watch")
    if _live_docker_configured(config) and engine_probe.available():
        names += (DOCKER_LIVE,)
    if config is not None and sys.platform in ("win32", "linux"):
        names += (LOCAL_ADMIN,)
    if config is not None and sys.platform != "win32":
        names += (SSH_KEYS,)
    names += tuple(action for action, flag in VOLUME_ACTIONS.items()
                   if getattr(config, flag, False) and config.task_allowed(action)
                   and engine_probe.available())
    names += tuple(action for action, flag in FOLDER_ACTIONS.items()
                   if getattr(config, flag, False) and config.task_allowed(action))
    if rustdesk.offered(config):
        names += ("rustdesk",)
    if verify.pq_available():
        names += ("signed_pq",)
    return names


def _live_docker_configured(config) -> bool:
    """Whether *config* will serve a live docker session at all. The property,
    not the raw flag: what a monitor-mode agent serves is narrower than what it
    is configured with, and this asks the wider question on purpose — its reads
    stay available there."""
    return bool(config and config.live_docker_allowed)
