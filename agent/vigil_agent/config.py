"""Agent configuration loading and validation."""

import logging
import os
import re
import secrets
import stat
import sys
from dataclasses import dataclass, field
from pathlib import Path, PureWindowsPath
from uuid import UUID

import yaml

logger = logging.getLogger("vigil.config")

#: A live shell runs as this account, and the name goes to pwd and to initgroups
#: unmodified — so it is checked here, where a typo fails loudly at startup,
#: rather than in the forked child where it would only end one session.
_REMOTE_USER_RE = re.compile(r"[a-z_][a-z0-9_-]{0,31}")

_VALID_MODES = {"monitor", "managed", "full_control"}

#: Actions that destroy the machine. Deliberately outside the mode system:
#: full_control means "any action the server asks for", and wiping the disk
#: must never be inside that promise. A compromised server cannot rebuild a
#: host whose local config did not opt in. See docs/reprovisioning.md §4.1.
#:
#: reprovision_preflight is absent on purpose — it is read-only, so it stays
#: an ordinary allowlistable action and an operator can survey rebuild
#: readiness across a fleet without arming anything.
REPROVISION_ACTIONS = frozenset({
    "reprovision_stage",
    "reprovision_commit",
    "reprovision_cleanup",
})

#: Lost-device controls (lock.1a). Gated like the reprovision actions — by
#: their own flags in agent.yml and by nothing else: locking a laptop out
#: (device_lock, device_unlock) or wiping one (device_wipe) must stay out
#: of what full_control promises a server.
DEVICE_LOCK_ACTIONS = frozenset({"device_lock", "device_unlock"})
DEVICE_WIPE_ACTIONS = frozenset({"device_wipe"})

#: Reading a disk-encryption recovery key out of the machine is a different
#: kind of risky from wiping it: nothing is destroyed, but the key unlocks the
#: data wherever the backup travels. Same reasoning as REPROVISION_ACTIONS —
#: full_control means "any action the server asks for", and handing over the
#: keys to this machine's encrypted volumes must never be inside that promise.
#: A compromised server cannot escrow a key on a host whose local config did
#: not opt in (esc.1a).
RECOVERY_ACTIONS = frozenset({
    "recovery_keys_collect",
})

#: This host's local admin password, granted by allow_local_admin alone.
LOCAL_ADMIN_ACTIONS = frozenset({"local_admin_rotate"})

#: Changing this host to match a baseline, granted by allow_baseline_enforce alone.
BASELINE_ACTIONS = frozenset({"baseline_apply"})

#: Volume backups read all of a stack's data and send it off this host; a restore
#: replaces it. Each has its own flag in agent.yml, and nothing else grants them.
VOLUME_ACTIONS = {"volume_backup": "allow_volume_backup",
                  "volume_restore": "allow_volume_restore"}

#: The same for folders of this machine. The agent reads them as root, so its owner
#: says so here; a restore only ever makes a new folder.
FOLDER_ACTIONS = {"folder_backup": "allow_folder_backup",
                  "folder_restore": "allow_folder_restore"}
BACKUP_ACTIONS = {**VOLUME_ACTIONS, **FOLDER_ACTIONS}

#: Real actions that are never allowlistable, and why they are refused.
#: run_command is arbitrary command execution — full_control only, enforced
#: again in the executor as defence in depth. The three destructive
#: reprovision actions are granted by allow_reprovision instead, and the
#: lost-device actions by allow_device_lock / allow_device_wipe, and
#: recovery_keys_collect by allow_recovery_escrow, and the volume actions by theirs.
_NEVER_ALLOWLISTABLE = {
    "run_command",
    "reprovision_stage",
    "reprovision_commit",
    "reprovision_cleanup",
    "device_lock",
    "device_unlock",
    "device_wipe",
    # esc.1a: same carve-out as the destructive reprovision trio — never
    # allowlistable, and refused unless this host's agent.yml grants it.
    "recovery_keys_collect",
    *LOCAL_ADMIN_ACTIONS,
    *BASELINE_ACTIONS,
    *BACKUP_ACTIONS,
}

_ALL_ACTIONS = {
    # NOTE: `allow-script` is a local admin CLI subcommand, deliberately NOT
    # an action here — a signed task that could add hashes would let the
    # server approve its own code (full_control again).
    # Service management
    "restart_service", "start_service", "stop_service", "reload_service",
    "enable_service", "disable_service", "check_service",
    # Container management
    "restart_container", "stop_container", "start_container",
    "pull_image", "recreate_container", "remove_container",
    "update_container", "docker_compose_up", "docker_compose_down",
    "stack_restart", "stack_update", "container_logs", "stack_deploy", "stack_remove",
    "stack_read", "container_rollback",
    "edge_apply", "container_update",
    "docker_disk_usage", "image_remove", "image_prune", "volume_remove", "volume_prune",
    "network_remove", "network_prune", "build_cache_prune",
    "clear_docker_logs", "check_docker_updates",
    # File / directory operations
    "write_file", "create_directory", "delete_path",
    "copy_file", "move_file", "set_permissions", "fetch_file", "upload_file",
    # Package management
    "install_package", "remove_package", "update_package",
    "run_package_updates",
    # System
    "clear_temp_files", "execute_script", "reboot", "set_hostname",
    # Power. Allowlistable like reboot: a managed agent runs them only when its
    # allowlist names them, and full_control runs them all.
    "set_sleep_timeout", "set_display_timeout", "set_hibernate",
    "set_power_plan", "set_lid_action", "sleep_now", "hibernate_now",
    # run_command intentionally excluded — full_control only, enforced in
    # the executor handler itself as defense-in-depth.
    # Networking
    "add_firewall_rule", "remove_firewall_rule", "list_firewall_rules",
    "set_firewall_policy", "enable_firewall", "disable_firewall",
    # Windows Update
    "windows_update_scan", "windows_update_install",
    # macOS software updates
    "macos_update_scan", "macos_update_install",
    # Apps
    "app_inventory", "app_install", "app_upgrade", "app_uninstall", "app_pin",
    "app_install_custom", "app_ensure",
    # User management
    "create_user", "delete_user", "set_user_disabled", "add_user_to_group", "ssh_keys_apply",
    # Cron
    "create_cron_job", "delete_cron_job",
    # Host tagging — server-side metadata, so these do no work here. The
    # agent reports the step and the server applies the tags it already
    # signed into the task. Allowlistable because nothing on this machine
    # changes.
    "add_tag", "remove_tag",
    # Alerts and notifications — same shape as tagging: an alert is server
    # state, so the agent reports the step and the server raises, resolves or
    # sends from the params it signed into the task.
    "raise_alert", "resolve_alert", "send_notification",
    # Jackil helpdesk — same shape again: a ticket is server-side, so the
    # agent reports the step and the server opens, notes or resolves it from
    # the params it signed into the task.
    "jackil_ticket", "jackil_note", "jackil_resolve",
    # Steps Vigil carries out itself (actions/vigil_steps.py). What follows comes as a
    # task of its own, which the settings below allow or refuse.
    "run_backup", "restore_backup", "rotate_password", "collect_recovery_keys",
    "rotate_recovery_keys", "scan_benchmark", "check_baseline", "fix_baseline",
    "disable_account", "enable_account", "lock_device", "unlock_device", "request_wipe",
    "wake_host",
    # Vulnerability scanning
    "request_nessus_scan", "request_network_scan",
    "run_trivy_scan", "trivy_db_update",
    # Compliance benchmarking — read-only, so allowlistable like a hunt. The
    # scan runs the distro's own SCAP content and reports results; nothing on
    # the host is changed, which is why it needs no opt-in flag of its own.
    "cis_scan",
    # Hunts and configuration baselines (read-only)
    "hunt_file", "hunt_package", "hunt_process", "hunt_port", "hunt_service",
    "hunt_registry", "hunt_content", "baseline_check",
    # Agent lifecycle — allowlisting this lets a managed-mode agent
    # accept signed self-update tasks (the binary digest rides inside
    # the Ed25519-signed payload).
    "update_agent",
    # Wake-on-LAN (2027.1 wol.1a): wakes a *peer* on this agent's subnet with
    # a magic packet — harmless, so an ordinary allowlistable action like
    # reboot, no risk flag needed. Gated by the wol_sender feature advertise.
    "wake_on_lan",
    # Reprovisioning readiness probe — read-only, so it belongs in an
    # allowlist like any other low-risk action. The three destructive
    # reprovision actions are deliberately NOT here: they are not
    # allowlistable at all, only allow_reprovision grants them, so naming
    # one in an allowlist draws the "ignoring unknown action" warning
    # rather than silently appearing to work.
    "reprovision_preflight",
}

def _default_scripts_dir(is_windows: bool | None = None) -> Path:
    """Where execute_script looks for scripts, per platform.

    "/etc/vigil/scripts" on Windows resolves to a path on the current drive
    that nothing creates — the same shape of bug as the config search path.

    *is_windows* is a parameter for the same reason as _default_config_paths:
    patching os.name makes pathlib build a WindowsPath on Linux and raise.
    """
    if is_windows is None:
        is_windows = os.name == "nt"
    if is_windows:
        program_data = os.environ.get("ProgramData")
        if program_data:
            return Path(program_data) / "Vigil" / "scripts"
    return Path("/etc/vigil/scripts")


def _default_config_paths(is_windows: bool | None = None) -> list[Path]:
    """Where to look for agent.yml when no -c and no VIGIL_CONFIG_PATH.

    *is_windows* is a parameter rather than a read of os.name so tests can
    exercise both branches: patching os.name globally makes pathlib try to
    build a WindowsPath on Linux and raise NotImplementedError.

    Windows needs its own entry. "/etc/vigil/agent.yml" resolves there to
    "\\etc\\vigil\\agent.yml" on the current drive, which nothing writes,
    so the service — whose binPath carries no -c — started, found no config
    and exited:

        FileNotFoundError: No config file found. Tried: VIGIL_CONFIG_PATH,
        ['\\etc\\vigil\\agent.yml', 'agent.yml']

    install.ps1 has always written C:\\ProgramData\\Vigil\\agent.yml. The
    agent simply never looked there, so the Windows service could not have
    worked regardless of how it was packaged.
    """
    if is_windows is None:
        is_windows = os.name == "nt"
    paths: list[Path] = []
    if is_windows:
        program_data = os.environ.get("ProgramData")
        if program_data:
            paths.append(Path(program_data) / "Vigil" / "agent.yml")
    else:
        paths.append(Path("/etc/vigil/agent.yml"))
    paths.append(Path("agent.yml"))
    return paths


#: Evaluated at import for callers that read it directly; load_config() calls
#: _default_config_paths() so a test can patch the environment.
DEFAULT_CONFIG_PATHS = _default_config_paths()


_BACKUP_WATCH_KINDS = {"windows_server_backup", "restic"}
_DEFAULT_BACKUP_EXPECTED = 3600
_MIN_BACKUP_EXPECTED = 900


def _backup_expected_seconds(value) -> int:
    """Read an entry's reporting interval, expressed in seconds or a duration."""
    if isinstance(value, bool):
        raise ValueError("backup_watch expected must be a duration in seconds")
    if isinstance(value, (int, float)):
        if int(value) != value:
            raise ValueError("backup_watch expected must be a whole number of seconds")
        seconds = int(value)
    elif isinstance(value, str):
        match = re.fullmatch(r"([0-9]+)([smhd]?)", value.strip().lower())
        if not match:
            raise ValueError("backup_watch expected must be a duration in seconds")
        seconds = int(match[1]) * {"": 1, "s": 1, "m": 60, "h": 3600, "d": 86400}[match[2]]
    else:
        raise ValueError("backup_watch expected must be a duration in seconds")
    if seconds < _MIN_BACKUP_EXPECTED:
        raise ValueError("backup_watch expected must be at least 15 minutes")
    return seconds


def validate_backup_watch(value) -> list[dict]:
    """Validate and normalize the agent-owned native backup watch list.

    The token is deliberately not included in any validation error: it is a
    credential for the job's report endpoint, just like ``agent_token``.
    """
    if value is None:
        return []
    if not isinstance(value, list):
        raise ValueError("backup_watch must be a list")
    if len(value) > 10:
        raise ValueError("backup_watch accepts at most 10 entries")
    normalized = []
    for index, entry in enumerate(value):
        if not isinstance(entry, dict):
            raise ValueError(f"backup_watch[{index}] must be a mapping")
        try:
            job_id = str(UUID(str(entry.get("job_id", ""))))
        except (ValueError, TypeError, AttributeError):
            raise ValueError(f"backup_watch[{index}].job_id must be a UUID") from None
        token = entry.get("token")
        if not isinstance(token, str) or not token.strip():
            raise ValueError(f"backup_watch[{index}].token is required")
        kind = entry.get("kind")
        if kind not in _BACKUP_WATCH_KINDS:
            raise ValueError(f"backup_watch[{index}].kind is not supported")
        item = {
            "job_id": job_id,
            "token": token.strip(),
            "kind": kind,
            "expected": _backup_expected_seconds(entry.get("expected", _DEFAULT_BACKUP_EXPECTED)),
        }
        if kind == "restic":
            repository = entry.get("repository")
            password_file = entry.get("password_file")
            if not isinstance(repository, str) or not repository.strip():
                raise ValueError(f"backup_watch[{index}].repository is required for restic")
            if not isinstance(password_file, str) or not (
                    Path(password_file).is_absolute() or PureWindowsPath(password_file).is_absolute()):
                raise ValueError(f"backup_watch[{index}].password_file must be an absolute path")
            item.update(repository=repository.strip(), password_file=password_file)
        normalized.append(item)
    return normalized


@dataclass(frozen=True)
class RustdeskSettings:
    """agent.yml's ``remote_rustdesk`` section (issue #97)."""

    enabled: bool = False
    #: Whether the agent may download the client itself.
    install: bool = False
    #: A copy of the client to use instead of the release on GitHub.
    client_url: str = ""
    client_sha256: str = ""


@dataclass
class AgentConfig:
    server_url: str
    agent_token: str
    # Reusable enrollment key (issue #99): lets a fleet register against one
    # admin-minted key instead of one approval per host. Sent at register only,
    # and only when set — an empty value keeps today's registration unchanged.
    enroll_key: str = ""
    # Addresses to move to when server_url stops answering (QA-54b), in the
    # order the agent should try them. The dashboard's own list arrives signed
    # at check-in and is appended after these; see vigil_agent.failover.
    fallback_urls: list[str] = field(default_factory=list)
    # server_url as it was loaded. The failover object rewrites server_url on
    # every switch, so without this copy nothing would know what to fail back to.
    primary_url: str = ""
    mode: str = "managed"
    # Permit this machine to be remotely wiped and reinstalled. NOT implied
    # by full_control — see REPROVISION_ACTIONS above.
    allow_reprovision: bool = False
    # Lost-device controls (lock.1a). NOT implied by full_control either:
    # locking this laptop out or wiping it must be this file's decision,
    # never the server's. See DEVICE_LOCK_ACTIONS / DEVICE_WIPE_ACTIONS.
    allow_device_lock: bool = False
    allow_device_wipe: bool = False
    # Hand this machine's disk-encryption recovery keys to the server (esc.1a).
    # Read strictly — only a real `true` in agent.yml sets it, see load_config.
    # Its own flag because wiping a disk and releasing the key that unlocks it
    # are different risks an operator may accept on different hosts.
    allow_recovery_escrow: bool = False
    #: Vigil may set the password of this host's local admin account.
    allow_local_admin: bool = False
    allow_baseline_enforce: bool = False
    # Back up this host's stack volumes to storage the server names, and restore
    # them. See VOLUME_ACTIONS.
    allow_volume_backup: bool = False
    allow_volume_restore: bool = False
    # The same for folders of this machine. See FOLDER_ACTIONS.
    allow_folder_backup: bool = False
    allow_folder_restore: bool = False
    # Let the file actions (write_file, create_directory, delete_path,
    # copy_file, move_file, set_permissions) act on a path inside a directory
    # a non-root user can change — a home directory, /tmp, a group-writable
    # share. Those actions run as root, and whoever can write such a directory
    # decides where the path leads, so it is closed unless this host opts out
    # of that check here. Only a real `true` in this file turns it on; nothing
    # the server sends can. Symlinked paths stay refused whatever this says.
    file_actions_allow_user_dirs: bool = False
    # Live sessions (QA-57). Off unless *this file* says otherwise; the server
    # can ask for a session but can never make one possible. Monitor mode is
    # monitoring only, and ignores both flags whatever they are set to.
    allow_remote_shell: bool = False
    allow_remote_desktop: bool = False
    # The live Docker channel (dx.1). On by default, unlike the shells: a host
    # with an engine that can be reached gets a live view of it, and only the
    # actions its mode/allowlist already permits can be *done* through it.
    # Anything but an explicit ``false`` in this file leaves it on.
    allow_live_docker: bool = True
    # Log shipping (logs.2). On by default, like the live Docker view: the
    # server's rules decide which lines and how many; this is only the local
    # kill switch. Reading the Windows Security event log is a separate, higher
    # risk and read strictly — only a real `true` here arms it (see load_config).
    log_ship: bool = True
    allow_security_log: bool = False
    remote_shell_user: str = "root"
    # Only 127.0.0.1 is ever dialled; this says which port to knock on there.
    remote_desktop_port: int = 3389
    # Attended remote control with RustDesk (issue #97). Off unless this file
    # turns it on; see RustdeskSettings.
    rustdesk: RustdeskSettings = field(default_factory=RustdeskSettings)
    # Polls devices of this site that cannot run an agent (S9). Only a real
    # `true` in this file turns it on; the dashboard assigns checks, never this.
    poller: bool = False
    checkin_interval: int = 60
    # Seconds between Docker Hub image-update checks. The check uses
    # unmetered HEAD requests, but the floor keeps misconfigured agents
    # from hammering the registry's auth endpoint.
    docker_check_interval: int = 21600
    # Seconds between installed-software collections. Collection is offline
    # (package databases as they stand), but the floor keeps a mistyped value
    # from turning a 6 h job into per-check-in work.
    software_interval: int = 21600
    # Seconds between disk health readings (issue #102).
    storage_health_interval: int = 3600
    # Native backup tools whose last run is reported to their job heartbeat.
    backup_watch: list[dict] = field(default_factory=list)
    data_dir: Path = field(default_factory=lambda: Path("/var/lib/vigil-agent"))
    allowlist: set[str] = field(default_factory=set)
    scripts_dir: Path = field(default_factory=lambda: _default_scripts_dir())
    # Inline-script allowlist: each entry approves one exact inline body by its
    # sha256: digest. There is deliberately no wildcard — a body that is not
    # byte-identical to an approved one is refused, so every edit needs a
    # fresh approval.
    allowed_script_hashes: set[str] = field(default_factory=set)
    # Free-form tags advertised to the server at every checkin. Server-side
    # tags take precedence: this list is used to seed/augment, never to
    # overwrite tags an operator has set in the console.
    tags: list[str] = field(default_factory=list)
    # The server's Ed25519 public key, written into agent.yml by the installer
    # (SEC-3). When set it is the only key the agent accepts: no
    # trust-on-first-use, and a pin file in data_dir (which a monitor-mode
    # service account owns) cannot override it.
    server_public_key: str = ""
    # Process names sampled at every scrape whether or not they rank in the
    # top ten. Without this a quiet process is invisible: the collector only
    # ships the busiest processes, so a chart of one named service would be
    # full of holes exactly when the service is behaving.
    process_watch: list[str] = field(default_factory=list)
    # GPU telemetry beyond the core four (utilisation, memory, temperature,
    # power). Off by default: the wide set is roughly three times the points
    # per GPU per scrape, which is a real cost on a multi-GPU host.
    gpu_extended: bool = False
    config_path: Path | None = None

    def __post_init__(self):
        if self.mode not in _VALID_MODES:
            raise ValueError(f"Invalid mode '{self.mode}', must be one of: {_VALID_MODES}")
        if self.checkin_interval < 10:
            raise ValueError("checkin_interval must be at least 10 seconds")
        if self.docker_check_interval < 300:
            raise ValueError("docker_check_interval must be at least 300 seconds")
        if self.software_interval < 900:
            raise ValueError("software_interval must be at least 900 seconds")
        if not 300 <= self.storage_health_interval <= 86400:
            raise ValueError("storage_health_interval must be between 300 and 86400 seconds")
        # Unknown allowlist entries are dropped with a warning, not fatal:
        # an agent.yml written for a newer agent (or with a typo) must never
        # crash-loop the agent and take monitoring down with it. The dropped
        # action simply stays un-allowlisted — tasks naming it are rejected
        # with a clear reason, and it starts working after the agent updates.
        unknown = self.allowlist - _ALL_ACTIONS
        # Separate "not a real action" from "real, but deliberately not
        # allowlistable". Both are ignored, but only one is a typo, and
        # telling an operator to look for a typo in `run_command` sends them
        # hunting for something that is not there.
        not_allowlistable = unknown & _NEVER_ALLOWLISTABLE
        unknown -= not_allowlistable
        # Drop both, always. Splitting the warning must not split the
        # enforcement: leaving run_command in the allowlist would let a
        # managed-mode agent accept arbitrary command execution, which is the
        # single thing this exclusion exists to prevent.
        self.allowlist = self.allowlist - not_allowlistable - unknown
        if not_allowlistable:
            logger.warning(
                "Ignoring allowlist entries that cannot be allowlisted: %s. "
                "These are real actions, deliberately excluded because they "
                "grant too much: run_command executes arbitrary commands and "
                "needs mode: full_control; the destructive reprovision "
                "actions need allow_reprovision: true; the lost-device "
                "actions need allow_device_lock: true or "
                "allow_device_wipe: true; recovery_keys_collect needs "
                "allow_recovery_escrow: true; volume_backup and volume_restore "
                "need allow_volume_backup: true or allow_volume_restore: true; "
                "folder_backup and folder_restore need allow_folder_backup: true "
                "or allow_folder_restore: true.",
                sorted(not_allowlistable))
        if unknown:
            logger.warning(
                "Ignoring unknown allowlist actions (typo, or this agent "
                "binary is older than the config): %s", sorted(unknown),
            )
        # Normalize tags: strip whitespace, drop blanks, dedupe, lowercase.
        cleaned: list[str] = []
        seen: set[str] = set()
        for tag in self.tags or []:
            if not isinstance(tag, str):
                continue
            t = tag.strip().lower()
            if not t or t in seen:
                continue
            if len(t) > 40:
                raise ValueError(f"tag {tag!r} too long (max 40 chars)")
            seen.add(t)
            cleaned.append(t)
        self.tags = cleaned
        # Same normalisation as tags, minus the lowercasing: process names are
        # case-sensitive on every platform the agent runs on.
        watched: list[str] = []
        seen_procs: set[str] = set()
        for name in self.process_watch or []:
            if not isinstance(name, str):
                continue
            n = name.strip()
            if not n or n in seen_procs:
                continue
            if len(n) > 120:
                raise ValueError(f"process_watch entry {name!r} too long (max 120 chars)")
            seen_procs.add(n)
            watched.append(n)
        self.process_watch = watched
        if not (1 <= int(self.remote_desktop_port) <= 65535):
            raise ValueError("remote_desktop_port must be between 1 and 65535")
        if not _REMOTE_USER_RE.fullmatch(self.remote_shell_user or ""):
            raise ValueError(
                f"remote_shell_user {self.remote_shell_user!r} is not a valid account name")
        self.backup_watch = validate_backup_watch(self.backup_watch)

    @property
    def remote_shell_allowed(self) -> bool:
        """Web shells and container shells, as this host configured them. A
        monitor-mode agent executes nothing at all, sessions included."""
        return self.allow_remote_shell and self.mode != "monitor"

    @property
    def remote_desktop_allowed(self) -> bool:
        return self.allow_remote_desktop and self.mode != "monitor"

    @property
    def rustdesk_allowed(self) -> bool:
        return self.rustdesk.enabled and self.mode != "monitor"

    @property
    def live_docker_allowed(self) -> bool:
        """Whether this host serves a live Docker session at all — reads
        included. A monitor-mode agent still answers those, so this is the
        config flag alone."""
        return bool(self.allow_live_docker)

    @property
    def live_docker_mutations(self) -> bool:
        """Whether a live Docker session may mutate anything here: monitoring
        only keeps the reads open and the writes closed."""
        return self.allow_live_docker and self.mode != "monitor"

    def task_allowed(self, action: str) -> bool:
        if action in REPROVISION_ACTIONS:
            # Checked before mode so no later branch can grant it: not
            # full_control, not the allowlist — this flag and nothing else.
            # Monitor mode still executes nothing at all.
            return self.allow_reprovision and self.mode != "monitor"
        if action in DEVICE_LOCK_ACTIONS:
            # Same rule as reprovision: only the host owner's flag, and
            # device_unlock shares it because it undoes what that flag
            # armed. Monitor mode still executes nothing at all.
            return self.allow_device_lock and self.mode != "monitor"
        if action in DEVICE_WIPE_ACTIONS:
            return self.allow_device_wipe and self.mode != "monitor"
        if action in RECOVERY_ACTIONS:
            # Same carve-out for recovery-key escrow (esc.1a): the local flag
            # is the only thing that grants it, so full_control mode cannot be
            # turned into a key exfiltration by a server that stopped being
            # trusted.
            return self.allow_recovery_escrow and self.mode != "monitor"
        if action in LOCAL_ADMIN_ACTIONS:
            return self.allow_local_admin and self.mode != "monitor"
        if action in BASELINE_ACTIONS:
            return self.allow_baseline_enforce and self.mode != "monitor"
        if action in BACKUP_ACTIONS:
            return getattr(self, BACKUP_ACTIONS[action]) and self.mode != "monitor"
        if self.mode == "monitor":
            return False
        if self.mode == "full_control":
            return True
        return action in self.allowlist


def _warn_permissions(path: Path) -> None:
    """Warn if the config file is readable by group/others (token exposure risk)."""
    if os.name != "posix":
        # Windows has no POSIX mode bits. Python synthesises st_mode there, so
        # this check fired on every start regardless of the real ACL — and told
        # the operator to run `chmod 600 C:\ProgramData\Vigil\agent.yml`,
        # which is not a command they have. install.ps1 restricts the file with
        # icacls instead; a real ACL check here would need pywin32 and is not
        # worth a hard dependency for a warning.
        return
    try:
        st = path.stat()
        if st.st_mode & (stat.S_IRGRP | stat.S_IROTH):
            logger.warning(
                "Config file %s is readable by group/others. "
                "Run: chmod 600 %s",
                path,
                path,
            )
    except OSError:
        pass


#: What turns the live Docker view off in agent.yml. Everything else — an
#: absent key, a stray word, ``true`` — leaves it on (dx.1).
LIVE_DOCKER_OFF = frozenset({"false", "no", "off", "0", "n"})


def _rustdesk_settings(value) -> RustdeskSettings:
    """agent.yml's ``remote_rustdesk``. Only a real ``true`` turns either switch on."""
    raw = value if isinstance(value, dict) else {}
    url = str(raw.get("client_url") or "").strip()
    digest = str(raw.get("client_sha256") or "").strip().lower()
    if url and not (url.startswith("https://") and re.fullmatch(r"[0-9a-f]{64}", digest)):
        raise ValueError("remote_rustdesk.client_url must be an https address and needs the "
                         "file's SHA-256 in remote_rustdesk.client_sha256")
    return RustdeskSettings(enabled=raw.get("enabled") is True,
                            install=raw.get("install") is True,
                            client_url=url, client_sha256=digest)


def _live_docker_on(value) -> bool:
    """Whether agent.yml's ``allow_live_docker`` asks for the live view.

    The YAML scalars that mean no (``no``, ``off``, ``n``) are already False by
    the time PyYAML hands them over, so both shapes are checked."""
    if value is None or value is False:
        return False
    if isinstance(value, str) and value.strip().lower() in LIVE_DOCKER_OFF:
        return False
    if isinstance(value, (int, float)) and not isinstance(value, bool):
        return value != 0
    return True


def _fallback_urls(value, server_url: str) -> list[str]:
    """Validate ``fallback_urls`` from agent.yml.

    An address the agent would send its token to is a security-relevant line in
    a file, so a typo is a hard error at startup rather than a silent no-op:
    same-scheme only (http fallbacks belong to an http deployment), at most 10
    entries, and an entry naming the primary is dropped as the no-op it is.
    """
    if value is None:
        return []
    if not isinstance(value, list):
        raise ValueError("fallback_urls must be a list of URLs")
    if len(value) > 10:
        raise ValueError("fallback_urls accepts at most 10 addresses")
    insecure = server_url.startswith("http://")
    out: list[str] = []
    for entry in value:
        url = str(entry).strip().rstrip("/")
        if url.startswith("https://") or (insecure and url.startswith("http://")):
            pass
        elif url.startswith("http://"):
            raise ValueError(
                f"fallback {url!r} is plain http but server_url is https — "
                f"an agent sends its token to every address it tries")
        else:
            raise ValueError(f"fallback {url!r} must start with https://")
        if url != server_url and url not in out:
            out.append(url)
    return out


def _find_config(path: Path | None) -> Path:
    if path is None:
        env_path = os.environ.get("VIGIL_CONFIG_PATH", "").strip()
        if env_path:
            path = Path(env_path)
            if not path.exists():
                raise FileNotFoundError(
                    f"VIGIL_CONFIG_PATH points at {env_path}, which does not exist"
                )
    if path is None:
        for candidate in _default_config_paths():
            if candidate.exists():
                path = candidate
                break
    if path is None or not path.exists():
        raise FileNotFoundError(
            f"No config file found. Tried: VIGIL_CONFIG_PATH, "
            f"{[str(p) for p in _default_config_paths()]}"
        )
    return path


def _strict_switch(raw: dict, key: str, what: str) -> bool:
    """True only for an unquoted `true`. Anything that is not a boolean stays off
    and says so in the log."""
    value = raw.get(key, False)
    if not isinstance(value, bool):
        logger.warning("%s must be true or false (unquoted); got %r — %s stays off",
                       key, value, what)
    return value is True


def _boolean_or_off(raw: dict, key: str) -> bool:
    if key in raw and not isinstance(raw[key], bool):
        logger.warning("Ignoring %s=%r: this must be the boolean true or false", key, raw[key])
    return raw.get(key) is True


def _server_key(raw: dict) -> str:
    server_public_key = str(raw.get("server_public_key") or "").strip()
    if server_public_key:
        import base64
        import binascii
        try:
            if len(base64.b64decode(server_public_key, validate=True)) != 32:
                raise ValueError
        except (ValueError, binascii.Error):
            raise ValueError("server_public_key in config is not a base64 Ed25519 public key") from None
    return server_public_key


def _approved_script_hashes(raw: dict) -> set[str]:
    raw_hashes = raw.get("allowed_script_hashes") or []
    if not isinstance(raw_hashes, list):
        raise ValueError("allowed_script_hashes must be a list of sha256:<hex> strings")
    # Approvals are exact digests; a malformed entry is dropped, never a
    # wildcard, and the operator is told what was ignored so the approval
    # they typed in doesn't silently not exist.
    allowed_script_hashes: set[str] = set()
    for entry in raw_hashes:
        h = str(entry).strip().lower()
        if re.match(r"^sha256:[0-9a-f]{64}$", h):
            allowed_script_hashes.add(h)
        else:
            logger.warning("Ignoring invalid allowed_script_hashes entry: %r", entry)
    return allowed_script_hashes


def _save_with_token(path: Path, raw: dict) -> None:
    """Write the config back with the token this agent made for itself."""
    # 0600 before anything is written into it. This file holds the bearer
    # credential that authenticates this machine to the server, and the
    # write-back used to inherit the umask — 0644 under the default, so a
    # fresh install left a world-readable token on every monitored box and
    # only logged a warning about it. The pinned server key and the nonce
    # store next to it were both already chmod'd; this one was missed.
    #
    # os.open with the mode set at creation, rather than open() then
    # chmod(), so there is no window where the file exists with the token
    # in it and the wrong permissions on it.
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w") as f:
        yaml.safe_dump(raw, f, default_flow_style=False)
    # An existing file keeps its old mode through O_CREAT, so tighten it
    # too — an install upgraded from a version that wrote 0644 should not
    # stay 0644 forever.
    try:
        os.chmod(path, 0o600)
    except OSError:
        logger.warning("Could not set 0600 on %s — check it by hand", path)
    logger.info("Saved generated token to %s (mode 0600)", path)  # nosemgrep: python-logger-credential-disclosure -- logs the path only


def load_config(path: Path | None = None) -> AgentConfig:
    """Load and validate agent configuration from YAML.

    Resolution order: explicit ``-c`` path, then the ``VIGIL_CONFIG_PATH``
    environment variable (what the Dockerfile and config.example.yml
    document), then DEFAULT_CONFIG_PATHS.
    """
    path = _find_config(path)
    _warn_permissions(path)

    # utf-8-sig, not utf-8: it strips a UTF-8 BOM if present and behaves
    # identically when absent. PowerShell 5.1's `Set-Content -Encoding UTF8`
    # writes one, and so does Notepad — which is what a Windows admin edits
    # this file with. With a BOM the first key parses as "\ufeffserver_url"
    # and the agent dies with "server_url is required" while the operator is
    # looking straight at a config that has it.
    with open(path, encoding="utf-8-sig") as f:
        raw = yaml.safe_load(f) or {}

    server_url = raw.get("server_url", "").rstrip("/")
    if not server_url:
        raise ValueError("server_url is required in config")

    fallback_urls = _fallback_urls(raw.get("fallback_urls"), server_url)

    agent_token = raw.get("agent_token", "").strip()
    token_generated = False
    if not agent_token:
        agent_token = secrets.token_urlsafe(32)
        token_generated = True
        logger.info("Generated new agent token")

    # Optional, unlike agent_token: a host installed without one registers as
    # it always has — through the pending queue.
    enroll_key = str(raw.get("enroll_key") or "").strip()

    mode = raw.get("mode", "managed")
    # What may be done on this machine. Only an unquoted `true` allows it: a
    # templated `allow_device_wipe: "false"` is a string, and a truthy string must
    # not wipe this host or open a shell on it. Anything else stays off, with a
    # line in the log where that is easy to miss, rather than keeping the agent
    # from starting after an upgrade.
    allow_reprovision = _strict_switch(raw, "allow_reprovision", "reprovisioning")
    allow_device_lock = _strict_switch(raw, "allow_device_lock", "lost-device lock")
    allow_device_wipe = _strict_switch(raw, "allow_device_wipe", "remote wipe")
    allow_recovery_escrow = raw.get("allow_recovery_escrow") is True
    allow_local_admin = raw.get("allow_local_admin") is True
    allow_baseline_enforce = raw.get("allow_baseline_enforce") is True
    allow_volume_backup = raw.get("allow_volume_backup") is True
    allow_volume_restore = raw.get("allow_volume_restore") is True
    allow_folder_backup = raw.get("allow_folder_backup") is True
    allow_folder_restore = raw.get("allow_folder_restore") is True
    allow_user_dirs = _boolean_or_off(raw, "file_actions_allow_user_dirs")
    allow_remote_shell = raw.get("allow_remote_shell") is True
    allow_remote_desktop = raw.get("allow_remote_desktop") is True
    # Inverted on purpose (dx.1): the live Docker view is what an operator
    # expects to see on a host with containers, so only an explicit refusal in
    # this file turns it off — false, "no", 0 and None included. Anything else
    # stays on; refusing a read-only view is never the safe direction.
    allow_live_docker = _live_docker_on(raw.get("allow_live_docker", True))
    # Log shipping is a kill switch, so it is inverted like the live view.
    log_ship = _live_docker_on(raw.get("log_ship", True))
    allow_security_log = _boolean_or_off(raw, "allow_security_log")
    rustdesk = _rustdesk_settings(raw.get("remote_rustdesk"))
    poller = raw.get("poller") is True
    remote_shell_user = str(raw.get("remote_shell_user") or "root")
    # RDP listens on 3389 (Windows, and xrdp on Linux); a Mac's Screen Sharing
    # is VNC on 5900.
    default_desktop_port = 5900 if sys.platform == "darwin" else 3389
    remote_desktop_port = int(raw.get("remote_desktop_port", default_desktop_port))
    allowlist_raw = raw.get("allowlist", [])
    allowlist = set(allowlist_raw) if isinstance(allowlist_raw, list) else set()

    data_dir = Path(raw.get("data_dir", "/var/lib/vigil-agent"))

    server_public_key = _server_key(raw)

    raw_tags = raw.get("tags") or []
    if not isinstance(raw_tags, list):
        raise ValueError("tags must be a list of strings")

    raw_watch = raw.get("process_watch") or []
    if not isinstance(raw_watch, list):
        raise ValueError("process_watch must be a list of process names")

    config = AgentConfig(
        server_url=server_url,
        fallback_urls=fallback_urls,
        primary_url=server_url,
        agent_token=agent_token,
        enroll_key=enroll_key,
        mode=mode,
        allow_reprovision=allow_reprovision,
        allow_device_lock=allow_device_lock,
        allow_device_wipe=allow_device_wipe,
        allow_recovery_escrow=allow_recovery_escrow,
        allow_local_admin=allow_local_admin,
        allow_baseline_enforce=allow_baseline_enforce,
        allow_volume_backup=allow_volume_backup,
        allow_volume_restore=allow_volume_restore,
        allow_folder_backup=allow_folder_backup,
        allow_folder_restore=allow_folder_restore,
        file_actions_allow_user_dirs=allow_user_dirs,
        allow_remote_shell=allow_remote_shell,
        allow_remote_desktop=allow_remote_desktop,
        allow_live_docker=allow_live_docker,
        log_ship=log_ship,
        allow_security_log=allow_security_log,
        rustdesk=rustdesk,
        poller=poller,
        remote_shell_user=remote_shell_user,
        remote_desktop_port=remote_desktop_port,
        checkin_interval=int(raw.get("checkin_interval", 60)),
        docker_check_interval=int(raw.get("docker_check_interval", 21600)),
        software_interval=int(raw.get("software_interval", 21600)),
        storage_health_interval=int(raw.get("storage_health_interval", 3600)),
        backup_watch=raw.get("backup_watch"),
        data_dir=data_dir,
        allowlist=allowlist,
        scripts_dir=Path(raw["scripts_dir"]) if raw.get("scripts_dir")
        else _default_scripts_dir(),
        allowed_script_hashes=_approved_script_hashes(raw),
        tags=raw_tags,
        server_public_key=server_public_key,
        process_watch=raw_watch,
        gpu_extended=bool(raw.get("gpu_extended", False)),
        config_path=path,
    )

    if token_generated:
        raw["agent_token"] = agent_token
        _save_with_token(path, raw)

    return config
