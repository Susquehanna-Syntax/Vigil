"""Task execution engine with allowlist enforcement and input validation.

Security invariants:
 - monitor-mode agents never execute anything
 - managed-mode agents only execute actions present in their local allowlist
 - full_control agents execute any known action (not arbitrary shell commands)
 - all subprocess calls use list arguments (never shell=True)
 - all user-supplied parameters are validated against strict patterns before use
 - execute_script resolves paths and ensures they stay within scripts_dir
 - run_command is restricted to full_control mode only (defense-in-depth)
 - file operations protect sensitive system files and pseudo-filesystems
"""

from __future__ import annotations

import hashlib  # noqa: F401 - tests patch executor.hashlib
import json  # noqa: F401 - tests patch executor.json
import logging
import os  # tests patch executor.os (platform branch, uname, chmod)
import re
import shlex  # noqa: F401 - tests patch executor.shlex
import shutil
import stat
import subprocess  # tests patch executor.subprocess.run / .Popen
import sys  # noqa: F401 - tests patch executor.sys (platform, argv, frozen)
import tempfile  # noqa: F401 - tests patch executor.tempfile
import threading  # noqa: F401 - tests patch executor.threading
import time  # noqa: F401 - tests patch executor.time
from pathlib import Path

# Kept as executor attributes: tests patch these module objects and the moved
# handlers reach them through `ex.<name>`, so they must stay reachable here.
from . import (
    collector,  # noqa: F401 — tests patch executor.collector
    firewall,  # noqa: F401 - tests patch executor.firewall.detect
    scripthash,  # noqa: F401 - tests patch executor.scripthash.script_hash
    software,  # noqa: F401 - tests patch executor.software.collect_now
)
from .config import AgentConfig
from .deferral import RebootDeferral  # noqa: F401 - tests patch executor.RebootDeferral
from .pkg_manager import detect as detect_pkg_manager  # noqa: F401 - tests patch executor.detect_pkg_manager
from .procenv import clean_env

logger = logging.getLogger("vigil.executor")

# ── Validation patterns ─────────────────────────────────────────────────────
# No shell metacharacters in any of these.

_SAFE_NAME = re.compile(r"^[a-zA-Z0-9][a-zA-Z0-9@._:-]{0,254}$")
_SAFE_SCRIPT_NAME = re.compile(r"^[a-zA-Z0-9][a-zA-Z0-9._-]{0,127}$")
_SAFE_USERNAME = re.compile(r"^[a-z_][a-z0-9_-]{0,31}$")
_SAFE_GROUP = re.compile(r"^[a-z_][a-z0-9_-]{0,31}$")
_SAFE_HOSTNAME = re.compile(
    r"^[a-zA-Z0-9]([a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?"
    r"(\.[a-zA-Z0-9]([a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?)*$"
)
_SAFE_IMAGE = re.compile(r"^[a-zA-Z0-9][a-zA-Z0-9._/:@-]{0,254}$")
_SAFE_CRON_SCHEDULE = re.compile(r"^[@a-zA-Z0-9*/, -]{1,64}$")
_OCTAL_MODE = re.compile(r"^0?[0-7]{3,4}$")

_EXEC_TIMEOUT = 120  # seconds

# ── File-operation safeguards ────────────────────────────────────────────────

_SENSITIVE_WRITE_PATHS = frozenset({
    "/etc/shadow", "/etc/gshadow", "/etc/sudoers", "/etc/master.passwd",
})

_UNDELETABLE_PATHS = frozenset({
    "/", "/etc", "/usr", "/var", "/bin", "/sbin",
    "/lib", "/lib64", "/boot", "/proc", "/sys", "/dev",
    "/home", "/root",
})

_BLOCKED_PREFIXES = ("/proc/", "/sys/", "/dev/")


# ── Helpers ──────────────────────────────────────────────────────────────────


def _validate_name(value: str, label: str) -> str:
    """Validate a service/container name against the safe pattern."""
    if not _SAFE_NAME.match(value):
        raise ValueError(f"Invalid {label}: {value!r}")
    return value


# ── File and directory mutation helpers ─────────────────────────────────────

#: Directory the parent-ownership walk starts at. Tests point it at their own
#: temporary tree; in production it is "/".
_PARENT_CHECK_FROM = "/"


def _validate_path(path_str: str, label: str = "path") -> Path:
    """Resolve and validate a filesystem path. Rejects pseudo-filesystems."""
    # A blank or whitespace-only parameter resolves to its base directory
    # rather than a file in it — for scripts_dir that is the whole directory.
    if not path_str or not path_str.strip():
        raise ValueError(f"{label} is required")
    path = Path(path_str).resolve()
    path_s = str(path)
    for prefix in _BLOCKED_PREFIXES:
        if path_s.startswith(prefix):
            raise ValueError(f"{label} in blocked pseudo-filesystem: {path_s}")
    return path


def _is_under(path_s: str, base: Path) -> bool:
    """True when path_s is *base* itself or something inside it. The caller
    resolves both sides, so a symlinked or relative parameter matches like the
    file it names does."""
    # base.resolve() on a missing directory stops at the nearest existing
    # ancestor and returns that prefix unchanged, so the comparison below is
    # still against the full base path.
    # normcase: Windows paths compare case-insensitively.
    path_s = os.path.normcase(path_s)
    base_s = os.path.normcase(str(base.resolve()))
    return path_s == base_s or path_s.startswith(base_s + os.sep)


def _protected_agent_target(path: Path, config: AgentConfig) -> str | None:
    """Name the agent-owned location *path* sits on, or None.

    agent.yml holds mode, server_public_key and the action allowlist, and a
    script in scripts_dir runs once its hash is approved, so a file action
    landing on either one picks what later tasks may do. Like data_dir, both
    are written by an operator on the host and not by the server.
    """
    resolved = str(path.resolve())
    if _is_under(resolved, config.scripts_dir):
        return "scripts directory"
    config_path = config.config_path
    if config_path is not None and (
            os.path.normcase(resolved) == os.path.normcase(str(Path(config_path).resolve()))):
        return "configuration file"
    return None


def _trusted_uids() -> set[int]:
    # root, plus the agent's own user (equal to root in production).
    return {0, os.geteuid()} if hasattr(os, "geteuid") else {0}


def _changeable_parent(path: str, from_dir: str | None = None) -> str | None:
    """The first existing directory above *path*, at or below
    _PARENT_CHECK_FROM, that is not owned by a trusted uid or is
    group/other-writable. None when every one is safe.

    Deliberately modelled on composecheck.unsafe_dir but not imported from it:
    that one is fixed to uid 0 and walks a normalised path, while an agent may
    run as a non-root service user whose own directories are its own.
    """
    start = _PARENT_CHECK_FROM if from_dir is None else from_dir
    lexical = os.path.normpath(os.path.abspath(path))
    if not lexical.startswith(os.path.normpath(start) + "/"):
        # The path is outside the configured start; the real filesystem's
        # ancestors are the ones that decide, so walk from "/".
        start = "/"
    current = os.path.normpath(start)
    for part in lexical[len(current):].strip("/").split("/")[:-1]:
        current = os.path.join(current, part)
        try:
            st = os.lstat(current)
        except OSError:
            break                                        # root creates it later
        if st.st_uid not in _trusted_uids() or st.st_mode & 0o022:
            return current
    return None


def _follow_root_links(lexical: str) -> str | None:
    """*lexical* with the symbolic links above its last part followed, or None
    if one of them could have been made by someone other than root.

    Systems ship such links themselves: /etc on macOS, /lib on Linux. A link
    root owns, in directories only root can change, leads where root meant it to.
    """
    current_path = lexical
    for _ in range(40):                                  # the kernel's own limit
        parts = current_path.strip("/").split("/")
        current, safe = "/", _root_only("/")
        for i, part in enumerate(parts[:-1]):
            step = os.path.join(current, part)
            try:
                st = os.lstat(step)
            except OSError:
                return current_path                      # nothing below it exists
            if stat.S_ISLNK(st.st_mode):
                if not safe or st.st_uid != 0:
                    return None
                current_path = os.path.normpath(
                    os.path.join(current, os.readlink(step), *parts[i + 1:]))
                break
            current, safe = step, safe and _root_only(step)
        else:
            return current_path
    return None


def _root_only(directory: str) -> bool:
    st = os.lstat(directory)
    return st.st_uid == 0 and not st.st_mode & 0o022


def _validate_mutation_path(path_str: str, label: str = "path",
                            allow_user_dirs: bool = False) -> Path:
    """For actions that change the filesystem as root.

    ``_validate_path`` resolves first and checks the resolved result, which is
    too late for an operation that then acts on that result: whoever can write
    a directory above the target decides where the path leads by the time the
    operation runs, and root follows it. So this one keeps the path as written
    — absolute and normalised, not resolved — refuses anything that resolves
    elsewhere, and refuses anything inside a directory a non-root user could
    change. ``allow_user_dirs`` drops only the second of those two rules. Links
    only root could have made are followed first (``_follow_root_links``).
    """
    if not path_str or not str(path_str).strip():
        raise ValueError(f"{label} is required")
    lexical = os.path.normpath(os.path.abspath(str(path_str)))
    if os.name == "posix":
        lexical = _follow_root_links(lexical) or lexical
    for prefix in _BLOCKED_PREFIXES:
        if lexical.startswith(prefix):
            raise ValueError(f"{label} in blocked pseudo-filesystem: {lexical}")
    # normcase: Windows paths are the same path in any case.
    if os.path.normcase(os.path.realpath(lexical)) != os.path.normcase(lexical):
        raise ValueError(f"{label} goes through a symbolic link: {lexical}")
    if os.name == "posix" and not allow_user_dirs:
        d = _changeable_parent(lexical)
        if d is not None:
            raise ValueError(f"{label} is inside {d}, which a non-root user can change")
    return Path(lexical)


def _open_nofollow(path: Path | str, flags: int, mode: int = 0o600) -> int:
    """Open with O_NOFOLLOW, so a final component that is a symbolic link is
    refused by the open itself instead of being written through."""
    extra = getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_CLOEXEC", 0)
    return os.open(str(path), flags | extra, mode)


def _set_mode_owner(path: Path | str, mode_str: str = "", owner: str = "",
                    group: str = "") -> None:
    """chmod/chown through a descriptor opened with O_NOFOLLOW, so a symbolic
    link at the end of the path is refused by the open, not followed."""
    if owner and not _SAFE_USERNAME.match(owner):
        raise ValueError(f"Invalid owner: {owner!r}")
    if group and not _SAFE_GROUP.match(group):
        raise ValueError(f"Invalid group: {group!r}")
    if os.name != "posix":
        # No O_NOFOLLOW/fchown here (the Windows agent): keep the path-based
        # calls this action has always made.
        if mode_str:
            os.chmod(path, _parse_octal_mode(str(mode_str)))
        if owner or group:
            _chown(Path(path), owner, group)
        return
    import grp
    import pwd

    # O_NONBLOCK: opening a named pipe would otherwise wait for a writer.
    flags = os.O_RDONLY | os.O_NONBLOCK
    if os.path.isdir(path):
        # O_DIRECTORY is absent on platforms without it; the check above then
        # relies on O_NOFOLLOW alone.
        flags |= getattr(os, "O_DIRECTORY", 0)
    fd = _open_nofollow(path, flags)
    try:
        if mode_str:
            os.fchmod(fd, _parse_octal_mode(str(mode_str)))
        if owner or group:
            uid, gid = -1, -1
            if owner:
                uid = pwd.getpwnam(owner).pw_uid
            if group:
                gid = grp.getgrnam(group).gr_gid
            os.fchown(fd, uid, gid)
    except KeyError as exc:
        raise ValueError(f"Unknown user or group: {exc}") from None
    finally:
        os.close(fd)


def _validate_write_path(path_str: str, config: AgentConfig | None,
                         strict: bool = False) -> Path:
    """Validate a path for write operations. Rejects sensitive files.

    ``strict`` selects the check a root action needs before it writes; see
    _validate_mutation_path. Only the file actions ask for it. A config of
    None is what the tests pass when they only care about the sensitive-file
    half of the check: their paths are already resolved, so there is no data
    directory to protect.
    """
    allow_user_dirs = bool(getattr(config, "file_actions_allow_user_dirs", False))
    path = (_validate_mutation_path(path_str, "path", allow_user_dirs=allow_user_dirs)
            if strict else _validate_path(path_str, "path"))
    path_s = str(path)
    if path_s in _SENSITIVE_WRITE_PATHS:
        raise ValueError(f"Refusing to write sensitive file: {path_s}")
    # Protect the agent's own data directory
    data_dir_s = "" if config is None else str(config.data_dir.resolve())
    if data_dir_s and _is_under(path_s, config.data_dir):
        raise ValueError(f"Refusing to write inside agent data directory")
    protected = _protected_agent_target(path, config) if config is not None else None
    if protected:
        raise ValueError(f"Refusing to write the agent's own {protected}: {path_s}")
    return path


#: Password hashes and keys, and the copies systems keep of them.
_SENSITIVE_READ_PATHS = _SENSITIVE_WRITE_PATHS | frozenset({
    "/etc/shadow-", "/etc/gshadow-", "/etc/security/opasswd", "/etc/krb5.keytab",
    "/etc/spwd.db", "/var/backups/shadow.bak", "/var/backups/gshadow.bak",
})


def _open_for_read(path_str: str, config: AgentConfig | None):
    """Open a file whose bytes leave this host; return ``(path, file)``.

    What may not leave is checked on the open file too, not only on the name:
    a user who owns the folder can point the name somewhere else between the
    two, or hard-link a file they cannot read. Private keys are refused by
    content, since they can be anywhere.
    """
    path = _validate_path(path_str, "path")
    sensitive = set(_SENSITIVE_READ_PATHS)
    if config is not None:
        if _is_under(str(path), config.data_dir):
            raise ValueError("Refusing to read the agent's own data directory")
        if config.config_path is not None:
            sensitive.add(str(Path(config.config_path).resolve()))
        try:
            sensitive.update(str(f) for f in config.data_dir.iterdir())
        except OSError:
            pass
    if os.path.normcase(str(path)) in {os.path.normcase(s) for s in sensitive}:
        raise ValueError(f"Refusing to read sensitive file: {path}")
    try:
        # Non-blocking: a named pipe would otherwise hold the agent for good.
        fd = os.open(path, os.O_RDONLY | getattr(os, "O_NONBLOCK", 0) | getattr(os, "O_BINARY", 0))
    except OSError as exc:
        raise ValueError(f"cannot read {path}: {exc.strerror}") from None
    fh = os.fdopen(fd, "rb") if stat.S_ISREG(os.fstat(fd).st_mode) else None
    if fh is None:
        os.close(fd)
        raise ValueError(f"not a regular file: {path}")
    try:
        opened = os.fstat(fd)
        for name in sensitive:
            try:
                if os.path.samestat(opened, os.stat(name)):
                    raise ValueError(f"Refusing to read sensitive file: {path}")
            except OSError:
                continue
        if b"PRIVATE KEY-----" in fh.read(64 * 1024):
            raise ValueError(f"Refusing to read a private key: {path}")
        fh.seek(0)
    except BaseException:
        fh.close()
        raise
    return path, fh


def _validate_delete_path(path_str: str, recursive: bool,
                          config: AgentConfig | None = None,
                          strict: bool = False) -> Path:
    """Validate a path for deletion. Rejects critical system paths.

    ``strict`` and a config of None mean the same thing as in
    _validate_write_path.
    """
    allow_user_dirs = bool(getattr(config, "file_actions_allow_user_dirs", False))
    path = (_validate_mutation_path(path_str, "path", allow_user_dirs=allow_user_dirs)
            if strict else _validate_path(path_str, "path"))
    path_s = str(path)
    if path_s in _UNDELETABLE_PATHS:
        raise ValueError(f"Refusing to delete protected path: {path_s}")
    if not path.exists():
        raise ValueError(f"Path does not exist: {path_s}")
    if path.is_dir() and not recursive:
        raise ValueError(
            f"Path is a directory; set recursive to true to delete: {path_s}"
        )
    return path


def _parse_octal_mode(mode_str: str) -> int:
    """Parse a mode string like '0644' into an integer."""
    mode_str = str(mode_str).strip()
    if not _OCTAL_MODE.match(mode_str):
        raise ValueError(f"Invalid file mode: {mode_str!r}")
    return int(mode_str, 8)


def _chown(path: Path, owner: str, group: str) -> None:
    """Change ownership of a path."""
    if owner and not _SAFE_USERNAME.match(owner):
        raise ValueError(f"Invalid owner: {owner!r}")
    if group and not _SAFE_GROUP.match(group):
        raise ValueError(f"Invalid group: {group!r}")
    shutil.chown(path, user=owner or None, group=group or None)


def _run(
    cmd: list[str],
    timeout: int = _EXEC_TIMEOUT,
    extra_env: dict[str, str] | None = None,
) -> str:
    """Run a command and return combined stdout+stderr. Never uses shell."""
    logger.info("Executing: %s", cmd)
    result = subprocess.run(
        cmd,
        capture_output=True,
        text=True,
        timeout=timeout,
        shell=False,
        env=clean_env(extra_env),
    )
    output = (result.stdout + result.stderr).strip()
    if result.returncode != 0:
        raise RuntimeError(f"Command exited {result.returncode}: {output}")
    return output


# ═════════════════════════════════════════════════════════════════════════════
# ACTION HANDLERS
# ═════════════════════════════════════════════════════════════════════════════


class ActionOutput(str):
    """A handler's text plus its declared outputs.

    A str subclass so every existing caller that treats the result as text keeps working;
    the runtime reads ``.data`` to expose ``steps.<id>.result.<field>``.
    """

    data: dict

    def __new__(cls, text: str, data: dict | None = None):
        obj = super().__new__(cls, text)
        obj.data = dict(data or {})
        return obj


# ── Container engine helpers ────────────────────────────────────────────────


def _engine():
    """The container engine every container action talks to (M11) — the first
    answering socket, rootful before rootless. Tests patch this."""
    from . import engine

    client = engine.default_client()
    if client is None:
        raise RuntimeError("No container engine found (Docker or Podman socket)")
    return client


def _compose_cmd() -> list[str]:
    """``docker compose``, or ``podman compose`` on a host with no docker CLI."""
    import shutil

    return ["docker", "compose"] if shutil.which("docker") or not shutil.which("podman") \
        else ["podman", "compose"]


def _compose_env() -> dict[str, str]:
    """Point compose at the engine the client uses, whichever socket that is."""
    return {"DOCKER_HOST": f"unix://{_engine().socket_path}"}


def _container_running(name: str) -> bool:
    try:
        state = (_engine().get(f"/containers/{name}/json") or {}).get("State") or {}
    except Exception:  # noqa: BLE001 — unknown is "not running"
        return False
    return bool(state.get("Running"))


# Handlers split into modules (re-exported so executor.<name> keeps working).
from .actions.baselines import _baseline_check  # noqa: E402,F401
from .actions.baseline_apply import _baseline_apply  # noqa: E402,F401
from .actions.accounts import (  # noqa: E402,F401
    _add_user_to_group,
    _create_cron_job,
    _create_user,
    _delete_cron_job,
    _delete_user,
    _set_user_disabled,
)
from .actions.alerts import (  # noqa: E402,F401
    MESSAGE_CAP as _ALERT_MESSAGE_CAP,
)
from .actions.alerts import (  # noqa: E402,F401
    SEVERITIES as _ALERT_SEVERITIES,
)
from .actions.alerts import (
    _raise_alert,
    _resolve_alert,
    _send_notification,
)
from .actions.apps import (
    _app_ensure,
    _app_install,
    _app_install_custom,
    _app_inventory,
    _app_pin,
    _app_uninstall,
    _app_upgrade,
)
from .actions.containers import (  # noqa: E402,F401
    _COMPOSE_PROJECT_LABEL,
    ROLLBACK_OVERRIDE,
    _check_docker_updates,
    _clear_docker_logs,
    _container_image_id,
    _container_rollback,
    _container_update,
    _docker_compose_down,
    _docker_compose_up,
    _docker_inspect,
    _image_id,
    _pull,
    _pull_image,
    _recreate_body,
    _recreate_container,
    _registry_auth,
    _remove_container,
    _restart_container,
    _stack_compose_args,
    _stack_restart,
    _stack_update,
    _start_container,
    _stop_container,
    _update_container,
    registry_of,
)
from .actions.docker_resources import (  # noqa: E402,F401
    _build_cache_prune,
    _docker_disk_usage,
    _image_prune,
    _image_remove,
    _network_prune,
    _network_remove,
    _volume_prune,
    _volume_remove,
)
from .actions.escrow import recovery_keys_collect  # noqa: E402,F401
from .actions.localadmin import _local_admin_rotate  # noqa: E402,F401
from .actions.sshkeys import _ssh_keys_apply  # noqa: E402,F401
from .actions.folders import _folder_backup, _folder_restore  # noqa: E402,F401
from .actions.volumes import _volume_backup, _volume_restore  # noqa: E402,F401
from .actions.edge import _edge_apply  # noqa: E402,F401
from .actions.filetransfer import _fetch_file, _upload_file  # noqa: E402,F401
from .actions.files import (  # noqa: E402,F401
    _copy_file,
    _create_directory,
    _delete_path,
    _move_file,
    _set_permissions,
    _write_file,
)
from .actions.firewall_rules import (  # noqa: E402,F401
    _add_firewall_rule,
    _disable_firewall,
    _enable_firewall,
    _list_firewall_rules,
    _remove_firewall_rule,
    _set_firewall_policy,
)
from .actions.hunts import (
    _hunt_content,
    _hunt_file,
    _hunt_package,
    _hunt_port,
    _hunt_process,
    _hunt_registry,
    _hunt_service,
)
from .actions.jackil import (  # noqa: E402,F401
    _jackil_note,
    _jackil_resolve,
    _jackil_ticket,
)
from .actions.vigil_steps import HANDLERS as _VIGIL_STEPS  # noqa: E402
from .actions.lockdown import (  # noqa: E402,F401
    _device_lock,
    _device_unlock,
    _device_wipe,
)
from .actions.logs import _container_logs  # noqa: E402,F401
from .actions.macos_updates import (  # noqa: E402,F401
    _macos_update_install,
    _macos_update_scan,
)
from .actions.packages import (  # noqa: E402,F401
    _assert_initramfs_clean,
    _clear_temp_files,
    _install_package,
    _remove_package,
    _run_package_updates,
    _update_package,
)
from .actions.power import (  # noqa: E402,F401
    _hibernate_now,
    _set_display_timeout,
    _set_hibernate,
    _set_lid_action,
    _set_power_plan,
    _set_sleep_timeout,
    _sleep_now,
)
from .actions.selfupdate import (  # noqa: E402,F401
    _looks_like_zip,
    _reprovision_cleanup,
    _reprovision_commit,
    _reprovision_preflight,
    _reprovision_stage,
    _sha256_file,
    _stage_onedir_update,
    _sync_systemd_proxy,
    _update_agent,
)
from .actions.services import (  # noqa: E402,F401
    _check_service,
    _disable_service,
    _enable_service,
    _reload_service,
    _restart_service,
    _service_is_active,
    _service_is_enabled,
    _start_service,
    _stop_service,
    _systemctl_query,
)
from .actions.stacks import _stack_deploy, _stack_read, _stack_remove  # noqa: E402,F401
from .actions.system import (  # noqa: E402,F401
    _execute_inline_script,
    _execute_script,
    _input_env,
    _notify_user,
    _reboot,
    _run_command,
    _sanitize_notify_message,
    _set_hostname,
)
from .actions.tags_scans import (  # noqa: E402,F401
    _TRIVY_RESULT_BULK,
    _TRIVY_SCAN_TIMEOUT,
    _TRIVY_SCOPE_PATTERN,
    _TRIVY_SKIP_DIRS,
    _TRIVY_SUBPROCESS_TIMEOUT,
    _TRIVY_VULN_FIELDS,
    TRIVY_GZIP_MARKER,
    _add_tag,
    _condense_trivy_report,
    _count_trivy_vulnerabilities,
    _pack_report,
    _remove_tag,
    _request_nessus_scan,
    _request_network_scan,
    _run_trivy_scan,
    _slim_report,
    _tag_names,
    _trivy_db_update,
)
from .actions.cis import _cis_scan  # noqa: E402,F401
from .actions.winupdate import _windows_update_install, _windows_update_scan  # noqa: E402,F401
from .actions.wol import _wake_on_lan  # noqa: E402,F401

# ═════════════════════════════════════════════════════════════════════════════
# DISPATCH TABLE
# ═════════════════════════════════════════════════════════════════════════════

_HANDLERS: dict[str, callable] = {
    # Service management
    "restart_service": _restart_service,
    "start_service": _start_service,
    "stop_service": _stop_service,
    "reload_service": _reload_service,
    "enable_service": _enable_service,
    "disable_service": _disable_service,
    "check_service": _check_service,
    # Container management
    "restart_container": _restart_container,
    "stop_container": _stop_container,
    "start_container": _start_container,
    "pull_image": _pull_image,
    "recreate_container": _recreate_container,
    "update_container": _update_container,
    "check_docker_updates": _check_docker_updates,
    "add_tag": _add_tag,
    "remove_tag": _remove_tag,
    "raise_alert": _raise_alert,
    "resolve_alert": _resolve_alert,
    "send_notification": _send_notification,
    "jackil_ticket": _jackil_ticket,
    "jackil_note": _jackil_note,
    "jackil_resolve": _jackil_resolve,
    **_VIGIL_STEPS,
    "request_nessus_scan": _request_nessus_scan,
    "request_network_scan": _request_network_scan,
    "run_trivy_scan": _run_trivy_scan,
    "cis_scan": _cis_scan,
    "trivy_db_update": _trivy_db_update,
    "hunt_file": _hunt_file,
    "hunt_package": _hunt_package,
    "hunt_process": _hunt_process,
    "hunt_port": _hunt_port,
    "hunt_service": _hunt_service,
    "hunt_registry": _hunt_registry,
    "hunt_content": _hunt_content,
    # Read-only desired-state configuration checks (cfg.1)
    "baseline_check": _baseline_check,
    "baseline_apply": _baseline_apply,
    "remove_container": _remove_container,
    "docker_compose_up": _docker_compose_up,
    "docker_compose_down": _docker_compose_down,
    "stack_restart": _stack_restart,
    "stack_update": _stack_update,
    "container_logs": _container_logs,
    "stack_deploy": _stack_deploy,
    "stack_remove": _stack_remove,
    "stack_read": _stack_read,
    "edge_apply": _edge_apply,
    "container_rollback": _container_rollback,
    "container_update": _container_update,
    "docker_disk_usage": _docker_disk_usage,
    "image_remove": _image_remove,
    "image_prune": _image_prune,
    "volume_remove": _volume_remove,
    "volume_prune": _volume_prune,
    "network_remove": _network_remove,
    "network_prune": _network_prune,
    "build_cache_prune": _build_cache_prune,
    "clear_docker_logs": _clear_docker_logs,
    # File / directory operations
    "write_file": _write_file,
    "fetch_file": _fetch_file,
    "upload_file": _upload_file,
    "create_directory": _create_directory,
    "delete_path": _delete_path,
    "copy_file": _copy_file,
    "move_file": _move_file,
    "set_permissions": _set_permissions,
    # Package management
    "install_package": _install_package,
    "remove_package": _remove_package,
    "update_package": _update_package,
    "run_package_updates": _run_package_updates,
    # System
    "clear_temp_files": _clear_temp_files,
    "execute_script": _execute_script,
    "reboot": _reboot,
    "run_command": _run_command,
    "set_hostname": _set_hostname,
    # Power
    "set_sleep_timeout": _set_sleep_timeout,
    "set_display_timeout": _set_display_timeout,
    "set_hibernate": _set_hibernate,
    "set_power_plan": _set_power_plan,
    "set_lid_action": _set_lid_action,
    "sleep_now": _sleep_now,
    "hibernate_now": _hibernate_now,
    # Networking
    "add_firewall_rule": _add_firewall_rule,
    "remove_firewall_rule": _remove_firewall_rule,
    "list_firewall_rules": _list_firewall_rules,
    "set_firewall_policy": _set_firewall_policy,
    "enable_firewall": _enable_firewall,
    "disable_firewall": _disable_firewall,
    # Windows Update
    "windows_update_scan": _windows_update_scan,
    "windows_update_install": _windows_update_install,
    # macOS software updates
    "macos_update_scan": _macos_update_scan,
    "macos_update_install": _macos_update_install,
    # Apps
    "app_inventory": _app_inventory,
    "app_install": _app_install,
    "app_upgrade": _app_upgrade,
    "app_uninstall": _app_uninstall,
    "app_pin": _app_pin,
    "app_install_custom": _app_install_custom,
    "app_ensure": _app_ensure,
    # User management
    "create_user": _create_user,
    "delete_user": _delete_user,
    "set_user_disabled": _set_user_disabled,
    "add_user_to_group": _add_user_to_group,
    # Cron
    "create_cron_job": _create_cron_job,
    "delete_cron_job": _delete_cron_job,
    # Self-management
    "update_agent": _update_agent,
    # Wake-on-LAN (2027.1 wol.1a): wake a peer on this agent's subnet. Harmless
    # — 102 public bytes to a UDP port — so an ordinary allowlistable action.
    "wake_on_lan": _wake_on_lan,
    # Reprovisioning. The three destructive ones are gated on
    # allow_reprovision by AgentConfig.task_allowed, never by mode or the
    # allowlist — see config.REPROVISION_ACTIONS.
    "reprovision_preflight": _reprovision_preflight,
    "reprovision_stage": _reprovision_stage,
    "reprovision_commit": _reprovision_commit,
    "reprovision_cleanup": _reprovision_cleanup,
    # Lost device (lock.1a). Gated the same way, on allow_device_lock and
    # allow_device_wipe — see config.DEVICE_LOCK_ACTIONS.
    "device_lock": _device_lock,
    "device_unlock": _device_unlock,
    "device_wipe": _device_wipe,
    # esc.1a: named as the server's task action names it, not with the module's
    # underscore-private convention — this handler is a public entry point.
    "recovery_keys_collect": recovery_keys_collect,
    "local_admin_rotate": _local_admin_rotate,
    "ssh_keys_apply": _ssh_keys_apply,
    # Gated the same way, on allow_volume_backup and allow_volume_restore.
    "volume_backup": _volume_backup,
    "volume_restore": _volume_restore,
    # And on allow_folder_backup and allow_folder_restore.
    "folder_backup": _folder_backup,
    "folder_restore": _folder_restore,
}


# ═════════════════════════════════════════════════════════════════════════════
# PUBLIC API
# ═════════════════════════════════════════════════════════════════════════════


def execute_action(
    action: str,
    params: dict,
    config: AgentConfig,
    *,
    timeout: int | None = None,
    inputs: dict | None = None,
) -> str:
    """Execute a single action after allowlist validation.

    This is the primary entry point used by both the legacy single-step path
    and the multi-step ``TaskRuntime``.  Each action is validated individually
    against the agent's local mode/allowlist — a compromised server cannot
    escalate privileges beyond what the agent config permits.

    Only ``execute_script`` receives task inputs (as ``VIGIL_INPUT_*``
    environment variables); every other action gets its values through
    already-resolved params.

    Returns output string.
    Raises ``ValueError`` for disallowed or unknown actions.
    Raises ``RuntimeError`` for execution failures.
    """
    if not config.task_allowed(action):
        raise ValueError(
            f"Action '{action}' is not allowed in mode '{config.mode}' "
            f"with current allowlist"
        )

    handler = _HANDLERS.get(action)
    if handler is None:
        raise ValueError(f"Unknown action: {action!r}")

    # A step-level `timeout:` arrives here as a keyword argument. It used to
    # be accepted and then silently dropped — runtime.py documented the key,
    # the server (once it started sending it) shipped it, and a long build
    # still died at the 120s default with nothing to explain why.
    #
    # Handlers read their timeout from params, so fold it in there. An
    # explicit params.timeout wins: it is the more specific of the two.
    if timeout is not None and "timeout" not in params:
        params = {**params, "timeout": timeout}

    if action == "execute_script":
        return _execute_script(params, config, inputs=inputs)
    return handler(params, config)


# Backward-compatible alias — the agent's __main__.py calls this for
# single-action tasks.
execute_task = execute_action
