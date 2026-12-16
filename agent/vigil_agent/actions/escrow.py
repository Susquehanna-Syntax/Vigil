"""Disk-encryption recovery-key escrow: BitLocker, FileVault, LUKS (esc.1a).

The whole point of this module is that a recovery key exists in exactly one
place — the result payload handed back to the server, which seals it before it
touches a database. Everywhere else it is a bug: not in a log record, not in an
exception string, not on a command line (which the executor seam logs at INFO
and Windows shows in the process list). Three idioms follow from that:

  * credentials and generated keys travel on **stdin**, never in argv;
  * a tool's output is parsed into memory and dropped — only its key material
    reaches the payload, and nothing else about it is echoed anywhere;
  * every failure path goes through :func:`_safe_error`, which replaces any
    secret this task produced or was handed before re-raising. The tool's own
    words are kept wherever they do not contain a secret, because "the volume
    is suspended" is the diagnosis an operator needs.

Per platform:

  * **Windows** reads what is already there — ``Get-BitLockerVolume``'s
    KeyProtector collection carries the 48-digit RecoveryPassword per volume.
    When the task asks (``add_if_missing: true``; off by default) and a *protected*
    volume has no such protector, the agent adds one: an administrator-level
    change to key material, ordered by whoever deployed the task and gated by
    this host's own opt-in flag — then re-reads, so the same task can escrow
    the key it just created. Data volumes are reported but never changed;
    creating a recovery password for a data drive nobody chose to back up is
    not this action's call to make. BitLocker also refuses to *remove* a
    recovery protector while others exist, which is why collection edits nothing
    on its own initiative.
  * **macOS** cannot read a FileVault personal recovery key back — `fdesetup`
    only ever shows one at the instant it is created. So collect means
    ``changerecovery -personal``: rotate, and report the new key. The admin
    credential arrives in the task params and is fed to fdesetup on stdin as a
    plist, which is also what makes this action non-idempotent: every run
    retires the key the server already holds.
  * **Linux** reports LUKS status only. There is no key to escrow: a passphrase
    can never be read from a volume, only replaced by someone who already has
    the old one.

Gate: like the destructive reprovision actions, ``recovery_keys_collect`` is
never reachable by mode or allowlist — only ``allow_recovery_escrow: true`` in
this machine's own agent.yml grants it (config.RECOVERY_ACTIONS).
"""

from __future__ import annotations

import json
import logging
import plistlib
import re
import subprocess
import sys

from .. import executor as ex
from ..config import AgentConfig
from ..executor import ActionOutput
from ..procenv import clean_env

logger = logging.getLogger("vigil.escrow")

#: What ``action`` may be. "collect" is the default and the only thing an older
#: server sends; on macOS collect means rotate, because reading a key back is
#: not a thing FileVault can do.
ACTIONS = ("collect", "rotate", "status")

_PS = ["powershell.exe", "-NoProfile", "-NonInteractive", "-Command"]

# Select-Object rather than the raw cmdlet: KeyProtector's methods are noise
# and its properties are what carry the key. VolumeType decides whether a
# volume is eligible for an added protector, ProtectionStatus whether it is
# encrypted at all — both needed here, and neither is a secret.
_PS_VOLUMES = (
    "Get-BitLockerVolume | Select-Object -Property MountPoint,VolumeType,"
    "ProtectionStatus,KeyProtector | ConvertTo-Json -Compress -Depth 4"
)

_ADD_PROTECTOR = "Add-BitLockerKeyProtector -MountPoint '{mount}' -RecoveryPasswordProtector"

#: A mount point this action will put inside a PowerShell string: a drive
#: letter or a volume GUID path, nothing that can close the quote.
_MOUNT_OK = re.compile(r"^(?:[A-Za-z]:\\?|\\\\\?\\Volume\{[0-9A-Fa-f-]{36}\}\\)$")

#: VolumeType values that mean "this is what the machine boots from".
_OS_VOLUME_TYPES = ("operatingsystem", "operatingsystemandfixed")

#: BitLocker's ProtectionStatus enumeration.
_PROTECTION_NAMES = {0: "off", 1: "on", 2: "unknown"}
_REDO_LEN = 16

#: lsblk's TYPE for an opened encryption container. The only Linux read this
#: action makes: a keyslot is never touched, because a LUKS passphrase cannot
#: be read back from a volume anyway (only replaced by someone who already has
#: the old one), so there is nothing here that could leak.
_CRYPT_TYPE = "crypt"


class _Secrets:
    """What this task must never let out of the process.

    Filled as secrets are seen — from params, from tool output — and applied to
    every message that leaves through :func:`_safe_error`.
    """

    def __init__(self) -> None:
        self._values: list[str] = []

    def add(self, value: object) -> None:
        if not isinstance(value, str):
            return
        # Anything shorter than a key is too common a substring to redact
        # wholesale — "Not a FileVault volume" would come back as "[redacted]".
        if len(value) < _REDO_LEN:
            return
        if value not in self._values:
            self._values.append(value)

    def scrub(self, text: str) -> str:
        out = text or ""
        for secret in sorted(self._values, key=len, reverse=True):
            out = out.replace(secret, "[redacted]")
        return out


#: What a recovery key can look like: BitLocker's 48 digits in six-digit groups,
#: Apple's alphanumeric groups. Deliberately *not* a general password detector —
#: these two shapes are the reason a tool's own failure text cannot be quoted
#: after a rotation, because fdesetup and manage-bde both print key material on
#: the way out more often than their documentation admits.
_KEY_SHAPES = (
    re.compile(r"\d{6}-\d{6}(?:-\d{6}){1,8}"),                       # 123456-…
    re.compile(r"\d[A-Z0-9]{5}(?:-\d[A-Z0-9]{5}){2,7}", re.IGNORECASE),  # 8K4B2P-…
)


def _key_like(text: str) -> bool:
    """Whether a blob of tool output contains something shaped like a key."""
    return any(pattern.search(text) for pattern in _KEY_SHAPES)


def _as_list(parsed) -> list[dict]:
    """Normalise ConvertTo-Json's one-result-is-no-array behaviour.

    A single volume comes back as a bare object, several as an array; either
    way the caller wants dicts, and anything else (a stray scalar from an odd
    provider) is dropped rather than crashing the collection.
    """
    if parsed is None:
        return []
    items = parsed if isinstance(parsed, list) else [parsed]
    return [i for i in items if isinstance(i, dict)]


def _result(cmd: list[str], stdin_text: str, timeout: int = 120) -> subprocess.CompletedProcess:
    """Run a command with data on stdin and return its result unjudged.

    Not ``ex._run``: that one renders the tool's output into its exception
    text, which for a rotation means into a message that may travel to a log, a
    task result and an operator's screen — and fdesetup reports a failed
    rotation as a plist at a *zero* exit code, so this module needs stdout and
    the exit status together and has to judge them itself. The credential goes
    in on stdin because argv is in the process list, and stays out of every log
    line because nothing here writes one.
    """
    return subprocess.run(
        cmd,
        input=stdin_text,
        capture_output=True,
        text=True,
        timeout=timeout,
        shell=False,
        check=False,
        env=clean_env(),
    )


def _run_stdin(cmd: list[str], stdin_text: str, timeout: int = 120) -> str:
    """The stdout of a command run with data on stdin, whatever its exit.

    A non-zero exit is *not* raised here as an exception carrying the output:
    fdesetup's own plist says what happened, and every message this module ends
    up raising goes through :func:`_safe_error`, which refuses to quote anything
    key-shaped. So the raw text is handed to the caller to parse and never
    quoted directly — the exit code alone is not a diagnosis.

    The credential goes in on stdin, which is also why this command cannot use
    the executor's ``_run`` seam: that one logs argv at INFO.
    """
    result = _result(cmd, stdin_text, timeout)
    # stdout only: the -inputplist reply is a plist there, and stderr chatter
    # appended to it would make a successful rotation unparseable.
    return result.stdout.strip()



def _safe_run(cmd: list[str], timeout: int = 120) -> str:
    """Run a read-only command and return stdout — empty when the tool says no.

    ``ex._run`` puts the tool's output in its exception text, so a probe that
    raises here is logged as a debug line naming only the exit code, never the
    output: a status read must not fail the task over a missing binary, and a
    fallback path is exactly where an unfiltered message would go unnoticed.
    """
    try:
        return ex._run(cmd, timeout)
    except RuntimeError as exc:
        logger.debug("%s reported nothing (%d characters of output withheld)",
                     cmd[0], len(str(exc)))
        return ""


# ── Windows / BitLocker ─────────────────────────────────────────────────────


def _protector_entries(raw) -> list[dict]:
    """Pull (id, recovery password) out of a volume's KeyProtector value.

    ConvertTo-Json renders one protector as an object and several as an array.
    Anything else (a bare string is a protector *type* name such as "Tpm") holds
    no recovery password and is ignored.
    """
    out = []
    for item in _as_list(raw):
        password = item.get("RecoveryPassword") or ""
        if not password:
            continue
        pid = item.get("KeyProtectorId") or item.get("Id") or ""
        out.append({"id": str(pid), "key": str(password)})
    return out


def _is_os_volume(volume: dict) -> bool:
    """Whether BitLocker says this is the volume the machine boots from."""
    declared = str(volume.get("VolumeType") or "").strip().lower()
    return declared in _OS_VOLUME_TYPES


def _collect_windows(params: dict, secrets: _Secrets) -> list[dict]:
    """Read BitLocker volumes and their recovery-password protectors.

    A protector is added only where the task ordered it, the volume is already
    protected, and it is the boot volume; after any add the state is re-read so
    the key PowerShell generated in that same call is in this result.
    """
    # Only a real ``true`` orders a change to key material; a missing or
    # truthy-string value is a read.
    add_if_missing = params.get("add_if_missing") is True

    volumes = _windows_volumes(_query_bitlocker(), added=set())
    if not add_if_missing:
        return volumes

    missing = [v for v in volumes
               if not v["protectors"] and v["protected"] and _is_os_volume(v["_raw"])]
    for volume in missing:
        mount = volume["volume"]
        if not _MOUNT_OK.match(mount):
            raise RuntimeError(f"refusing to add a protector on an unexpected mount point {mount!r}")
        # nosemgrep: python-logger-credential-disclosure -- names the drive, never the key
        logger.info("adding a BitLocker recovery-password protector on %s", mount)
        ex._run(_PS + [_ADD_PROTECTOR.format(mount=mount)])
    if not missing:
        return volumes

    added = {v["volume"] for v in missing}
    return _windows_volumes(_query_bitlocker(), added=added)


def _query_bitlocker() -> list[dict]:
    raw = ex._run(_PS + [_PS_VOLUMES]).strip()
    if not raw:
        # An empty result is the cmdlet having nothing to say, not a host with
        # no encrypted volumes; reporting [] here would be an all-clear nobody
        # earned.
        raise RuntimeError(
            "Get-BitLockerVolume returned no volumes; is the BitLocker feature present?"
        )
    try:
        parsed = json.loads(raw)
    except (ValueError, TypeError) as exc:
        raise RuntimeError(
            f"could not parse Get-BitLockerVolume output ({exc.__class__.__name__})"
        ) from exc
    volumes = _as_list(parsed)
    if not volumes:
        raise RuntimeError(
            "Get-BitLockerVolume returned no volumes; is the BitLocker feature present?"
        )
    return volumes


def _windows_volumes(volumes: list[dict], *, added: set[str]) -> list[dict]:
    """Shape the parsed BitLocker output for the server. A key appears here and
    nowhere else in this module's logging."""
    out = []
    for volume in volumes:
        protectors = _protector_entries(volume.get("KeyProtector"))
        mount = str(volume.get("MountPoint") or "")
        status = _as_int(volume.get("ProtectionStatus"))
        out.append({
            "volume": mount,
            "protection": _PROTECTION_NAMES.get(status, "unknown"),
            "protected": status == 1,
            # A BitLocker volume always has key material; whether *this task*
            # could read a recovery password out of it is the useful answer.
            "key_available": bool(protectors),
            "added": mount in added,
            "protectors": protectors,
            "_raw": volume,
        })
    return out


def _public(volumes: list[dict]) -> list[dict]:
    """Drop the internal fields that keep a payload honest but are not sent."""
    return [{k: v for k, v in volume.items() if not k.startswith("_")}
            for volume in volumes]


def _as_int(value) -> int | None:
    try:
        return int(value)
    except (TypeError, ValueError):
        return None


# ── macOS / FileVault ───────────────────────────────────────────────────────


def _stdin_for_changerecovery(credentials: dict) -> str:
    """fdesetup's auth.plist shape: Username and Password keys."""
    return plistlib.dumps(credentials).decode("utf-8")


def _rotate_macos(params: dict, secrets: _Secrets) -> list[dict]:
    """Issue a new FileVault personal recovery key and report it."""
    username = str(params.get("admin_username") or "")
    password = str(params.get("admin_password") or "")
    if not username or not password:
        raise ValueError(
            "FileVault has no readable recovery key; rotating one needs an admin "
            "account (admin_username and admin_password in the task)"
        )
    secrets.add(password)

    stdin_text = _stdin_for_changerecovery({"Username": username, "Password": password})
    raw = _run_stdin(["fdesetup", "changerecovery", "-personal", "-inputplist"],
                     stdin_text)
    key = _recovery_key_from_plist(raw, secrets)
    logger.info("rotated the FileVault personal recovery key")
    return [{
        "volume": str(params.get("volume") or "/"),
        "protection": "on",
        "protected": True,
        "key_available": True,
        "added": True,
        "protectors": [{"id": "personal", "key": key}],
    }]


def _recovery_key_from_plist(raw: str, secrets: _Secrets) -> str:
    """Read RecoveryKey out of fdesetup's -inputplist output.

    fdesetup can report a failure as a plist with ErrorType/ErrorDescription at
    a zero exit code, so the description is checked before the key — and a
    reply with neither is refused rather than reported as a rotation that
    produced no key.
    """
    try:
        parsed = plistlib.loads(raw.encode("utf-8"))
    except (plistlib.InvalidFileException, UnicodeEncodeError, TypeError,
            ValueError, AttributeError) as exc:
        raise RuntimeError(
            f"could not parse fdesetup output ({exc.__class__.__name__})"
        ) from exc
    if not isinstance(parsed, dict):
        raise TypeError("fdesetup returned a plist that is not a mapping")

    description = str(parsed.get("ErrorDescription") or "").strip()
    error_type = str(parsed.get("ErrorType") or "").strip()
    key = str(parsed.get("RecoveryKey") or "").strip()
    if key:
        secrets.add(key)
    if error_type or description:
        raise RuntimeError(f"fdesetup reported an error: {description or error_type}")
    if not key:
        raise RuntimeError("fdesetup returned no recovery key; the rotation did not happen")
    return key


def _status_macos() -> list[dict]:
    """``fdesetup status`` — protection state, and deliberately no key."""
    raw = _safe_run(["fdesetup", "status"])
    first = (raw.splitlines() or [""])[0].strip()
    lowered = first.lower()
    protected = lowered.startswith("filevault is on")
    return [{
        "volume": "/",
        "protection": "on" if protected else ("off" if "off" in lowered else "unknown"),
        "protected": protected,
        # A personal key exists on an encrypted volume; fdesetup will not print
        # it, which is exactly why collect rotates instead of reading.
        "key_available": False,
        "added": False,
        "protectors": [],
        "detail": first,
    }]


# ── Linux / LUKS ────────────────────────────────────────────────────────────


def _collect_linux() -> list[dict]:
    """Report this host's encrypted block devices, and no key.

    Two cheap reads, chosen so that nothing here can ever touch a keyslot:
    ``lsblk`` says which device nodes exist and what kind they are, and
    ``cryptsetup isLuks`` answers "is this a LUKS header" for the ones lsblk
    cannot tell. Neither command prints a passphrase — ``isLuks`` exits 0 or 1
    and says nothing else — so the payload's ``key_available`` is false on every
    row by construction, not by filtering.

    A partition whose LUKS state cannot be determined is left out rather than
    reported "off": for an encryption view an absent volume invites a question
    and a false all-clear closes one.
    """
    out = []
    for row in _lsblk_rows():
        luks = row.type_is_encrypted() or _is_luks(row.name)
        if not luks:
            continue
        out.append({
            "volume": row.name,
            "protection": "on",
            "protected": True,
            "key_available": False,
            "luks": True,
            "added": False,
            "protectors": [],
        })
    return out


def _is_luks(device: str) -> bool:
    """Whether cryptsetup recognises a LUKS header on this device.

    A non-zero exit is the ordinary answer for an unencrypted partition and for
    anything whose type lsblk could not read, so it is not logged beyond a debug
    line naming the device — and no output is quoted either way.
    """
    if not device.startswith("/dev/"):
        return False
    try:
        ex._run(["cryptsetup", "isLuks", device], _PROBE_TIMEOUT)
    except RuntimeError as exc:
        logger.debug("%s: cryptsetup isLuks said no (%d chars withheld)",
                     device, len(str(exc)))
        return False
    return True


#: A probe runs per candidate partition; keep it short so a host with many
#: disks still finishes inside the task's own budget.
_PROBE_TIMEOUT = 20


class _BlockDevice:
    """One lsblk row. Its own type because three positional strings invite the
    wrong unpacking, and this one decides what an operator is told about their
    backups."""

    __slots__ = ("name", "row_type")

    def __init__(self, name: str, row_type: str) -> None:
        self.name = name
        self.row_type = row_type

    def type_is_encrypted(self) -> bool:
        """Whether lsblk itself already knows: an opened encryption container.

        Deliberately not "a partition with a UUID" — a plain ext4 partition has
        one of those too, and calling it LUKS would tell an operator their data
        is protected when nothing protects it. Everything else gets asked.
        """
        return self.row_type == _CRYPT_TYPE


#: The single Linux listing this action reads. NAME and TYPE only: the paths are
#: what a volume is named here, and the type is the only column this module can
#: trust lsblk to spell the same way across versions.
LSBLK_COMMAND = ["lsblk", "--all", "--noheadings", "--paths",
                 "--output", "NAME,TYPE"]


def _lsblk_rows() -> list[_BlockDevice]:
    raw = _safe_run(LSBLK_COMMAND)
    rows: list[_BlockDevice] = []
    for line in raw.splitlines():
        # Split on whitespace runs, NOT maxsplit=1. A padded row and an unpadded
        # one then yield the same fields; with maxsplit a version that stops
        # padding hands "/dev/sda2 part" back as one token whose type is empty —
        # and an unknown type is exactly what this module refuses to call
        # encrypted, so every real container on the host would vanish.
        columns = line.split()
        if not columns or not columns[0].startswith("/"):
            continue
        # Reading by position with a default keeps an odd row that stops after
        # NAME from crashing the collection; it just gets asked like any other.
        rows.append(_BlockDevice(
            columns[0],
            columns[1].lower() if len(columns) > 1 else "",
        ))
    return rows


# ── Handler ─────────────────────────────────────────────────────────────────


def recovery_keys_collect(params: dict, config: AgentConfig, *,
                          action: str | None = None) -> ActionOutput:
    """Collect this machine's disk-encryption recovery keys.

    ``action`` as a keyword is what a task never sends; it exists for tests and
    for a later phase that wants to force rotate vs status. A task's
    ``params.action`` wins over it, and anything unrecognised is refused rather
    than quietly treated as "collect".
    """
    if not config.allow_recovery_escrow:
        raise ValueError(
            "recovery_keys_collect is refused: this host's agent.yml does not "
            "set allow_recovery_escrow: true"
        )

    requested = str(action or params.get("action") or "collect").strip().lower()
    if requested not in ACTIONS:
        raise ValueError(f"action must be one of {', '.join(ACTIONS)}; got {requested!r}")

    secrets = _Secrets()
    for name in ("admin_password", "recovery_key"):
        secrets.add(params.get(name))

    platform = _platform_name()
    volumes = _redact_on_failure(platform, requested, params, secrets)

    payload = {
        "platform": platform,
        "action": _action_taken(requested, platform, volumes),
        "volumes": _public(volumes),
        # A count, not a key: this summary is what the log line carries.
        "keys_collected": sum(1 for v in volumes for p in v["protectors"] if p.get("key")),
    }
    logger.info("recovery escrow: %d volume(s) on %s, %d key(s) collected",
                len(volumes), platform, payload["keys_collected"])
    return ActionOutput(json.dumps(payload), {
        "platform": platform,
        "volume_count": len(volumes),
        "keys_collected": payload["keys_collected"],
    })


def _platform_name() -> str:
    if sys.platform == "win32":
        return "windows"
    if sys.platform == "darwin":
        return "macos"
    return "linux"


def _action_taken(requested: str, platform: str, volumes: list[dict]) -> str:
    """What this task actually did, in one word the server can act on."""
    if requested == "status":
        return "status"
    if any(v.get("added") for v in volumes):
        return "rotated" if platform == "macos" else "added"
    if platform == "macos":
        # A rotation always reports added=True above, so reaching here means
        # FileVault is off and there was nothing to rotate.
        return "status"
    return "collect"


def _redact_on_failure(platform: str, requested: str, params: dict,
                       secrets: _Secrets) -> list[dict]:
    """Collect, or raise with a message that holds no secrets.

    Every tool here can be handed a key (fdesetup gets an admin password on
    stdin; BitLocker prints a protector it just created) and some of them echo
    what they were given back on failure. The cause chain is dropped too: a
    ``__cause__`` would carry the original text straight into whatever renders
    the error later.
    """
    try:
        return _collect(platform, requested, params, secrets)
    except (ValueError, RuntimeError, OSError) as exc:
        raise RuntimeError(_safe_error(exc, secrets)) from None


def _collect(platform: str, requested: str, params: dict,
             secrets: _Secrets) -> list[dict]:
    if platform == "windows":
        if requested == "status":
            # Status is a read of protection state: no add, and no key leaves.
            volumes = _collect_windows({}, secrets)
            for volume in volumes:
                volume["protectors"] = [{"id": p["id"]} for p in volume["protectors"]]
            return volumes
        return _collect_windows(params, secrets)
    if platform == "macos":
        if requested == "status":
            return _status_macos()
        return _rotate_macos(params, secrets)
    return _collect_linux()


def _safe_error(exc: BaseException, secrets: _Secrets) -> str:
    """An exception message that cannot carry this task's secrets.

    The original words are kept wherever they do not contain a secret; where a
    tool echoed one back — fdesetup repeating the credential it was fed,
    BitLocker printing a protector it just made — the whole message is withheld
    rather than half-quoted, because a redacted sentence with a class name
    attached reads like a real diagnosis and isn't one.

    A second net catches key-shaped text in a message that holds no *known*
    secret: a vendor tool printing a key we never got as far as recording must
    not have its own stderr quoted back to an operator either.
    """
    original = str(exc)
    message = secrets.scrub(original)
    if message != original or _key_like(original):
        return (f"{type(exc).__name__}: (details withheld — they contained "
                f"escrowed key material)")
    return message
