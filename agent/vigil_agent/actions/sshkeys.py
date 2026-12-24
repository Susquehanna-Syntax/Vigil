"""ssh_keys_apply: keep Vigil's block of keys in one user's authorized_keys.

The agent runs as root and writes inside a folder that belongs to somebody else,
who may be hostile: a link in the right place at the right moment would have root
write another file for them. So no path is ever opened twice. The home folder is
opened once, everything below it is reached through that open folder, links are
refused at each step, and the new file is moved into place inside the folder that
was checked.

Vigil's keys sit between two marker lines that carry the key set's id. The rest of
the file is the user's and stays as it is, unless the set is ``exclusive``: then
only blocks that Vigil manages remain.
"""

from __future__ import annotations

import logging
import os
import re
import secrets
import stat
import sys

from .. import executor as ex
from ..config import AgentConfig

logger = logging.getLogger("vigil.sshkeys")

MAX_KEYS = 200
MAX_FILE = 1024 * 1024

_SET_ID = re.compile(r"[0-9a-f-]{36}")
#: A bare key: type, base64, comment. A line with options in front (``command=``,
#: ``from=``) does not match, and neither does anything holding a line break.
_KEY = re.compile(r"(?:ssh-ed25519|ssh-rsa|ecdsa-sha2-nistp(?:256|384|521)"
                  r"|sk-ssh-ed25519@openssh\.com|sk-ecdsa-sha2-nistp256@openssh\.com)"
                  r" [A-Za-z0-9+/]{40,4000}={0,2}(?: [ -~]{1,200})?")
_BEGIN = re.compile(r"# BEGIN VIGIL MANAGED \(([0-9a-f-]{36})\)")
_END = "# END VIGIL MANAGED"

_FOLDER = os.O_RDONLY | getattr(os, "O_DIRECTORY", 0) | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_CLOEXEC", 0)
_NO_LINK = getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_CLOEXEC", 0)


def _ssh_keys_apply(params: dict, _config: AgentConfig) -> str:
    if sys.platform == "win32":
        raise ValueError("SSH keys are managed on Linux and macOS only")
    import pwd

    set_id, name = str(params.get("set_id") or ""), str(params.get("user") or "")
    keys, exclusive = params.get("keys"), params.get("exclusive") is True
    if not _SET_ID.fullmatch(set_id):
        raise ValueError("set_id is not valid")
    if not ex._SAFE_USERNAME.match(name):
        raise ValueError(f"Invalid username: {name!r}")
    if not isinstance(keys, list) or len(keys) > MAX_KEYS:
        raise ValueError(f"keys must be a list of at most {MAX_KEYS}")
    if not all(isinstance(k, str) and _KEY.fullmatch(k) for k in keys):
        raise ValueError("one of the keys is not a plain public key")
    if exclusive and not keys:
        raise ValueError("an exclusive set with no keys would lock the user out")

    try:
        user = pwd.getpwnam(name)
    except KeyError:
        if keys:
            raise ValueError(f"there is no user {name} on this host") from None
        return ex.ActionOutput(f"{name}: no such user, nothing to remove", {"user": name, "changed": False})

    def with_these_keys(text):
        return _with_block(text, set_id, keys, exclusive)

    changed = _update(user, with_these_keys, create=bool(keys))
    said = f"{len(keys)} key(s) in place" if keys else "keys removed"
    logger.info("ssh keys for %s: %s%s", name, said, "" if changed else " already")
    return ex.ActionOutput(f"{name}: {said}" + ("" if changed else ", nothing to change"),
                        {"user": name, "changed": changed})


def _with_block(text: str, set_id: str, keys: list[str], exclusive: bool) -> str:
    """*text* with this set's block replaced, or taken out when there are no keys."""
    kept: list[str] = []
    lines = text.splitlines()
    i = 0
    while i < len(lines):
        begin = _BEGIN.fullmatch(lines[i].strip())
        end = _end_of_block(lines, i) if begin else None
        if end is not None:
            if begin.group(1) != set_id:
                kept += lines[i:end + 1]
            i = end + 1
            continue
        # A marker with no partner is debris: dropped, and the keys near it stay.
        if not (begin or lines[i].strip() == _END or exclusive):
            kept.append(lines[i])
        i += 1
    if keys:
        kept += [f"# BEGIN VIGIL MANAGED ({set_id})", *keys, _END]
    return "\n".join(kept) + "\n" if kept else ""


def _end_of_block(lines: list[str], start: int) -> int | None:
    for i in range(start + 1, len(lines)):
        if lines[i].strip() == _END:
            return i
        if _BEGIN.fullmatch(lines[i].strip()):
            return None
    return None


# ── The file ────────────────────────────────────────────────────────────────


def _check(fd: int, user, what: str) -> os.stat_result:
    """The open file or folder belongs to the user or root, and to them alone."""
    info = os.fstat(fd)
    if info.st_uid not in (0, user.pw_uid):
        raise RuntimeError(f"{what} belongs to another user")
    if info.st_mode & (stat.S_IWGRP | stat.S_IWOTH):
        raise RuntimeError(f"{what} can be written by other users; sshd would ignore it too")
    return info


def _open(name: str, flags: int, what: str, **kwargs) -> int:
    try:
        return os.open(name, flags, **kwargs)
    except FileNotFoundError:
        raise
    except OSError as exc:
        raise RuntimeError(f"{what} is a link or cannot be opened ({exc.strerror})") from None


def _update(user, change, *, create: bool) -> bool:
    """Rewrite ~/.ssh/authorized_keys through *change*. False when it already fits."""
    home = _open(user.pw_dir, _FOLDER, f"{user.pw_name}'s home folder")
    try:
        _check(home, user, "the home folder")
        try:
            ssh = _open(".ssh", _FOLDER, ".ssh", dir_fd=home)
        except FileNotFoundError:
            if not create:
                return False
            os.mkdir(".ssh", 0o700, dir_fd=home)
            ssh = _open(".ssh", _FOLDER, ".ssh", dir_fd=home)
            # Ours a moment ago. If it is not root's, somebody swapped it.
            if os.fstat(ssh).st_uid != os.geteuid():
                os.close(ssh)
                raise RuntimeError(".ssh was replaced while it was being made")
            os.fchown(ssh, user.pw_uid, user.pw_gid)
        try:
            _check(ssh, user, ".ssh")
            old = _read(ssh, user)
            new = change(old or "")
            if new == (old or ""):
                return False
            _replace(ssh, user, new)
            return True
        finally:
            os.close(ssh)
    finally:
        os.close(home)


def _read(ssh: int, user) -> str | None:
    try:
        # Not blocking, or a pipe left under this name would hold the agent up.
        fd = _open("authorized_keys", os.O_RDONLY | os.O_NONBLOCK | _NO_LINK, "authorized_keys", dir_fd=ssh)
    except FileNotFoundError:
        return None
    with os.fdopen(fd, "rb") as f:
        info = _check(fd, user, "authorized_keys")
        if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1:
            raise RuntimeError("authorized_keys is not an ordinary file")
        body = f.read(MAX_FILE + 1)
    if len(body) > MAX_FILE:
        raise RuntimeError("authorized_keys is too large")
    # Bytes that are not UTF-8 go back out exactly as they came in.
    return body.decode("utf-8", "surrogateescape")


def _replace(ssh: int, user, text: str) -> None:
    temp = f".authorized_keys.vigil-{secrets.token_hex(8)}"
    fd = os.open(temp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | _NO_LINK, 0o600, dir_fd=ssh)
    try:
        with os.fdopen(fd, "wb") as f:
            f.write(text.encode("utf-8", "surrogateescape"))
            f.flush()
            os.fchown(fd, user.pw_uid, user.pw_gid)
            os.fsync(fd)
        os.rename(temp, "authorized_keys", src_dir_fd=ssh, dst_dir_fd=ssh)
    except BaseException:
        try:
            os.unlink(temp, dir_fd=ssh)
        except OSError:
            pass
        raise
    os.fsync(ssh)
