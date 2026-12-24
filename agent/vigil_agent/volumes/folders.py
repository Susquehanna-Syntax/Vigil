"""Backups of folders on this machine, and restoring them (2027.1).

The file, the key, the storage and the reports are the same as for a Docker volume
(``jobs.py``); only the source differs. Python reads the files itself, so this works
on Linux, macOS and Windows without Docker.

A restore always goes to a folder that does not exist yet. Until it is complete only
root can enter that folder, so nobody can swap a file or link in the middle of it.
"""

import logging
import os
import shutil
import stat
import sys
import tarfile
import threading
import unicodedata
from pathlib import Path, PurePosixPath

from . import archive, jobs

logger = logging.getLogger("vigil.volumes")

#: Not files on a disk: the system makes these up while they are read.
PSEUDO = ("/proc", "/sys", "/dev", "/run")
_NAMED = 5
#: IO_REPARSE_TAG_MOUNT_POINT
_JUNCTION = 0xA0000003
_OPEN = (os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
         | getattr(os, "O_BINARY", 0))


# ── Backing up ───────────────────────────────────────────────────────────────


def back_up(config, job: dict) -> None:
    servers = {spec["id"]: jobs.Server(config, "volume-backups", spec["id"])
               for spec in job["backups"]}
    for server in servers.values():
        server.part_url(1)      # does the server still want this run?
    jobs.journal(config, backups=list(servers))
    for spec in job["backups"]:
        try:
            result = _one_backup(config, spec, servers[spec["id"]])
        except Exception as exc:  # noqa: BLE001 — the other folders still get their turn
            logger.exception("backup of the folder %s", spec["path"])
            result = {"error": str(exc)[:500]}
        try:
            servers[spec["id"]].finish(**result)
        except RuntimeError as exc:
            logger.warning("could not report folder backup %s: %s", spec["id"], exc)
    jobs.journal(config)


def _one_backup(config, spec: dict, server) -> dict:
    # Whoever has the agent's key or token can pass for this machine.
    own = [path for path in (config.data_dir, config.config_path) if path]
    with FolderTar(spec["path"], skip=own) as tar:
        def blocks():
            yield from archive.gzipped(tar.read)
            tar.finish()        # a folder that could not be read must not become a backup

        result = archive.upload(archive.sealed(blocks(), jobs._key(config, spec["key"])),
                                server.part_url)
        if tar.missed:
            result["warning"] = _missed_text(tar.missed)
    return result


def _missed_text(missed: list[str]) -> str:
    more = len(missed) - _NAMED
    return (f"{len(missed)} item(s) are not complete in this backup: "
            + "; ".join(missed[:_NAMED]) + (f"; and {more} more" if more > 0 else ""))[:500]


class FolderTar:
    """A folder as a tar to read from. A thread writes it into a pipe, so it is never
    on this machine's disk as a whole. ``missed`` names what could not be read."""

    def __init__(self, folder: str, skip=()):
        self.top = os.path.realpath(folder)
        if not os.path.isdir(self.top):
            raise RuntimeError(f"there is no folder {folder} on this machine")
        self.missed: list[str] = []
        # By what they are and not by name: a name can be written in several ways.
        self._skip = {_identity(os.stat(path)) for path in (*PSEUDO, *skip) if os.path.exists(path)}
        if any(_identity(os.stat(path)) in self._skip
               for path in (self.top, *Path(self.top).parents)):
            raise RuntimeError(f"{folder} cannot be backed up")
        self._error: Exception | None = None

    def __enter__(self):
        reading, writing = os.pipe()
        self._out, self._in = os.fdopen(reading, "rb"), os.fdopen(writing, "wb")
        self._thread = threading.Thread(target=self._write, name="vigil-folder-tar", daemon=True)
        self._thread.start()
        return self

    def read(self, size: int) -> bytes:
        return self._out.read(size)

    def finish(self) -> None:
        self._thread.join()
        if self._error:
            raise RuntimeError(f"reading {self.top} failed: {self._error}")

    def __exit__(self, *exc):
        self._out.close()       # a writer that is still busy stops at its next write
        self._thread.join()

    def _write(self) -> None:
        try:
            with self._in, tarfile.open(fileobj=self._in, mode="w|",
                                        format=tarfile.PAX_FORMAT) as tar:
                tar.add(self.top, arcname=".", recursive=False)
                for folder, folders, files, handle in self._walk():
                    if handle is not None and _identity(os.fstat(handle)) in self._skip:
                        folders.clear()
                        continue
                    # Only into what went into the tar as a folder. One that was a link at
                    # that moment must not have files below it.
                    folders[:] = [name for name in sorted(folders)
                                  if self._add(tar, os.path.join(folder, name), handle)]
                    for name in sorted(files):
                        self._add(tar, os.path.join(folder, name), handle)
        except Exception as exc:  # noqa: BLE001 — finish() raises it where it is handled
            self._error = exc

    def _walk(self):
        """Each folder with an open handle on it, so that files are read from the folder
        that was listed even if another one takes its name. Windows has no such handles, so
        there each folder is looked at once more, by where it really is."""
        if hasattr(os, "fwalk"):
            yield from os.fwalk(self.top, onerror=self._unreadable)
        else:
            for folder, folders, files in os.walk(self.top, onerror=self._unreadable):
                real = os.path.realpath(folder)
                if (os.path.normcase(real) != os.path.normcase(folder)
                        or _identity(os.stat(real)) in self._skip):
                    self.missed.append(f"{folder}: it leads somewhere else")
                    folders.clear()
                    continue
                yield folder, folders, files, None

    def _unreadable(self, exc: OSError) -> None:
        self.missed.append(f"{exc.filename}: {exc.strerror}")

    def _add(self, tar, path: str, handle: int | None) -> bool:
        """Put one item into the tar. True when it went in as a folder."""
        name = "./" + os.path.relpath(path, self.top).replace(os.sep, "/")
        try:
            entry = path if handle is None else os.path.basename(path)
            found = os.stat(entry, dir_fd=handle, follow_symlinks=False)
            if _identity(found) in self._skip:
                return False
            if _is_junction(found):
                self.missed.append(f"{path}: a junction is not kept")
                return False
            if not stat.S_ISREG(found.st_mode):
                info = tar.gettarinfo(path, name)
                if info is None or info.isreg():    # a socket, or it just became a file
                    return False
                tar.addfile(info)
                return info.isdir()
            file = os.fdopen(os.open(entry, _OPEN, dir_fd=handle), "rb")
        except OSError as exc:
            self.missed.append(f"{path}: {exc.strerror}")
            return False
        with file:
            if _identity(os.fstat(file.fileno())) in self._skip:
                return False
            if sys.platform == "win32" and not _is_the_file_at(file, path):
                self.missed.append(f"{path}: it leads somewhere else")
                return False
            # From the open file, not its name: that may be another file by now.
            info = tar.gettarinfo(arcname=name, fileobj=file)
            if info is None or not (info.isreg() or info.islnk()):
                self.missed.append(f"{path}: it changed while it was read")
                return False
            steady = _Steady(file, info.size)
            tar.addfile(info, steady if info.isreg() else None)
        if steady.problem:
            self.missed.append(f"{path}: {steady.problem}")
        return False


def _identity(found: os.stat_result) -> tuple[int, int]:
    return found.st_dev, found.st_ino


def _is_junction(found: os.stat_result) -> bool:
    """A Windows folder that is really another one. Python calls it a folder, not a link."""
    return getattr(found, "st_reparse_tag", 0) == _JUNCTION


def _is_the_file_at(file, path: str) -> bool:
    """Whether the open *file* really lies at *path*. Windows says where an open file is,
    so a folder that was swapped for a junction just before it was opened shows here."""
    import ctypes
    import msvcrt
    from ctypes import wintypes

    ask = ctypes.WinDLL("kernel32", use_last_error=True).GetFinalPathNameByHandleW
    ask.argtypes = [wintypes.HANDLE, wintypes.LPWSTR, wintypes.DWORD, wintypes.DWORD]
    ask.restype = wintypes.DWORD
    answer = ctypes.create_unicode_buffer(32768)
    if not 0 < ask(msvcrt.get_osfhandle(file.fileno()), answer, len(answer), 0) < len(answer):
        return False
    real = answer.value
    if real.startswith("\\\\?\\UNC\\"):
        real = "\\\\" + real[8:]
    return os.path.normcase(real.removeprefix("\\\\?\\")) == os.path.normcase(path)


class _Steady:
    """Exactly *size* bytes of a file, which is what the tar has already promised. One
    that shrinks or fails meanwhile is filled up with zeros and named as a problem."""

    def __init__(self, file, size: int):
        self._file, self._left, self.problem = file, size, ""

    def read(self, size: int) -> bytes:
        size = min(size, self._left)
        data = b""
        if not self.problem:
            try:
                data = self._file.read(size)
            except OSError as exc:
                self.problem = exc.strerror or type(exc).__name__
            if len(data) < size and not self.problem:
                self.problem = "it became shorter while it was read"
        self._left -= size
        return data.ljust(size, b"\0")


# ── Restoring ────────────────────────────────────────────────────────────────


def restore(config, job: dict) -> None:
    server = jobs.Server(config, "volume-restores", job["id"])
    target = job["target"]
    made = False
    try:
        if os.path.lexists(target):
            raise RuntimeError(f"there already is something at {target}")
        if not os.path.isdir(os.path.dirname(target)):
            raise RuntimeError(f"there is no folder {os.path.dirname(target)} on this machine")
        source = archive.Download(server.source_url)
        jobs.journal(config, restore=job["id"], folder=target)
        os.mkdir(target, 0o700)
        made = True
        _unpack(config, job, source, target)
        result = {"volume": target}
    except Exception as exc:  # noqa: BLE001 — the technician gets the reason
        logger.exception("restore of the folder %s", job["path"])
        result = {"error": str(exc)[:500]}
        if made:
            shutil.rmtree(target, ignore_errors=True)
    try:
        server.finish(**result)
    except RuntimeError as exc:
        logger.warning("could not report folder restore %s: %s", job["id"], exc)
    jobs.journal(config)


def _unpack(config, job: dict, source, target: str) -> None:
    unpacked = _Blocks(archive.gunzipped(
        archive.unsealed(source.read, jobs._key(config, job["key"]))))
    try:
        with tarfile.open(fileobj=unpacked, mode="r|") as tar:
            # Folders get their owner and mode at the very end, the top one included.
            tar.extractall(target, members=_inside(tar), numeric_owner=True,
                           filter="fully_trusted")
        while unpacked.read(archive.CHUNK):
            pass        # to the end, or the checksum is of a part of it
    finally:
        source.close()
    if source.sha256 != job["sha256"]:
        raise RuntimeError("the backup is not the file that was stored")


def _inside(tar):
    """The members, each of them one that stays in the folder it is unpacked to. That
    also means none below a link: root would write to wherever the link points. The links
    come last, so that while files are written there is none, whatever a name turns out to
    mean on this system."""
    links = set()
    last = []
    for member in tar:
        names = [member.name] + ([member.linkname] if member.islnk() else [])
        for name in names:
            if sys.platform == "win32" and ("\\" in name or ":" in name):
                raise RuntimeError("the backup holds a name that means a path on Windows")
            path = Path(name)
            if path.is_absolute() or path.drive or ".." in path.parts:
                raise RuntimeError("the backup holds a file outside its folder")
            path = PurePosixPath(_spelled(name))
            if not links.isdisjoint([str(path), *map(str, path.parents)]):
                raise RuntimeError("the backup holds a file at or below a link")
        if member.issym():
            links.add(_spelled(member.name))
            last.append(member)
        else:
            yield member
    yield from last


def _spelled(name) -> str:
    """One spelling for all names that this system takes for the same file."""
    name = str(PurePosixPath(name))
    if sys.platform in ("win32", "darwin"):
        name = unicodedata.normalize("NFC", name).casefold()
    if sys.platform == "win32":
        name = "/".join(part.rstrip(". ") or part for part in name.split("/"))
    return name


class _Blocks:
    """What a generator yields, as a file to read from."""

    def __init__(self, blocks):
        self._blocks, self._held = blocks, bytearray()

    def read(self, size: int) -> bytes:
        while len(self._held) < size:
            block = next(self._blocks, None)
            if block is None:
                break
            self._held += block
        data = bytes(self._held[:size])
        del self._held[:size]
        return data


def drop(target: str) -> None:
    """After a crash: a restore that was not finished is not left lying around."""
    shutil.rmtree(target, ignore_errors=True)
