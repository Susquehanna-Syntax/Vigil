"""The half that runs as the person at the screen: ``vigil-agent rustdesk-session``.

It reads one JSON line from the agent (the password must not be on a command line,
where every account can read it), and answers with one JSON line per event:
``consented``, ``refused``, ``connected``, ``ended`` or ``failed``. When its input
closes the agent wants the session over, or is gone.
"""

import contextlib
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import threading
import time
from pathlib import Path

import psutil

from ..procenv import clean_env
from . import dialogs

CONSENT_SECONDS = 60
#: After the technician's connection drops, how long it may take to come back.
RECONNECT_SECONDS = 60
_POLL_SECONDS = 0.5

_ID = re.compile(r"[1-9][0-9]{8}")
_PASSWORD = re.compile(r"[A-Za-z0-9]{8,64}")
_RELAY = re.compile(r"[A-Za-z0-9.:\[\]-]{1,255}")
_KEY = re.compile(r"[A-Za-z0-9+/=_-]{1,128}")

# What RustDesk's --server process logs (src/server/connection.rs). The middle one
# is written only once a login was accepted. The window it opens for a connection is
# no sign of that: it also opens for a wrong password.
_OPENED = re.compile(r"#(\d+) Connection opened from ")
_LOGGED_IN = re.compile(r"peer info supported_encoding")
_CLOSED = re.compile(r"#(\d+) Connection closed: ")

#: The session is for seeing and using this screen. Vigil has its own, audited ways
#: to move files, open a shell and restart a host.
_OPTIONS = {
    "verification-method": "use-permanent-password",
    "approve-mode": "password",
    "access-mode": "custom",
    "enable-file-transfer": "N",
    "enable-tunnel": "N",
    "enable-terminal": "N",
    "enable-remote-restart": "N",
    "enable-camera": "N",
    "enable-privacy-mode": "N",
    "enable-block-input": "N",
    "enable-lan-discovery": "N",
    "enable-check-update": "N",
    "allow-remote-config-modification": "N",
    "allow-auto-update": "N",
    "allow-hide-cm": "N",
    "direct-server": "N",
}


def main() -> int:
    def say(state: str, reason: str = "") -> None:
        print(json.dumps({"state": state, "reason": reason}), flush=True)

    try:
        job = json.loads(sys.stdin.readline())
        check(job)
    except (ValueError, KeyError, TypeError):
        say("failed", "the request was not usable")
        return 1
    stop = threading.Event()
    threading.Thread(target=_watch_input, args=(stop,), daemon=True).start()
    try:
        run(job, say, stop)
    except Exception as exc:  # noqa: BLE001 — whatever broke, the technician hears of it
        say("failed", f"{type(exc).__name__}: {exc}"[:120])
        return 1
    return 0


def _watch_input(stop: threading.Event) -> None:
    sys.stdin.read()
    stop.set()


def check(job: dict) -> None:
    """These go into a configuration file, so nothing but the expected shapes."""
    for name, shape in (("id", _ID), ("password", _PASSWORD), ("relay", _RELAY), ("key", _KEY)):
        if not shape.fullmatch(job[name]):
            raise ValueError(name)
    if not isinstance(job["client"], str) or not isinstance(job["by"], str):
        raise TypeError("client")


def run(job: dict, say, stop: threading.Event) -> None:
    who = "".join(c for c in job["by"] if c.isalnum() or c in " ._@-")[:64] or "A technician"
    if rustdesk_running():
        say("failed", "RustDesk is already running on this computer")
        return
    allowed = dialogs.ask(
        f"{who} asks to see and control this screen through Vigil.\n\n"
        "Allow this? You can end the session at any time.", CONSENT_SECONDS)
    if stop.is_set():
        return
    if not allowed:
        say("refused", "the person at the computer did not allow it")
        return
    say("consented")
    space = Workspace()
    with space:
        space.configure(job)
        client = subprocess.Popen(
            [job["client"], "--server"], env=space.env, stdin=subprocess.DEVNULL,
            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        notice = None
        try:
            tie = _end_with_us(client)      # noqa: F841 — held open until the end
            notice = dialogs.Notice(f"{who} can see and control this screen.")
            why = watch(client, notice, LogReader(space.logs), say, stop)
        finally:
            if notice is not None:
                notice.close()
            kill_tree(client)
            tie = None      # noqa: F841 — on Windows this ends whatever is left
    say("ended", why if space.clean else f"{why}; RustDesk's settings on this computer "
                                         "are put back at the next sign-in")


def watch(client, notice, log, say, stop) -> str:
    """Until the session is over; why it is."""
    connected = False
    alone_since = None
    while True:
        if stop.wait(_POLL_SECONDS):
            return "ended by Vigil"
        if notice.closed():
            return "ended by the person at the computer"
        if client.poll() is not None:
            return "the RustDesk client stopped"
        log.read()
        if log.live and not connected:
            connected = True
            say("connected")
        if log.live or not connected:
            alone_since = None
        elif alone_since is None:
            alone_since = time.monotonic()
        elif time.monotonic() - alone_since >= RECONNECT_SECONDS:
            return "the technician disconnected"


class LogReader:
    """Which connections are logged in, from the client's log."""

    def __init__(self, folder: Path):
        self._folder = folder
        self._files: dict[Path, int] = {}
        self._last_opened = ""
        self.live: set[str] = set()

    def read(self) -> None:
        for path in sorted(self._folder.glob("server/*.log")):
            with contextlib.suppress(OSError), path.open("rb") as fh:
                fh.seek(self._files.get(path, 0))
                data = fh.read()
                whole = data[:data.rfind(b"\n") + 1]    # the rest is still being written
                self._files[path] = self._files.get(path, 0) + len(whole)
                for line in whole.decode("utf-8", "replace").splitlines():
                    self._line(line)

    def _line(self, line: str) -> None:
        if found := _OPENED.search(line):
            self._last_opened = found[1]
        elif _LOGGED_IN.search(line):
            self.live.add(self._last_opened)
        elif found := _CLOSED.search(line):
            self.live.discard(found[1])


class Workspace:
    """RustDesk's files for one session, gone afterwards.

    On Linux and macOS it is a home folder of its own. Windows gives a program no
    such choice, so there the person's own RustDesk settings step aside and come
    back, also after a crash.
    """

    def __enter__(self):
        self.clean = False
        self._root = Path(tempfile.mkdtemp(prefix="vigil-rustdesk-"))      # 0700
        self.env = clean_env()
        if sys.platform == "win32":
            base, saved = _windows_folders()
            restore_windows()
            _restore_at_logon(True)
            base.mkdir(exist_ok=True)
            os.replace(base, saved)
            self._config, self.logs = base / "config", base / "log"
        else:
            self.env["HOME"] = str(self._root)
            self.env.pop("XDG_CONFIG_HOME", None)
            if (Path.home() / ".Xauthority").exists():
                self.env.setdefault("XAUTHORITY", str(Path.home() / ".Xauthority"))
            if sys.platform == "darwin":
                self._config = self._root / "Library/Preferences/com.carriez.RustDesk"
                self.logs = self._root / "Library/Logs/RustDesk"
            else:
                self._config = self._root / ".config/rustdesk"
                self.logs = self._root / ".local/share/logs/RustDesk"
        self._config.mkdir(mode=0o700, parents=True)
        return self

    def configure(self, job: dict) -> None:
        options = {"custom-rendezvous-server": job["relay"], "relay-server": "",
                   "key": job["key"], **_OPTIONS}
        self._write("RustDesk.toml", f"id = '{job['id']}'\npassword = '{job['password']}'\n")
        self._write("RustDesk2.toml", "[options]\n" + "".join(
            f"{name} = '{value}'\n" for name, value in options.items()))

    def _write(self, name: str, text: str) -> None:
        fd = os.open(self._config / name, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            fh.write(text)

    def __exit__(self, *exc):
        self.clean = sys.platform != "win32" or restore_windows()
        if sys.platform == "win32" and self.clean:
            _restore_at_logon(False)
        shutil.rmtree(self._root, ignore_errors=True)


def _windows_folders() -> tuple[Path, Path]:
    base = Path(os.environ["APPDATA"]) / "RustDesk"
    return base, base.with_name("RustDesk.before-vigil")


def restore_windows() -> bool:
    """Put the person's own RustDesk settings back; whether they are. The session's
    must not stay: a RustDesk started with them would let the technician in again."""
    base, saved = _windows_folders()
    if not saved.exists():
        return True
    # First what would let someone in, in case the rest does not work out.
    for name in ("RustDesk.toml", "RustDesk2.toml"):
        with contextlib.suppress(OSError):
            os.truncate(base / "config" / name, 0)
    for _ in range(10):         # Windows keeps a program's files for a moment after it ends
        shutil.rmtree(base, ignore_errors=True)
        with contextlib.suppress(OSError):
            os.replace(saved, base)
            return True
        time.sleep(0.5)
    return False


def _restore_at_logon(wanted: bool) -> None:
    """For a session cut short by a sign-out or a restart: Windows runs this once
    when the person signs in again."""
    import winreg

    with winreg.CreateKey(winreg.HKEY_CURRENT_USER,
                          r"Software\Microsoft\Windows\CurrentVersion\RunOnce") as key:
        if wanted:
            winreg.SetValueEx(key, "VigilRustDesk", 0, winreg.REG_SZ,
                              subprocess.list2cmdline([sys.executable, "rustdesk-restore"]))
        else:
            with contextlib.suppress(FileNotFoundError):
                winreg.DeleteValue(key, "VigilRustDesk")


def _end_with_us(process):
    """On Windows, a job that ends the client when this process ends in any way.
    Linux has the systemd unit for that, and the agent looks for leftovers too."""
    if sys.platform != "win32":
        return None
    import win32job

    job = win32job.CreateJobObject(None, "")
    limits = win32job.QueryInformationJobObject(job, win32job.JobObjectExtendedLimitInformation)
    limits["BasicLimitInformation"]["LimitFlags"] |= win32job.JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE
    win32job.SetInformationJobObject(job, win32job.JobObjectExtendedLimitInformation, limits)
    win32job.AssignProcessToJobObject(job, int(process._handle))
    return job


def rustdesk_running() -> bool:
    """Another copy would take this one's place, with its own password and rules."""
    for process in psutil.process_iter(["name"]):
        if (process.info["name"] or "").lower().startswith("rustdesk"):
            return True
    return False


def kill_tree(process) -> None:
    """The client and what it started. Never by name: a RustDesk that is not ours
    may have been started meanwhile."""
    try:
        family = psutil.Process(process.pid)
        family = [*family.children(recursive=True), family]
    except psutil.Error:
        family = []
    for member in family:
        with contextlib.suppress(psutil.Error):
            member.kill()
    psutil.wait_procs(family, timeout=5)
