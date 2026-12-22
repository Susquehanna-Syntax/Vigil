"""Starting the helper as the person at the screen, from a service that is not.

Each system has its own way. All of them give the helper that person's rights and
their desktop, and connect its input and output to the agent.
"""

import contextlib
import os
import re
import subprocess
import sys

import psutil

from ..procenv import clean_env

NOBODY = "nobody is signed in at this computer's screen"

#: What a program needs to find the desktop. Nothing else is taken from the
#: person's own processes.
_DESKTOP_VARS = ("DISPLAY", "WAYLAND_DISPLAY", "XAUTHORITY", "XDG_RUNTIME_DIR",
                 "DBUS_SESSION_BUS_ADDRESS", "XDG_CURRENT_DESKTOP", "LANG")


def _command() -> list[str]:
    if getattr(sys, "frozen", False):
        return [sys.executable, "rustdesk-session"]
    return [sys.executable, "-m", "vigil_agent", "rustdesk-session"]


def start(sid: str):
    """The running helper: ``stdin`` and ``stdout`` in bytes, and ``kill()``."""
    if sys.platform == "win32":
        return _WindowsHelper()
    if sys.platform == "darwin":
        return _MacHelper()
    return _LinuxHelper(sid)


class _Helper:
    def _popen(self, argv: list[str]) -> None:
        self._process = subprocess.Popen(argv, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                                         stderr=subprocess.DEVNULL, env=clean_env(), cwd="/")
        self.stdin, self.stdout = self._process.stdin, self._process.stdout

    def wait(self, timeout: float) -> bool:
        """Whether it is gone within *timeout* seconds."""
        try:
            self._process.wait(timeout)
        except subprocess.TimeoutExpired:
            return False
        return True

    def kill(self) -> None:
        with contextlib.suppress(OSError):
            self._process.kill()


class _LinuxHelper(_Helper):
    """A transient unit: outside the agent's sandbox, and systemd ends everything
    in it when the helper ends."""

    def __init__(self, sid: str):
        session = _linux_session()
        if session is None:
            raise RuntimeError(NOBODY)
        self._unit = "vigil-rustdesk-" + re.sub(r"[^0-9a-f-]", "", sid)
        argv = ["systemd-run", "--quiet", "--collect", "--wait", "--pipe", f"--unit={self._unit}",
                f"--uid={session['User']}", "--property=NoNewPrivileges=yes"]
        argv += [f"--setenv={name}={value}" for name, value in _desktop_env(session).items()]
        self._popen([*argv, "--", *_command()])

    def kill(self) -> None:
        subprocess.run(["systemctl", "kill", "--signal=KILL", self._unit],
                       capture_output=True, timeout=30, env=clean_env())
        super().kill()


def _linux_session() -> dict | None:
    """The graphical session on the screen right now, as loginctl describes it."""
    for row in _loginctl("list-sessions", "--no-legend").splitlines():
        if not row.split():
            continue
        session = dict(line.split("=", 1) for line in _loginctl(
            "show-session", row.split()[0], "--property=Id", "--property=User",
            "--property=Type", "--property=Class", "--property=Active",
            "--property=Remote").splitlines() if "=" in line)
        if (session.get("Active") == "yes" and session.get("Remote") == "no"
                and session.get("Class") == "user" and session.get("Type") in ("x11", "wayland")
                and session.get("User", "").isdigit()):
            return session
    return None


def _loginctl(*args: str) -> str:
    try:
        return subprocess.run(["loginctl", *args], capture_output=True, text=True, timeout=15,
                              env=clean_env()).stdout
    except (OSError, subprocess.SubprocessError):
        return ""


def _desktop_env(session: dict) -> dict:
    """How that session's programs reach its desktop, read from one of them."""
    uid = int(session["User"])
    best: dict = {}
    for process in psutil.process_iter(["uids"]):
        if not process.info["uids"] or process.info["uids"].real != uid:
            continue
        try:
            env = process.environ()
        except psutil.Error:
            continue
        found = {name: env[name] for name in _DESKTOP_VARS
                 if env.get(name) and env[name].isprintable()}
        if env.get("XDG_SESSION_ID") not in (None, session["Id"]) \
                or not ("DISPLAY" in found or "WAYLAND_DISPLAY" in found):
            continue
        if len(found) > len(best):
            best = found
    if not best:
        raise RuntimeError("could not find the desktop of the person at the screen")
    return best


class _MacHelper(_Helper):
    def __init__(self):
        uid = os.stat("/dev/console").st_uid
        if uid == 0:
            raise RuntimeError(NOBODY)
        self._popen(["launchctl", "asuser", str(uid), "/usr/bin/sudo", "-n", "-H",
                     "-u", f"#{uid}", "--", *_command()])


class _WindowsHelper:
    """CreateProcessAsUser with the token of whoever is at the console: their
    ordinary rights, also when they are an administrator."""

    def __init__(self):
        import msvcrt

        import pywintypes
        import win32api
        import win32con
        import win32event
        import win32pipe
        import win32process
        import win32profile
        import win32security
        import win32ts

        self._event, self._api = win32event, win32api
        self._terminate = win32process.TerminateProcess
        try:
            token = win32ts.WTSQueryUserToken(win32ts.WTSGetActiveConsoleSessionId())
        except pywintypes.error as exc:
            raise RuntimeError(NOBODY) from exc
        inherit = win32security.SECURITY_ATTRIBUTES()
        inherit.bInheritHandle = True
        child_in, our_in = win32pipe.CreatePipe(inherit, 0)
        our_out, child_out = win32pipe.CreatePipe(inherit, 0)
        try:
            for ours in (our_in, our_out):      # the helper must see our end close
                win32api.SetHandleInformation(ours, win32con.HANDLE_FLAG_INHERIT, 0)
            startup = win32process.STARTUPINFO()
            startup.dwFlags = win32process.STARTF_USESTDHANDLES
            startup.hStdInput, startup.hStdOutput, startup.hStdError = (
                child_in, child_out, child_out)
            startup.lpDesktop = r"winsta0\default"
            self._handle, thread, _pid, _tid = win32process.CreateProcessAsUser(
                token, None, subprocess.list2cmdline(_command()), None, None, True,
                win32con.CREATE_NO_WINDOW | win32con.CREATE_UNICODE_ENVIRONMENT,
                win32profile.CreateEnvironmentBlock(token, False), None, startup)
            thread.Close()
        except pywintypes.error as exc:
            raise RuntimeError(f"could not start on the user's desktop: {exc.strerror}") from exc
        finally:
            child_in.Close()
            child_out.Close()
            token.Close()
        self.stdin = os.fdopen(msvcrt.open_osfhandle(our_in.Detach(), 0), "wb")
        self.stdout = os.fdopen(msvcrt.open_osfhandle(our_out.Detach(), os.O_RDONLY), "rb")

    def wait(self, timeout: float) -> bool:
        return self._event.WaitForSingleObject(
            self._handle, int(timeout * 1000)) == self._event.WAIT_OBJECT_0

    def kill(self) -> None:
        with contextlib.suppress(self._api.error):
            self._terminate(self._handle, 1)
