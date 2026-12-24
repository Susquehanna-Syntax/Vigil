"""Asking the person at the screen, and the notice that stays up afterwards.

Each system's own dialogs, run as that person. Every way a dialog can go wrong
counts as "no".
"""

import shutil
import subprocess
import sys
import threading

from ..procenv import clean_env

TITLE = "Remote control"
ALLOW, REFUSE, END = "Allow", "Refuse", "End session"

# MessageBoxTimeoutW: Yes/No with No as the default, on top of everything.
_MB_YESNO, _MB_ICONQUESTION, _MB_DEFBUTTON2 = 0x4, 0x20, 0x100
_MB_ICONINFORMATION, _MB_TOPMOST, _MB_SETFOREGROUND = 0x40, 0x40000, 0x10000
_IDYES = 6

#: The words are arguments, never part of the script.
_MAC_ASK = """on run argv
display dialog (item 1 of argv) with title (item 2 of argv) buttons {"Refuse", "Allow"} \
default button "Refuse" with icon caution giving up after ((item 3 of argv) as integer)
end run"""
_MAC_NOTICE = """on run argv
display dialog (item 1 of argv) with title (item 2 of argv) buttons {"End session"} with icon note
end run"""


def linux_tool() -> str | None:
    return shutil.which("zenity") or shutil.which("kdialog")


def ask(text: str, timeout: int) -> bool:
    """Whether they pressed Allow within *timeout* seconds."""
    if sys.platform == "win32":
        import ctypes

        flags = (_MB_YESNO | _MB_ICONQUESTION | _MB_DEFBUTTON2 | _MB_TOPMOST | _MB_SETFOREGROUND)
        return ctypes.windll.user32.MessageBoxTimeoutW(
            None, text, TITLE, flags, 0, timeout * 1000) == _IDYES
    if sys.platform == "darwin":
        argv = ["osascript", "-e", _MAC_ASK, text, TITLE, str(timeout)]
    else:
        argv = _linux_ask(text, timeout)
    if argv is None:
        return False
    try:
        # The dialog has its own clock, or none (kdialog): this one always counts.
        done = subprocess.run(argv, env=clean_env(), capture_output=True, text=True,
                              timeout=timeout + 5, stdin=subprocess.DEVNULL)
    except (OSError, subprocess.SubprocessError):
        return False
    if sys.platform == "darwin":
        return (done.returncode == 0 and "button returned:Allow" in done.stdout
                and "gave up:false" in done.stdout)
    return done.returncode == 0


def _linux_ask(text: str, timeout: int) -> list[str] | None:
    tool = linux_tool()
    if tool is None:
        return None
    if tool.endswith("zenity"):
        return [tool, "--question", "--no-markup", "--title", TITLE, "--text", text,
                "--ok-label", ALLOW, "--cancel-label", REFUSE, "--default-cancel",
                "--width", "420", "--timeout", str(timeout)]
    return [tool, "--title", TITLE, "--yes-label", ALLOW, "--no-label", REFUSE,
            "--warningyesno", text]


class Notice:
    """Stays on the screen for the whole session. Closing it ends the session."""

    def __init__(self, text: str):
        self._process = None
        self._thread = None
        if sys.platform == "win32":
            self._thread = threading.Thread(target=self._message_box, args=(text,), daemon=True)
            self._thread.start()
            return
        if sys.platform == "darwin":
            argv = ["osascript", "-e", _MAC_NOTICE, text, TITLE]
        else:
            tool = linux_tool() or ""
            argv = ([tool, "--info", "--no-markup", "--title", TITLE, "--text", text,
                     "--ok-label", END, "--width", "420"] if tool.endswith("zenity")
                    else [tool, "--title", TITLE, "--ok-label", END, "--msgbox", text])
        self._process = subprocess.Popen(
            argv, env=clean_env(), stdin=subprocess.DEVNULL,
            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)

    @staticmethod
    def _message_box(text: str) -> None:
        import ctypes

        ctypes.windll.user32.MessageBoxW(
            None, f"{text}\n\nOK ends the session.", TITLE,
            _MB_ICONINFORMATION | _MB_TOPMOST | _MB_SETFOREGROUND)

    def closed(self) -> bool:
        if self._thread is not None:
            return not self._thread.is_alive()
        return self._process.poll() is not None

    def close(self) -> None:
        """Take it down. On Windows it goes with this process."""
        if self._process is not None and self._process.poll() is None:
            self._process.terminate()
