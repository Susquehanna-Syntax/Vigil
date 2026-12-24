"""Attended remote control with RustDesk (issue #97).

Off unless this host's own ``agent.yml`` turns it on. Vigil never installs
RustDesk as a service, because a service would let someone in at any time. The
agent keeps one copy of the client in a folder only administrators can write, and
runs it for a single session:

1. A signed ticket arrives (``sessions.py``) and ``session.py`` takes it.
2. ``client.py`` makes sure the client on disk is the pinned one.
3. ``launch.py`` starts ``helper.py`` as the person at the screen, without the
   agent's rights.
4. The helper asks that person. Only after "Allow" does it start the client, with
   an id and password that work for this session alone.
5. They can end it at any time. It also ends when the technician disconnects, when
   the server says so, or when the server cannot be reached.
"""

import os
import shutil
import sys


def offered(config) -> bool:
    """Whether to advertise ``rustdesk``: the host allows it, and this system has
    the means to ask somebody."""
    if config is None or not getattr(config, "rustdesk_allowed", False):
        return False
    if sys.platform in ("win32", "darwin"):
        return True
    from .client import package
    from .dialogs import linux_tool

    return bool(package() and linux_tool() and hasattr(os, "geteuid") and os.geteuid() == 0
                and shutil.which("loginctl") and shutil.which("systemd-run"))
