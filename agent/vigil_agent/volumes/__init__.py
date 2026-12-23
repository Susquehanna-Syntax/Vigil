"""Backups of a stack's Docker volumes, and restoring them (2027.1).

The task that starts one is small and holds nothing secret: which volumes, and the
key of each backup encrypted to this agent. The work runs in ``worker.py``, because
the check-in loop must not wait hours for it. Every upload and download address is
asked for when it is needed, over the agent's own signed connection, so the storage
login never reaches a host. Results go the same way.

``archive.py`` is the file format and the way to and from storage, ``engine.py`` the
work on volumes and containers, ``jobs.py`` the order of it all. ``folders.py`` does
the same for folders of the machine itself.
"""
