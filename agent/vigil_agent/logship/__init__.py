"""The agent's log-ship feature (logs.2).

The check-in advertises ``log_ship`` (see ``features``); when the server has
rules for this host it sends them down, and :class:`Shipper` reads the matching
sources and delivers them out of band, on its own thread, so a slow or down
server never delays a check-in.
"""
from .shipper import Shipper

__all__ = ["Shipper"]
