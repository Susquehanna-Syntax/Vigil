"""The magic packet: bytes and validation.

The agent-side Wake-on-LAN send lives in ``actions.wol``; this is the part that
needs no socket and no config — the packet layout and the MAC rules, pinned by
``tests/test_wol.py`` because they are the contract with every NIC's wake logic
in the fleet, and a silently reordered payload is a wake that "succeeds" while
doing nothing.
"""

from __future__ import annotations

import re

#: Magic packet repeats, and the gap between them (spec: 3 × 100 ms) — one can
#: be dropped by a switch that has aged the port out.
SEND_COUNT = 3
SEND_INTERVAL_SECONDS = 0.1

DEFAULT_PORT = 9

_MAGIC_PREFIX = b"\xff" * 6
_SYNC_STREAMS = 16

# Colon, dash, dotted-quad-cisco and bare hex; any case. Matching the text is
# stricter than bytes.fromhex, which would happily take a short nibble count
# or mixed separators.
_MAC_RE = re.compile(
    r"^[0-9a-fA-F]{2}([:-])(?:[0-9a-fA-F]{2}\1){4}[0-9a-fA-F]{2}$"
    r"|^(?:[0-9a-fA-F]{4}\.){2}[0-9a-fA-F]{4}$"
    r"|^[0-9a-fA-F]{12}$"
)


def parse_mac(value) -> bytes:
    """The 6 raw MAC bytes, or a ValueError naming what was wrong."""
    text = str(value if value is not None else "").strip()
    if not _MAC_RE.match(text):
        raise ValueError(
            f"mac must be 6 hex octets (aa:bb:cc:dd:ee:ff), got {text!r}")
    return bytes.fromhex(re.sub(r"[:.\-]", "", text))


def magic_packet(mac) -> bytes:
    """The standard packet: 6 × 0xFF then the MAC 16 times — 102 bytes.

    *mac* is the task's text or an already-parsed ``bytes``; both are accepted
    so callers never have to agree on which one they hold.
    """
    raw = bytes(mac) if isinstance(mac, (bytes, bytearray)) else parse_mac(mac)
    return _MAGIC_PREFIX + raw * _SYNC_STREAMS
