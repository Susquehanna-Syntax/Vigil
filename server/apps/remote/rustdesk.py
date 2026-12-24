"""RustDesk: the self-hosted relay Vigil points its agents at (issue #97).

Vigil ships the RustDesk ID and relay server (``hbbs`` + ``hbbr``) as an
OPTIONAL compose service behind ``--profile rustdesk`` — see
``docs/rustdesk.md``. This module is the server's only knowledge of it in
this phase: where the agents will dial, and the key they will need. The
session broker and the agent-side client arrive in later phases.

Everything is read through ``apps.instance.config.setting()`` at call time,
so a change on the settings page takes effect without a restart — the same
reason the Greenbone and Jackil settings are read there rather than from
``django.conf.settings``.

The relay key is the *public* half of the pair hbbs generated; a RustDesk
client needs it to verify the relay, so it travels to the clients. It is
still registry ``SECRET`` kind: it is configuration, and configuration does
not appear in API responses or logs.
"""

from __future__ import annotations

from typing import NamedTuple

from apps.instance.config import setting


class Relay(NamedTuple):
    """Where the agents dial, and the key their clients need."""

    host: str
    key: str


def relay() -> Relay | None:
    """The configured relay, or ``None`` when there is nothing to offer.

    ``None`` whenever ``RUSTDESK_ENABLED`` is false — the component is off
    by default and a default install advertises no RustDesk endpoint or
    agent instruction. It is also ``None`` while the host or the key is
    still blank: half a relay is worse than none, because a client pointed
    at a host with no key cannot verify what it connected to.
    """
    if not setting("RUSTDESK_ENABLED"):
        return None
    host = (setting("RUSTDESK_RELAY_HOST") or "").strip()
    key = (setting("RUSTDESK_RELAY_KEY") or "").strip()
    if not host or not key:
        return None
    return Relay(host=host, key=key)
