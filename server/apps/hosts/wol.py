"""Wake-on-LAN peer selection (2027.1 wol.1b).

Pure: no database, no Django. Everything here reads the rows an agent already
reported — ``{name, mac, ipv4, prefix, broadcast}`` — plus the ``wol_sender``
feature string and the site/recency the caller resolved. That keeps "which peer
should send the magic packet" testable on plain in-memory peers, with the
view/beat deciding *who* to ask and queueing the task.

A Wake is only as good as the packet's destination: the magic frame is a UDP
broadcast on the sleeping machine's subnet, so a peer can send it only if it is
on that subnet, and the broadcast address is that subnet's directed broadcast
(the agent reported one, or we compute it from the interface's address and
prefix length).
"""
from __future__ import annotations

import ipaddress
import re
from collections.abc import Iterable, Mapping
from dataclasses import dataclass, field
from datetime import datetime
from typing import Any

WOL_PORT = 9

#: How long the UI is told to watch for a check-in after a Wake is sent.
WAKE_WATCH_MINUTES = 10

#: The MAC shape the agent's collector guarantees and the server stores; a
#: payload built from anything else would send a magic packet to nothing.
MAC_RE = re.compile(r"[0-9a-f]{2}(?::[0-9a-f]{2}){5}$")

#: The reason a Wake found no peer, in plain codes the endpoint words into a
#: message. ``None`` means peers were chosen.
NO_MAC = "no_mac"
NO_SUBNET = "no_subnet"
NO_WOL_AGENT = "no_wol_agent"
NO_SHARED_SUBNET = "no_shared_subnet"


@dataclass(frozen=True)
class Peer:
    """One host the picker may choose, target included.

    ``interfaces`` are the ``HostInventory.interfaces`` rows as stored; the
    picker never touches the database, so the caller maps a ``Host`` to one of
    these (and resolves ``site_id`` / ``last_seen``) before asking."""
    host_id: Any
    hostname: str = ""
    site_id: Any = None
    last_seen: datetime | None = None
    features: tuple[str, ...] = ()
    interfaces: tuple[Mapping[str, Any], ...] = ()
    ip_address: str | None = None


@dataclass(frozen=True)
class Selection:
    """``peers`` is (peer, params) already ranked and capped; ``params`` is the
    ``wake_on_lan`` task body for that peer (the target's MAC and the shared
    subnet's broadcast). ``reason`` is set only when ``peers`` is empty."""
    peers: list[tuple[Peer, dict]] = field(default_factory=list)
    reason: str | None = None


def _address(raw) -> ipaddress.IPv4Address | None:
    try:
        addr = ipaddress.ip_address(raw)
    except (ValueError, TypeError):
        return None
    return addr if addr.version == 4 else None


def _network(raw_ip, prefix) -> ipaddress.IPv4Network | None:
    if raw_ip is None or prefix is None:
        return None
    try:
        net = ipaddress.ip_network(f"{raw_ip}/{prefix}", strict=False)
    except (ValueError, TypeError):
        return None
    return net if net.version == 4 else None


def _broadcast(raw) -> str | None:
    addr = _address(raw)
    return str(addr) if addr is not None else None


def _mac(row: Mapping[str, Any]) -> str | None:
    mac = str(row.get("mac") or "").strip().lower()
    return mac if MAC_RE.fullmatch(mac) else None


def _rows(interfaces) -> Iterable[Mapping[str, Any]]:
    for row in interfaces or ():
        if isinstance(row, Mapping):
            yield row


def _target_wakeables(interfaces) -> list[dict]:
    """The target's own interfaces that could be woken: a valid MAC and, where
    the agent reported one, the interface's address / prefix / broadcast."""
    out = []
    for row in _rows(interfaces):
        mac = _mac(row)
        if not mac:
            continue
        out.append({
            "mac": mac,
            "address": _address(row.get("ipv4")),
            "network": _network(row.get("ipv4"), row.get("prefix")),
            "broadcast": _broadcast(row.get("broadcast")),
        })
    return out


def _peer_reach(interfaces, ip_address) -> tuple[list, list]:
    """A peer's own subnets and addresses — what it can put a broadcast on."""
    nets, addrs = [], []
    for row in _rows(interfaces):
        addr = _address(row.get("ipv4"))
        if addr is not None:
            addrs.append(addr)
        net = _network(row.get("ipv4"), row.get("prefix"))
        if net is not None:
            nets.append(net)
    if not addrs:
        addr = _address(ip_address)
        if addr is not None:
            addrs.append(addr)
    return nets, addrs


#: A directed broadcast is only sent on an ordinary LAN: nothing wider than a
#: /16, and not a point-to-point /31 or a single-host /32.
MIN_PREFIX, MAX_PREFIX = 16, 30


def _sane_subnet(net) -> bool:
    return MIN_PREFIX <= net.prefixlen <= MAX_PREFIX


def _shared(target: Peer, wakeables, peer: Peer) -> tuple[str, str] | None:
    """Return (mac, broadcast) to send for this peer, or None if the peer is on
    no subnet the target can be reached on.

    The MAC comes from the target interface that shares the peer's subnet; the
    broadcast is that subnet's directed broadcast, preferring the one the agent
    reported and falling back to the computed network broadcast (the peer's own
    network is a valid stand-in, being the same subnet)."""
    target_addrs = [w["address"] for w in wakeables if w["address"] is not None]
    target_addrs += [a for a in [_address(target.ip_address)] if a is not None]
    peer_nets, peer_addrs = _peer_reach(peer.interfaces, peer.ip_address)

    # A target interface on a subnet the peer lives on: best, it carries both a
    # MAC and, usually, the agent's reported broadcast for that very subnet.
    # The target's report decides nothing about where the packet goes: its
    # subnet counts only when the peer reports that same subnet itself, and the
    # broadcast is always the peer's own network's.
    peer_nets = [n for n in peer_nets if _sane_subnet(n)]
    for w in wakeables:
        if w["network"] is not None and w["network"] in peer_nets:
            return w["mac"], str(w["network"].broadcast_address)
    # The peer owns the shared subnet's netmask: borrow its directed broadcast.
    for net in peer_nets:
        if any(addr in net for addr in target_addrs):
            for w in wakeables:
                if w["mac"]:
                    return w["mac"], str(net.broadcast_address)
    return None


def select_peers(target: Peer, candidates: Iterable[Peer], *, limit: int = 3) -> Selection:
    """Pick up to ``limit`` online peers to send the target's magic packet.

    Candidates are the hosts a peer could be (the caller has already limited
    them to those that can run a task and are online); this ranks them: same
    site first, then most recently seen, and keeps the ``limit`` best."""
    wakeables = _target_wakeables(target.interfaces)
    if not wakeables:
        return Selection(reason=NO_MAC)

    target_known = any(w["network"] is not None or w["address"] is not None for w in wakeables)
    if not target_known and _address(target.ip_address) is None:
        return Selection(reason=NO_SUBNET)

    wol_peers = [p for p in candidates
                 if p.host_id != target.host_id and "wol_sender" in (p.features or ())]
    if not wol_peers:
        return Selection(reason=NO_WOL_AGENT)

    chosen: list[tuple[Peer, dict]] = []
    for peer in wol_peers:
        hit = _shared(target, wakeables, peer)
        if hit is None:
            continue
        mac, broadcast = hit
        chosen.append((peer, {"mac": mac, "broadcast": broadcast, "port": WOL_PORT}))
    if not chosen:
        return Selection(reason=NO_SHARED_SUBNET)

    def rank(item):
        peer = item[0]
        same_site = 0 if (target.site_id is not None and peer.site_id == target.site_id) else 1
        seen = peer.last_seen.timestamp() if peer.last_seen is not None else 0.0
        return (same_site, -seen)

    chosen.sort(key=rank)
    return Selection(peers=chosen[:limit])


#: Why a Wake found no peer, phrased for an operator rather than a log line.
_REASON_MESSAGES = {
    NO_MAC: "This host has never reported a MAC address, so there is nothing to wake.",
    NO_SUBNET: "This host has never reported a subnet, so no peer can be matched to its network.",
    NO_WOL_AGENT: "No online agent advertises wol_sender — a peer needs agent 2027.1 to send the packet.",
    NO_SHARED_SUBNET: "No online agent with the wol_sender feature shares this host's subnet.",
}


def reason_message(code: str | None) -> str:
    return _REASON_MESSAGES.get(code or "", "No agent was available to send the wake packet.")
