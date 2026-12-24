"""``wake_on_lan``: hand a sleeping machine its magic packet.

The agent does not wake itself — it wakes a peer on its own subnet, on the
server's instruction (2027.1 wol.1a). The server picks peers by the target's
last known subnet, so the broadcast address arrives as a parameter rather than
being guessed from this machine's interfaces; an explicit directed broadcast
is also what actually reaches a sleeping NIC on a managed network.

Harmless by design: the packet is 102 public bytes to a UDP port, addressed by
a MAC its owner published, and a machine not configured to wake ignores it.
So no opt-in flag gates it — an ordinary allowlistable action.

The socket module attribute is looked up through this module's ``socket`` name
so tests can patch it; the sleep between sends goes through ``_sleep`` for the
same reason. The packet bytes themselves live in ``vigil_agent.wol``, a leaf
with no executor import — importing ``ActionOutput`` here is safe only because
the executor re-enters this module part-initialised, exactly as ``power.py``'s
command-seam comment describes, so the leaf keeps byte tests runnable without
the dispatcher.
"""

from __future__ import annotations

import ipaddress
import re
import socket
import time

from .. import wol as _packet
from ..config import AgentConfig


def _output(text: str, data: dict):
    """``executor.ActionOutput``, resolved at call time (see the module
    docstring: a module-scope import of it deadlocks this cycle)."""
    from .. import executor

    return executor.ActionOutput(text, data)


SEND_COUNT = _packet.SEND_COUNT
SEND_INTERVAL_SECONDS = _packet.SEND_INTERVAL_SECONDS
DEFAULT_PORT = _packet.DEFAULT_PORT

_parse_mac = _packet.parse_mac


def _magic_packet(mac) -> bytes:
    return _packet.magic_packet(mac)


def _parse_broadcast(value) -> str:
    """A directed IPv4 broadcast address, or a ValueError.

    Deliberately not "any host": this action's whole point is a link-local
    broadcast, and a hostname would send 102 magic bytes wherever DNS put the
    name. The empty string and 255.255.255.255 are refused too — on some
    stacks that goes out no interface at all, which is indistinguishable from
    a NIC that will not wake.
    """
    text = str(value if value is not None else "").strip()
    try:
        ip = ipaddress.ip_address(text)
    except ValueError:
        raise ValueError(f"broadcast must be an IPv4 address, got {text!r}") from None
    if ip.version != 4 or ip.is_unspecified or ip == ipaddress.IPv4Address("255.255.255.255"):
        raise ValueError(f"broadcast must be a directed IPv4 broadcast address, got {text!r}")
    return str(ip)


def _parse_port(value) -> int:
    raw = DEFAULT_PORT if value is None or str(value).strip() == "" else value
    try:
        port = int(str(raw).strip())
    except (TypeError, ValueError):
        raise ValueError(f"port must be between 1 and 65535, got {raw!r}") from None
    if not 1 <= port <= 65535:
        raise ValueError(f"port must be between 1 and 65535, got {raw!r}")
    return port


def _sleep(seconds: float) -> None:
    time.sleep(seconds)


def _send(packet: bytes, address: str, port: int) -> None:
    """Broadcast the packet ``SEND_COUNT`` times. Raises RuntimeError on failure."""
    try:
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    except OSError as exc:
        raise RuntimeError(f"cannot open a UDP socket for wake_on_lan: {exc}") from exc
    try:
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_BROADCAST, 1)
        for attempt in range(SEND_COUNT):
            if attempt:
                _sleep(SEND_INTERVAL_SECONDS)
            try:
                sock.sendto(packet, (address, port))
            except OSError as exc:
                raise RuntimeError(
                    f"wake_on_lan send to {address}:{port} failed: {exc}") from exc
    finally:
        sock.close()


def _wake_on_lan(params: dict, _config: AgentConfig) -> str:
    mac = _parse_mac(params.get("mac"))
    address = _parse_broadcast(params.get("broadcast"))
    port = _parse_port(params.get("port"))

    _send(_magic_packet(mac), address, port)
    canonical = ":".join(re.findall(r"..", mac.hex()))
    return _output(
        f"Sent {SEND_COUNT} magic packets for {canonical} to {address}:{port}",
        {"mac": canonical, "broadcast": address, "port": port, "sent": SEND_COUNT})
