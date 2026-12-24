"""The ``wake_on_lan`` action and the interface fields WOL depends on.

Nothing here opens a real socket or really sleeps: the socket factory, the
socket itself and ``time.sleep`` are all mocked, and the magic packet's bytes
are pinned exactly — they are the contract with every NIC's wake logic in the
fleet, and a silently reordered payload is a wake that "succeeds" while doing
nothing. The inventory assertions pin the two fields (broadcast, prefix) the
server needs to pick a same-subnet peer.
"""

import socket
import sys
import tempfile
import unittest
from collections import namedtuple
from pathlib import Path
from unittest.mock import patch

import tests._safety_net  # noqa: F401 — the guard, even when this file is run on its own

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from vigil_agent import netmap
from vigil_agent.actions import wol
from vigil_agent.collector import inventory as inventory_mod
from vigil_agent.config import AgentConfig
from vigil_agent.executor import _HANDLERS
from vigil_agent.features import FEATURES

AF_LINK = netmap._AF_LINK

#: psutil's own row shapes, so attribute access is what the code sees.
Addr = namedtuple("Addr", "family address netmask broadcast ptp")
Stats = namedtuple("Stats", "isup duplex speed mtu flags")


def v4(address, netmask="255.255.255.0", broadcast=None):
    return Addr(socket.AF_INET, address, netmask, broadcast, None)


def mac(address):
    return Addr(AF_LINK, address, None, None, None)


INTERFACES = {
    "eth0": [v4("10.0.0.5", broadcast="10.0.0.255"),
             mac("aa:bb:cc:dd:ee:ff")],
    "wlan0": [v4("192.168.4.20", "255.255.254.0"), mac("11:22:33:44:55:66")],
}
STATS = {"eth0": Stats(True, 2, 1000, 1500, "up"),
         "wlan0": Stats(True, 0, 0, 1500, "up")}


def _config(**kw):
    base = {"server_url": "https://vigil.example.com", "agent_token": "t",
            "mode": "full_control"}
    base.update(kw)
    return AgentConfig(**base)


class FakeSocket:
    """Records every sendto, in order."""

    def __init__(self):
        self.sent = []
        self.options = []
        self.closed = False

    def setsockopt(self, level, opt, value):
        self.options.append((level, opt, value))

    def sendto(self, data, address):
        self.sent.append((data, address))

    def close(self):
        self.closed = True


class _SocketBase(unittest.TestCase):
    """Patches the three seams wol.py touches: the socket factory, the module's
    ``socket`` namespace (for AF_INET/SO_BROADCAST lookups) and ``time.sleep``.
    Nothing here may reach a real network or really wait."""

    def setUp(self):
        self.sock = FakeSocket()
        self.addresses = []
        for patcher in (
            patch.object(wol, "socket", socket),
            patch.object(socket, "socket", lambda *a, **kw: self.sock),
            patch.object(wol, "_sleep", self._record_sleep),
        ):
            patcher.start()
            self.addCleanup(patcher.stop)

    def _record_sleep(self, seconds):
        self.addresses.append(("sleep", seconds))


class MagicPacketTests(_SocketBase):
    def test_packet_bytes_are_exact(self):
        pkt = wol._magic_packet("AA:BB:CC:DD:EE:FF")
        self.assertEqual(pkt, b"\xff" * 6 + bytes.fromhex("aabbccddeeff") * 16)
        self.assertEqual(len(pkt), 102)


class MacValidationTests(_SocketBase):
    def test_colon_dash_and_bare_forms_are_accepted(self):
        for form in ("aa:bb:cc:dd:ee:ff", "AA:BB:CC:DD:EE:FF",
                     "aa-bb-cc-dd-ee-ff", "AABB.CCDD.EEFF", "aabbccddeeff"):
            with self.subTest(mac=form):
                self.assertEqual(wol._magic_packet(form),
                                 b"\xff" * 6 + bytes.fromhex("aabbccddeeff") * 16)

    def test_bad_lengths_and_non_hex_are_refused(self):
        for bad in ("", "aa:bb:cc:dd:ee", "aa:bb:cc:dd:ee:ff:00", "aabbccddee",
                    "gg:hh:ii:jj:kk:ll", "aa:bb:cc:dd:ee:zz", "10.0.0.5",
                    "aa bb cc dd ee ff", True):
            with self.subTest(mac=bad), self.assertRaises(ValueError):
                wol._wake_on_lan({"mac": bad, "broadcast": "10.0.0.255"}, _config())

    def test_mixed_separators_are_refused(self):
        for bad in ("aa:bb-cc:dd:ee:ff", "aa-bb:cc-dd:ee-ff"):
            with self.subTest(mac=bad), self.assertRaises(ValueError):
                wol._wake_on_lan({"mac": bad, "broadcast": "10.0.0.255"}, _config())

    def test_missing_mac_is_refused(self):
        with self.assertRaises(ValueError):
            wol._wake_on_lan({"broadcast": "10.0.0.255"}, _config())


class SendTests(_SocketBase):
    def test_three_sends_100_ms_apart_to_the_given_broadcast(self):
        out = wol._wake_on_lan({"mac": "aa:bb:cc:dd:ee:ff",
                                "broadcast": "10.0.0.255"}, _config())
        pkt = b"\xff" * 6 + bytes.fromhex("aabbccddeeff") * 16
        self.assertEqual(self.sock.sent, [(pkt, ("10.0.0.255", 9))] * 3)
        # The two sleeps between the three sends; none after the last.
        self.assertEqual([s for k, s in self.addresses if k == "sleep"],
                         [wol.SEND_INTERVAL_SECONDS] * 2)
        self.assertTrue(self.sock.closed)
        self.assertIn("10.0.0.255", out)

    def test_port_override_reaches_every_send(self):
        wol._wake_on_lan({"mac": "aa:bb:cc:dd:ee:ff",
                          "broadcast": "192.168.4.255", "port": 7}, _config())
        self.assertEqual([addr for _, addr in self.sock.sent],
                         [("192.168.4.255", 7)] * 3)

    def test_broadcast_socket_option_is_set(self):
        wol._wake_on_lan({"mac": "aa:bb:cc:dd:ee:ff",
                          "broadcast": "10.0.0.255"}, _config())
        self.assertIn((socket.SOL_SOCKET, socket.SO_BROADCAST, 1),
                      self.sock.options)

    def test_broadcast_must_be_a_real_ipv4_address(self):
        for bad in ("", "not-a-host", "fe80::1", "10.0.0.999"):
            with self.subTest(broadcast=bad), self.assertRaises(ValueError):
                wol._wake_on_lan({"mac": "aa:bb:cc:dd:ee:ff", "broadcast": bad},
                                 _config())
        self.assertEqual(self.sock.sent, [])

    def test_port_out_of_range_is_refused_before_anything_is_sent(self):
        for bad in (0, 70000, "abc"):
            with self.subTest(port=bad), self.assertRaises(ValueError):
                wol._wake_on_lan({"mac": "aa:bb:cc:dd:ee:ff",
                                  "broadcast": "10.0.0.255", "port": bad},
                                 _config())
        self.assertEqual(self.sock.sent, [])

    def test_a_send_failure_raises_runtime_error(self):
        self.sock.sent = []
        with patch.object(socket, "socket", lambda *a, **kw: self.sock), \
                patch.object(FakeSocket, "sendto",
                             side_effect=OSError("network is down")), \
                self.assertRaises(RuntimeError) as ctx:
            wol._wake_on_lan({"mac": "aa:bb:cc:dd:ee:ff",
                              "broadcast": "10.0.0.255"}, _config())
        self.assertIn("network is down", str(ctx.exception))
        self.assertTrue(self.sock.closed, "the socket closes even on failure")


class FeatureAndWiringTests(unittest.TestCase):
    def test_the_agent_advertises_wol_sender(self):
        self.assertIn("wol_sender", FEATURES)

    def test_the_executor_routes_wake_on_lan(self):
        self.assertIs(_HANDLERS["wake_on_lan"], wol._wake_on_lan)

    def test_it_is_allowlistable_and_harmless_by_default(self):
        # Like reboot: managed agents need it named; full_control runs it. It
        # is NOT in the never-allowlistable set — waking a peer is harmless.
        full = AgentConfig(server_url="https://vigil.example.com",
                           agent_token="t" * 40, mode="full_control")
        self.assertTrue(full.task_allowed("wake_on_lan"))
        managed = AgentConfig(server_url="https://vigil.example.com",
                              agent_token="t" * 40, mode="managed",
                              allowlist={"wake_on_lan"})
        self.assertTrue(managed.task_allowed("wake_on_lan"))
        plain = AgentConfig(server_url="https://vigil.example.com",
                            agent_token="t" * 40, mode="managed",
                            allowlist=set())
        self.assertFalse(plain.task_allowed("wake_on_lan"))


class NetmapInterfaceTests(unittest.TestCase):
    def _collect(self, addrs=INTERFACES):
        with patch.object(netmap.psutil, "net_if_addrs", return_value=addrs), \
                patch.object(netmap.psutil, "net_if_stats", return_value=STATS), \
                patch.object(netmap.psutil, "net_connections",
                             side_effect=netmap.psutil.AccessDenied(1, "denied")):
            return netmap.collect_network()

    def test_ipv4_rows_carry_prefix_and_broadcast(self):
        eth0 = self._collect()["interfaces"][0]
        self.assertEqual(eth0["mac"], "aa:bb:cc:dd:ee:ff")
        self.assertEqual(eth0["addrs"][0],
                         {"family": "ipv4", "address": "10.0.0.5", "prefix": 24,
                          "broadcast": "10.0.0.255"})

    def test_broadcast_is_derived_from_address_and_prefix_when_absent(self):
        # Some platforms report no broadcast row; the /23 still has one.
        wlan0 = self._collect()["interfaces"][1]
        self.assertEqual(wlan0["addrs"][0],
                         {"family": "ipv4", "address": "192.168.4.20",
                            "prefix": 23, "broadcast": "192.168.5.255"})


class InventoryInterfaceTests(unittest.TestCase):
    def _collect(self):
        with patch.object(inventory_mod.psutil, "net_if_addrs",
                          return_value=INTERFACES):
            return inventory_mod._read_interfaces()

    def test_inventory_carries_mac_ipv4_prefix_and_broadcast(self):
        self.assertEqual(self._collect(), [
            {"name": "eth0", "mac": "aa:bb:cc:dd:ee:ff", "ipv4": "10.0.0.5",
             "prefix": 24, "broadcast": "10.0.0.255"},
            {"name": "wlan0", "mac": "11:22:33:44:55:66", "ipv4": "192.168.4.20",
             "prefix": 23, "broadcast": "192.168.5.255"},
        ])

    def test_collect_inventory_includes_interfaces(self):
        with patch.object(inventory_mod.psutil, "net_if_addrs",
                          return_value=INTERFACES), \
                patch("tempfile.TemporaryDirectory",
                      side_effect=lambda: tempfile.TemporaryDirectory()):
            inv = inventory_mod.collect_inventory()
        self.assertEqual([i["name"] for i in inv["interfaces"]],
                         ["eth0", "wlan0"])
        self.assertTrue(all(i["broadcast"] for i in inv["interfaces"]))


if __name__ == "__main__":
    unittest.main()
