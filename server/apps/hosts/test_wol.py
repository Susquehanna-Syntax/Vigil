"""Wake-on-LAN through a peer agent (2027.1 wol.1b): the pure peer picker and
the ``wake`` endpoint that uses it.

The picker reads only the rows an agent already reported (MAC, IPv4, prefix,
broadcast) and the feature string it advertises, so it is exercised here on
plain in-memory peers; the endpoint wires that picker to real hosts and to the
signed task it queues on the winner.
"""
from datetime import timedelta

from django.contrib.auth import get_user_model
from django.test import TestCase
from django.utils.timezone import now
from rest_framework.test import APIClient

from apps.accounts.models import Role, UserProfile
from apps.hosts.models import Host, HostInventory
from apps.hosts.wol import Peer, select_peers
from apps.tasks.models import Task


def iface(name="eth0", mac="aa:bb:cc:dd:ee:ff", ipv4="10.0.0.5", prefix=24, broadcast=None):
    return {"name": name, "mac": mac, "ipv4": ipv4, "prefix": prefix, "broadcast": broadcast}


def peer(host_id, *, site_id=None, last_seen=None, wol=True, ifaces=None, ip=None):
    return Peer(host_id=host_id, hostname=f"host-{host_id}", site_id=site_id,
                last_seen=last_seen, features=("wol_sender",) if wol else (),
                interfaces=tuple(ifaces if ifaces is not None else [iface()]),
                ip_address=ip)


class PeerSelectionTests(TestCase):
    def test_only_wol_sender_peers_sharing_the_subnet_are_chosen(self):
        target = peer("t", ifaces=[iface(mac="11:22:33:44:55:66", ipv4="10.0.0.9", prefix=24)])
        same = peer("p1", ifaces=[iface(ipv4="10.0.0.10", prefix=24)], last_seen=now())
        elsewhere = peer("p2", ifaces=[iface(ipv4="192.168.5.5", prefix=24)], last_seen=now())
        no_feature = peer("p3", wol=False, ifaces=[iface(ipv4="10.0.0.11", prefix=24)], last_seen=now())

        sel = select_peers(target, [same, elsewhere, no_feature])

        self.assertEqual([p.host_id for p, _params in sel.peers], ["p1"])
        self.assertIsNone(sel.reason)
        self.assertEqual(sel.peers[0][1], {"mac": "11:22:33:44:55:66",
                                           "broadcast": "10.0.0.255", "port": 9})

    def test_the_directed_broadcast_is_computed_when_the_agent_gave_none(self):
        target = peer("t", ifaces=[iface(mac="11:22:33:44:55:66", ipv4="10.20.30.40", prefix=24)])
        sel = select_peers(target, [peer("p1", ifaces=[iface(ipv4="10.20.30.1", prefix=24)])])
        self.assertEqual(sel.peers[0][1]["broadcast"], "10.20.30.255")

    def test_a_reported_broadcast_never_aims_the_packet_off_the_subnet(self):
        # The target's own report decides nothing about where a peer sends UDP:
        # an address elsewhere, or a single host on the subnet, is replaced by
        # the subnet's real broadcast.
        for reported in ("8.8.8.8", "10.0.0.254", "10.0.0.255"):
            with self.subTest(reported):
                target = peer("t", ifaces=[iface(mac="11:22:33:44:55:66", ipv4="10.0.0.9",
                                                 prefix=24, broadcast=reported)])
                sel = select_peers(target, [peer("p1", ifaces=[iface(ipv4="10.0.0.1", prefix=24)])])
                self.assertEqual(sel.peers[0][1]["broadcast"], "10.0.0.255")

    def test_a_wide_target_prefix_cannot_widen_the_broadcast(self):
        # The target claims 10.0.0.9/1: its "network" holds the peer, but the
        # peer is on a /24, so the packet stays on that /24 — never
        # 127.255.255.255 or a /8 sweep.
        for prefix in (1, 8):
            with self.subTest(prefix):
                target = peer("t", ifaces=[iface(mac="11:22:33:44:55:66", ipv4="10.0.0.9",
                                                 prefix=prefix)])
                sel = select_peers(target, [peer("p1", ifaces=[iface(ipv4="10.0.0.1", prefix=24)])])
                self.assertEqual(sel.peers[0][1]["broadcast"], "10.0.0.255")

    def test_no_broadcast_on_a_wide_or_point_to_point_subnet(self):
        # Neither side on an ordinary LAN: nothing is sent at all.
        for prefix in (8, 31, 32):
            with self.subTest(prefix):
                target = peer("t", ifaces=[iface(mac="11:22:33:44:55:66", ipv4="10.0.0.9",
                                                 prefix=prefix)])
                sel = select_peers(target, [peer("p1", ifaces=[iface(ipv4="10.0.0.1",
                                                                     prefix=prefix)])])
                self.assertEqual(sel.peers, [])

    def test_same_site_beats_the_more_recently_seen(self):
        target = peer("t", site_id="s1", last_seen=None,
                      ifaces=[iface(ipv4="10.0.0.9", prefix=24)])
        same_site_old = peer("a", site_id="s1", last_seen=now() - timedelta(hours=3),
                             ifaces=[iface(ipv4="10.0.0.1", prefix=24)])
        other_site_new = peer("b", site_id="s2", last_seen=now(),
                              ifaces=[iface(ipv4="10.0.0.2", prefix=24)])

        sel = select_peers(target, [other_site_new, same_site_old])
        self.assertEqual([p.host_id for p, _ in sel.peers], ["a", "b"])

    def test_most_recently_seen_wins_within_a_site(self):
        target = peer("t", site_id="s1", ifaces=[iface(ipv4="10.0.0.9", prefix=24)])
        older = peer("a", site_id="s1", last_seen=now() - timedelta(hours=5),
                     ifaces=[iface(ipv4="10.0.0.1", prefix=24)])
        fresher = peer("b", site_id="s1", last_seen=now() - timedelta(minutes=5),
                       ifaces=[iface(ipv4="10.0.0.2", prefix=24)])

        sel = select_peers(target, [older, fresher])
        self.assertEqual([p.host_id for p, _ in sel.peers], ["b", "a"])

    def test_at_most_three_peers_are_chosen(self):
        target = peer("t", ifaces=[iface(ipv4="10.0.0.9", prefix=24)])
        candidates = [peer(f"p{n}", last_seen=now() - timedelta(minutes=n),
                           ifaces=[iface(ipv4=f"10.0.0.{n + 1}", prefix=24)]) for n in range(5)]
        sel = select_peers(target, candidates)
        self.assertEqual(len(sel.peers), 3)
        self.assertEqual([p.host_id for p, _ in sel.peers], ["p0", "p1", "p2"])

    def test_no_mac_means_nothing_can_be_woken(self):
        target = peer("t", ifaces=[iface(mac="", ipv4="10.0.0.9", prefix=24)])
        sel = select_peers(target, [peer("p1")])
        self.assertEqual(sel.peers, [])
        self.assertEqual(sel.reason, "no_mac")

    def test_no_wol_sender_agent_on_the_network(self):
        target = peer("t", ifaces=[iface(ipv4="10.0.0.9", prefix=24)])
        sel = select_peers(target, [peer("p1", wol=False, ifaces=[iface(ipv4="10.0.0.1", prefix=24)])])
        self.assertEqual(sel.peers, [])
        self.assertEqual(sel.reason, "no_wol_agent")

    def test_wol_sender_agents_but_none_share_the_subnet(self):
        target = peer("t", ifaces=[iface(ipv4="10.0.0.9", prefix=24)])
        sel = select_peers(target, [peer("p1", ifaces=[iface(ipv4="172.16.0.1", prefix=24)])])
        self.assertEqual(sel.peers, [])
        self.assertEqual(sel.reason, "no_shared_subnet")

    def test_the_target_is_never_its_own_peer(self):
        target = peer("t", ifaces=[iface(ipv4="10.0.0.9", prefix=24)])
        sel = select_peers(target, [target])
        self.assertEqual(sel.peers, [])
        self.assertEqual(sel.reason, "no_wol_agent")


class WakeEndpointTests(TestCase):
    def setUp(self):
        self.api = self._client(is_admin=True)

    @staticmethod
    def _client(is_admin=True):
        user = get_user_model().objects.create_user("u" + ("a" if is_admin else "v"))
        UserProfile.objects.create(user=user, role=Role.ADMIN if is_admin else Role.VIEWER)
        client = APIClient()
        client.force_authenticate(user)
        return client

    def _host(self, hostname, *, status, wol=False, interfaces=None):
        host = Host.objects.create(hostname=hostname, agent_token=f"tok-{hostname}" + "0" * 20,
                                   status=status, mode=Host.Mode.MANAGED)
        host.agent_features = ["wol_sender"] if wol else []
        host.save()
        if interfaces is not None:
            HostInventory.objects.create(host=host, interfaces=interfaces)
        return host

    def _target(self, **kw):
        return self._host("sleepy", status=Host.Status.OFFLINE,
                          interfaces=[iface(mac="11:22:33:44:55:66", ipv4="10.0.0.9", prefix=24)], **kw)

    def test_wake_queues_a_task_on_the_online_peer_not_the_target(self):
        target = self._target()
        peer_host = self._host("awake", status=Host.Status.ONLINE, wol=True,
                               interfaces=[iface(ipv4="10.0.0.10", prefix=24)])

        resp = self.api.post(f"/api/v1/hosts/{target.id}/wake/", {}, format="json")

        self.assertEqual(resp.status_code, 200, resp.content)
        body = resp.json()
        self.assertEqual(body["status"], "sent")
        self.assertEqual([v["hostname"] for v in body["via"]], ["awake"])

        task = Task.objects.get()
        self.assertEqual(task.host_id, peer_host.id)
        self.assertEqual(task.action, "wake_on_lan")
        self.assertEqual(task.state, Task.State.PENDING)
        self.assertEqual(task.params, {"mac": "11:22:33:44:55:66", "broadcast": "10.0.0.255", "port": 9})

    def test_at_most_three_peers_are_queued(self):
        target = self._target()
        for n in range(5):
            self._host(f"awake{n}", status=Host.Status.ONLINE, wol=True,
                       interfaces=[iface(ipv4=f"10.0.0.{n + 20}", prefix=24)])

        resp = self.api.post(f"/api/v1/hosts/{target.id}/wake/", {}, format="json")
        self.assertEqual(resp.status_code, 200, resp.content)
        self.assertEqual(len(resp.json()["via"]), 3)
        self.assertEqual(Task.objects.filter(action="wake_on_lan").count(), 3)

    def test_no_peer_explains_why(self):
        target = self._target()  # no online wol_sender host exists
        resp = self.api.post(f"/api/v1/hosts/{target.id}/wake/", {}, format="json")
        self.assertEqual(resp.status_code, 200, resp.content)
        body = resp.json()
        self.assertEqual(body["status"], "no_peer")
        self.assertEqual(body["reason"], "no_wol_agent")
        self.assertIn("2027.1", body["message"])

    def test_a_target_with_no_mac_is_explained(self):
        target = self._host("sleepy", status=Host.Status.OFFLINE,
                            interfaces=[iface(mac="", ipv4="10.0.0.9", prefix=24)])
        self._host("awake", status=Host.Status.ONLINE, wol=True,
                   interfaces=[iface(ipv4="10.0.0.10", prefix=24)])
        resp = self.api.post(f"/api/v1/hosts/{target.id}/wake/", {}, format="json")
        self.assertEqual(resp.status_code, 200, resp.content)
        self.assertEqual(resp.json()["reason"], "no_mac")
        self.assertFalse(Task.objects.exists())

    def test_a_monitor_mode_peer_is_never_asked_to_send(self):
        target = self._target()
        monitor = Host.objects.create(hostname="watcher", agent_token="tok-watcher" + "0" * 20,
                                      status=Host.Status.ONLINE, mode=Host.Mode.MONITOR)
        monitor.agent_features = ["wol_sender"]
        monitor.save()
        HostInventory.objects.create(host=monitor, interfaces=[iface(ipv4="10.0.0.10", prefix=24)])

        resp = self.api.post(f"/api/v1/hosts/{target.id}/wake/", {}, format="json")
        self.assertEqual(resp.json()["reason"], "no_wol_agent")
        self.assertFalse(Task.objects.exists())

    def test_a_viewer_is_refused(self):
        target = self._target()
        self._host("awake", status=Host.Status.ONLINE, wol=True,
                   interfaces=[iface(ipv4="10.0.0.10", prefix=24)])
        viewer = self._client(is_admin=False)
        resp = viewer.post(f"/api/v1/hosts/{target.id}/wake/", {}, format="json")
        self.assertEqual(resp.status_code, 403, resp.content)
        self.assertFalse(Task.objects.exists())


class WakeStaysInsideTheSiteTests(WakeEndpointTests):
    """A peer in another site is never asked, even on an identical subnet."""

    def test_a_peer_in_another_site_is_not_used(self):
        from vigil.testsupport import require_business_module

        require_business_module()
        from apps_business.sites.models import HostSiteAssignment, Site

        west = Site.objects.create(name="West", slug="west-wol")
        east = Site.objects.create(name="East", slug="east-wol")
        target = self._target()
        HostSiteAssignment.objects.create(host=target, site=west)
        other = self._host("other-client", status=Host.Status.ONLINE, wol=True,
                           interfaces=[iface(ipv4="10.0.0.10", prefix=24)])
        HostSiteAssignment.objects.create(host=other, site=east)

        resp = self.api.post(f"/api/v1/hosts/{target.id}/wake/")
        self.assertEqual(resp.status_code, 200)
        self.assertEqual(resp.json()["status"], "no_peer")
        self.assertNotIn("other-client", resp.content.decode())
        self.assertFalse(Task.objects.filter(host=other, action="wake_on_lan").exists())

        same = self._host("same-client", status=Host.Status.ONLINE, wol=True,
                          interfaces=[iface(ipv4="10.0.0.11", prefix=24)])
        HostSiteAssignment.objects.create(host=same, site=west)
        resp = self.api.post(f"/api/v1/hosts/{target.id}/wake/")
        self.assertEqual([v["hostname"] for v in resp.json()["via"]], ["same-client"])
