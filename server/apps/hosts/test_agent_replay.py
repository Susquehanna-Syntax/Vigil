"""A check-in the relay replays after its uplink came back (issue-86).

The relay answers a buffered check-in's reply to nobody, so on the server side it
must not look like the host is there now: no task handoff, no ``last_checkin``,
no status change — its metric samples are the one part that stays worth storing.

This module drives requests through the middleware stack and checks who can make
the server believe a check-in was replayed. The flag's own plumbing is tested
next to the code it travels with: ``forward_headers`` in
``apps/relays/test_link.py``, the gate in ``apps/relays/tests.py``, and the
relay's frame in ``relay/tests/test_app.py``.
"""

from datetime import timedelta

from django.test import TestCase
from django.utils.timezone import now

from apps.alerts.models import Alert
from apps.hosts.models import Host
from apps.metrics.models import MetricPoint
from apps.relays.models import Relay
from apps.relays.trust import link_token
from apps.tasks.models import Task

TOKEN = "r" * 32

#: The offline alert's own message, so this stays tied to the one the beat writes.
OFFLINE_ALERT = "Host offline: web-01 has not checked in for 5+ minutes"


class ReplayedCheckinTests(TestCase):
    def setUp(self):
        self.longMessage = True
        # The remote relay the link's frames come from, and the built-in one
        # off so a plain agent request here cannot look like either case.
        Relay.objects.filter(kind=Relay.Kind.BUILTIN).update(enabled=False)
        self.remote = Relay.objects.create(name="edge", url="https://edge.example.com",
                                           kind=Relay.Kind.REMOTE, enabled=True)
        self.host = Host.objects.create(
            hostname="web-01", agent_token=TOKEN, mode=Host.Mode.MANAGED,
            status=Host.Status.OFFLINE, last_checkin=now() - timedelta(hours=2))
        self.stale_checkin = self.host.last_checkin
        self.task = Task.objects.create(
            host=self.host, action="check_service", params={"service_name": "cron"},
            state=Task.State.PENDING, nonce="nonce-" + "1" * 32)
        self.alert = Alert.objects.create(
            host=self.host, state=Alert.State.FIRING, severity="critical",
            message=OFFLINE_ALERT)

    def _checkin(self, **environ):
        return self.client.post(
            "/api/v1/checkin",
            {"hostname": "web-01", "os": "Debian 13", "reboot_required": True,
             "metrics": [{"category": "cpu", "metric": "usage", "value": 7.5}]},
            content_type="application/json",
            HTTP_AUTHORIZATION=f"Bearer {TOKEN}", **environ)

    def _through_the_link(self, **extra):
        """The headers the dashboard's link stamps on a relayed request."""
        return self._checkin(HTTP_X_VIGIL_LINK=link_token(),
                             HTTP_X_VIGIL_RELAY=str(self.remote.id),
                             HTTP_X_VIGIL_AGENT_IP="198.51.100.9", **extra)

    def _directly(self, **extra):
        """A host that reaches the dashboard itself: the built-in relay on, and
        nothing attesting the request."""
        Relay.objects.filter(kind=Relay.Kind.BUILTIN).update(enabled=True)
        return self._checkin(**extra)

    def _assert_untouched(self):
        """A replay must not change any Host field, ``last_checkin`` included."""
        self.host.refresh_from_db()
        self.assertEqual(self.host.status, Host.Status.OFFLINE)
        self.assertEqual(self.host.last_checkin, self.stale_checkin)
        self.assertEqual(self.host.os, "")
        self.assertFalse(self.host.reboot_required)
        self.task.refresh_from_db()
        self.assertEqual(self.task.state, Task.State.PENDING)
        self.assertIsNone(self.task.dispatched_at)
        self.alert.refresh_from_db()
        self.assertEqual(self.alert.state, Alert.State.FIRING)

    def _assert_live_effect(self):
        """What a live check-in of this very body does: dispatch, come online."""
        self.host.refresh_from_db()
        self.assertEqual(self.host.status, Host.Status.ONLINE)
        self.assertGreater(self.host.last_checkin, self.stale_checkin)
        self.assertEqual(self.host.os, "Debian 13")
        self.assertTrue(self.host.reboot_required)
        self.task.refresh_from_db()
        self.assertEqual(self.task.state, Task.State.DISPATCHED)
        self.assertIsNotNone(self.task.dispatched_at)

    # ------------------------------------------------------- what a replay does

    def test_a_replayed_checkin_stores_its_metrics_and_nothing_else(self):
        resp = self._through_the_link(HTTP_X_VIGIL_REPLAYED="1")
        self.assertEqual(resp.status_code, 200, resp.content)
        body = resp.json()
        self.assertEqual(body["status"], "ok")
        self.assertEqual(body["tasks"], [])
        self.assertEqual(MetricPoint.objects.filter(host=self.host).count(), 1)
        self._assert_untouched()

    def test_a_replay_for_a_host_awaiting_approval_stores_nothing(self):
        self.host.status = Host.Status.PENDING
        self.host.save(update_fields=["status"])
        resp = self._through_the_link(HTTP_X_VIGIL_REPLAYED="1")
        self.assertEqual(resp.status_code, 200, resp.content)
        self.assertEqual(resp.json()["status"], "pending")
        self.assertEqual(MetricPoint.objects.filter(host=self.host).count(), 0)

    def test_the_replay_reply_carries_only_status_and_an_empty_task_list(self):
        """Nobody reads this reply — the relay drops it, and the agent keeps the
        ``{"status": "queued"}`` answer it was given when the check-in was
        buffered — so it stays the two keys a check-in reply is known by, with
        nothing half-built where the signing key and relay list would be."""
        body = self._through_the_link(HTTP_X_VIGIL_REPLAYED="1").json()
        self.assertEqual(sorted(body), ["status", "tasks"])

    # -------------------------------------------------- what a live one still does

    def test_the_same_frame_without_the_header_behaves_as_it_did_before(self):
        resp = self._through_the_link()
        self.assertEqual(resp.status_code, 200, resp.content)
        self.assertEqual(len(resp.json()["tasks"]), 1)
        self._assert_live_effect()

    def test_an_old_relays_frames_look_exactly_like_live_ones(self):
        """Old relay, new server: a relay that predates the marker sends no
        ``replayed`` key at all, so its check-ins keep arriving as they always
        did — dispatched tasks and an online host. The other direction, a new
        relay's frame key and header reaching a server that has never heard of
        either, needs no test of its own: both are one more key on a frame and
        one more header on a request, which the end that predates them ignores
        because it never reads them."""
        resp = self._through_the_link()
        self.assertEqual(resp.status_code, 200, resp.content)
        self.assertEqual(len(resp.json()["tasks"]), 1)
        self._assert_live_effect()

    # ----------------------------------------------------------- who may claim it

    def test_a_direct_agent_that_sends_the_header_is_still_live(self):
        """The link drops every X-Vigil-* the agent wrote before stamping its
        own, so this header can only mean anything when the link stamped it. The
        gate decides that from the attestation, never from the header alone."""
        resp = self._directly(HTTP_X_VIGIL_REPLAYED="1")
        self.assertEqual(resp.status_code, 200, resp.content)
        self.assertEqual(len(resp.json()["tasks"]), 1)
        self._assert_live_effect()

    def test_a_forged_link_sends_the_header_nowhere(self):
        resp = self._directly(HTTP_X_VIGIL_LINK="not-the-token",
                              HTTP_X_VIGIL_RELAY=str(self.remote.id),
                              HTTP_X_VIGIL_AGENT_IP="198.51.100.9",
                              HTTP_X_VIGIL_REPLAYED="1",
                              REMOTE_ADDR="203.0.113.7")
        self.assertEqual(resp.status_code, 200, resp.content)
        self._assert_live_effect()

    def test_a_header_that_is_not_one_is_a_live_checkin(self):
        resp = self._through_the_link(HTTP_X_VIGIL_REPLAYED="yes")
        self.assertEqual(resp.status_code, 200, resp.content)
        self.assertEqual(len(resp.json()["tasks"]), 1)
