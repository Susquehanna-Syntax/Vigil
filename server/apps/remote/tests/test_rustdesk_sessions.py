"""The RustDesk session broker (issue #97 phase 2).

A technician asks for a session and gets a one-time id and password once; the
end user's consent is the only door from there, and the agent — not the
browser, not the relay — is the only thing that may open it. Every step is
written down, and the password exists in plaintext exactly twice: in the create
response and in the signed ticket.
"""

import base64
import hashlib
from datetime import timedelta
from unittest.mock import patch

from django.contrib.auth import get_user_model
from django.test import TestCase, override_settings
from django.utils.timezone import now
from nacl.public import SealedBox
from nacl.signing import SigningKey
from rest_framework.test import APIClient

from apps.accounts.models import Role, UserProfile
from apps.hosts.models import Host
from vigil.testsupport import require_business_module

from ..bus import WAKE_KEY, peek
from ..models import RustdeskSession
from ..rustdesk import expire_due
from ..tickets import KINDS, verify_ticket

# Exercises core with the Business apps; a source checkout has none.
require_business_module()
from apps_business.audits.models import AuditEvent  # noqa: E402
from apps_business.sites.models import (  # noqa: E402
    HostSiteAssignment,
    Site,
    UserSiteRole,
)

#: Not a real host: the wake queue is keyed by id and nothing here dials it.
AGENT_TOKEN = "a" * 64
OTHER_AGENT_TOKEN = "b" * 64

RELAY = {"RUSTDESK_RELAY_HOST": "rd.example.com", "RUSTDESK_RELAY_KEY": "relay-public-key"}
ENABLED = override_settings(RUSTDESK_ENABLED=True, **RELAY)

#: The key the hosts here sign with; the ticket's password is encrypted to it.
AGENT_KEY = SigningKey.generate()
AGENT_PUBKEY = base64.b64encode(bytes(AGENT_KEY.verify_key)).decode()


def make_user(username: str, role=str) -> get_user_model():
    user = get_user_model().objects.create_user(username=username, password="pw")
    UserProfile.objects.create(user=user, role=role)
    # Enrolled, so the 2FA gate passes; the code itself is waved through
    # (TWO_FACTOR_OK) except in RustdeskSecondFactorTests, which checks it.
    from .test_start import enroll_totp

    enroll_totp(user)
    return user


#: A real code may be used once per 30 seconds, and most tests here create
#: several sessions; the gate's own tests are in RustdeskSecondFactorTests.
TWO_FACTOR_OK = patch("apps.remote.rustdesk.require_totp_confirmation", return_value=None)


class CodeWavedThrough:
    """Mixin: TWO_FACTOR_OK for the whole class, setUp included."""

    @classmethod
    def setUpClass(cls):
        super().setUpClass()
        TWO_FACTOR_OK.start()

    @classmethod
    def tearDownClass(cls):
        TWO_FACTOR_OK.stop()
        super().tearDownClass()


def events(action: str):
    return AuditEvent.objects.filter(action=action)


def transitions():
    """The transition trail, oldest first: a state machine is only proved by
    the order its steps were written in."""
    return events("remote.rustdesk_transition").order_by("created_at")


def refusal_rows():
    return events("remote.session_refused")


@ENABLED
@override_settings(VIGIL_SESSION_BUS="memory")
class CreateRustdeskSessionTests(CodeWavedThrough, TestCase):
    def setUp(self):
        self.client = APIClient()
        self.host = Host.objects.create(
            hostname="desk-host", agent_token=AGENT_TOKEN,
            status=Host.Status.ONLINE, mode=Host.Mode.MANAGED,
            agent_features=["rustdesk"], agent_pubkey=AGENT_PUBKEY)
        self.admin = make_user("root", Role.ADMIN)
        self.client.force_authenticate(self.admin)

    def post(self, host=None):
        return self.client.post("/api/v1/remote/rustdesk/sessions/",
                                {"host": str(host or self.host.id)}, format="json")

    # -- the gates ---------------------------------------------------------

    @override_settings(RUSTDESK_ENABLED=False)
    def test_a_disabled_instance_refuses_and_sends_no_ticket(self):
        resp = self.post()
        self.assertEqual(resp.status_code, 409, resp.content)
        self.assertIn("rustdesk", resp.json()["error"].lower())
        self.assertEqual(RustdeskSession.objects.count(), 0)
        self.assertEqual(peek(WAKE_KEY.format(host_id=self.host.id)), [])
        rows = refusal_rows()
        self.assertEqual(rows.count(), 1)
        self.assertIn("not enabled", rows.get().detail["reason"])

    def test_a_host_without_the_feature_is_refused_and_no_ticket_is_sent(self):
        Host.objects.filter(pk=self.host.pk).update(agent_features=[])
        resp = self.post()
        self.assertEqual(resp.status_code, 409, resp.content)
        self.assertIn("rustdesk", resp.json()["error"].lower())
        self.assertEqual(RustdeskSession.objects.count(), 0)
        self.assertEqual(peek(WAKE_KEY.format(host_id=self.host.id)), [])
        self.assertIn("agent", refusal_rows().get().detail["reason"])

    def test_no_session_without_a_relay_or_a_key_to_encrypt_to(self):
        with self.settings(RUSTDESK_RELAY_KEY=""):
            self.assertIn("relay", self.post().json()["error"])
        Host.objects.filter(pk=self.host.pk).update(agent_pubkey="")
        resp = self.post()
        self.assertEqual(resp.status_code, 409)
        self.assertIn("signing key", resp.json()["error"])
        self.assertEqual(RustdeskSession.objects.count(), 0)

    def test_a_viewer_cannot_open_a_desktop(self):
        self.client.force_authenticate(make_user("watcher", Role.VIEWER))
        resp = self.post()
        self.assertEqual(resp.status_code, 403)
        self.assertEqual(RustdeskSession.objects.count(), 0)
        self.assertEqual(refusal_rows().count(), 1)

    def test_a_monitor_mode_host_is_out_of_reach(self):
        Host.objects.filter(pk=self.host.pk).update(mode=Host.Mode.MONITOR)
        resp = self.post()
        self.assertEqual(resp.status_code, 400)
        self.assertEqual(RustdeskSession.objects.count(), 0)

    def test_an_anonymous_caller_gets_nothing(self):
        self.client.force_authenticate(None)
        self.assertIn(self.post().status_code, (401, 403))

    def test_an_id_that_is_not_a_host_is_answered_as_not_found(self):
        # Not a 500: the id comes from a request body, and a typo there must
        # not read as a server fault (same rule the Connect menu follows).
        for bad in ("not-a-uuid", ["1", "2"], {"wild": "card"}):
            resp = self.client.post("/api/v1/remote/rustdesk/sessions/",
                                    {"host": bad}, format="json")
            self.assertEqual(resp.status_code, 404, (bad, resp.content))
        self.assertEqual(RustdeskSession.objects.count(), 0)

    def test_a_host_in_another_site_is_not_found_rather_than_denied(self):
        body = self.post().json()
        elsewhere = Site.objects.create(name="Elsewhere", slug="elsewhere")
        HostSiteAssignment.objects.create(host=self.host, site=elsewhere)
        west = make_user("west", Role.VIEWER)
        UserSiteRole.objects.create(user=west,
                                    site=Site.objects.create(name="West", slug="west"),
                                    role=Role.ADMIN)
        self.client.force_authenticate(west)
        resp = self.post()
        self.assertEqual(resp.status_code, 404, resp.content)
        resp = self.client.get(f"/api/v1/remote/rustdesk/sessions/{body['id']}/")
        self.assertEqual(resp.status_code, 404, resp.content)
        resp = self.client.post(f"/api/v1/remote/rustdesk/sessions/{body['id']}/end/")
        self.assertEqual(resp.status_code, 404, resp.content)
        self.assertEqual(
            RustdeskSession.objects.get(pk=body["id"]).state,
            RustdeskSession.State.CONSENT_PENDING)

    def test_the_row_answers_for_its_ticket_from_the_moment_it_goes_out(self):
        # An agent that acts on the ticket the instant it lands must be heard:
        # the row has to be waiting for that report before anything reaches it,
        # or the one report that matters comes back as a conflict and the
        # consent is lost while the end user believes they granted it.
        seen = {}

        def deliver(key, item):
            row = RustdeskSession.objects.order_by("-created_at").first()
            seen["at_push"] = row.state
            seen["report"] = self.client.post(
                f"/api/v1/agent/rustdesk/sessions/{row.pk}/state/",
                {"state": "consented"}, format="json",
                HTTP_AUTHORIZATION=f"Bearer {AGENT_TOKEN}")

        with patch("apps.remote.rustdesk.bus.push_sync", side_effect=deliver):
            resp = self.post()

        self.assertEqual(resp.status_code, 201, resp.content)
        self.assertEqual(seen["at_push"], RustdeskSession.State.CONSENT_PENDING)
        self.assertEqual(seen["report"].status_code, 200, seen["report"].content)
        self.assertEqual(
            RustdeskSession.objects.get(pk=resp.json()["id"]).state,
            RustdeskSession.State.CONSENTED)

    # -- the one-time credentials -------------------------------------------

    def test_create_returns_a_nine_digit_id_and_a_password_once(self):
        resp = self.post()
        self.assertEqual(resp.status_code, 201, resp.content)
        body = resp.json()
        self.assertRegex(body["session_id"], r"^[1-9][0-9]{8}$")
        self.assertGreaterEqual(len(body["password"]), 8)
        self.assertEqual(body["state"], "consent_pending")

        session = RustdeskSession.objects.get(pk=body["id"])
        self.assertEqual(session.session_id, body["session_id"])
        # Only the SHA-256 survives the request.
        self.assertEqual(session.password_hash,
                         hashlib.sha256(body["password"].encode()).hexdigest())
        self.assertNotIn(body["password"], str(session.__dict__))
        self.assertEqual(session.state, RustdeskSession.State.CONSENT_PENDING)
        self.assertEqual(session.requested_by_id, self.admin.id)
        self.assertIsNotNone(session.expires_at)
        self.assertGreater(session.expires_at, now())

    def test_the_row_shows_the_credentials_to_nobody_afterwards(self):
        body = self.post().json()
        resp = self.client.get(f"/api/v1/remote/rustdesk/sessions/{body['id']}/")
        self.assertEqual(resp.status_code, 200, resp.content)
        self.assertNotIn(body["password"], resp.content.decode())
        self.assertNotIn("password", resp.json())
        self.assertEqual(resp.json()["state"], "consent_pending")
        self.assertEqual(resp.json()["session_id"], body["session_id"])

    def test_the_create_and_status_responses_match_the_api_schema(self):
        from vigil.schema_check import assert_shape

        from ..api_schema import (
            RustdeskSessionCreatedSerializer,
            RustdeskSessionStatusSerializer,
        )

        created = self.post().json()
        assert_shape(self, created, RustdeskSessionCreatedSerializer)
        status_body = self.client.get(
            f"/api/v1/remote/rustdesk/sessions/{created['id']}/").json()
        assert_shape(self, status_body, RustdeskSessionStatusSerializer)

    def test_the_wake_ticket_carries_the_credentials_and_is_bound_to_the_agent(self):
        body = self.post().json()
        session = RustdeskSession.objects.get(pk=body["id"])

        queue = peek(WAKE_KEY.format(host_id=self.host.id))
        self.assertEqual(len(queue), 1)
        ticket = verify_ticket(queue[0], agent_token=AGENT_TOKEN)
        self.assertEqual(ticket["kind"], "rustdesk")
        self.assertEqual(ticket["sid"], str(session.id))
        self.assertEqual(ticket["rd_id"], session.session_id)
        self.assertEqual((ticket["rd_relay"], ticket["rd_key"], ticket["rd_by"]),
                         ("rd.example.com", "relay-public-key", "root"))
        # A relay carries this ticket: it can read it, but not the password.
        self.assertNotIn(body["password"], str(queue))
        box = SealedBox(AGENT_KEY.to_curve25519_private_key())
        self.assertEqual(box.decrypt(base64.b64decode(ticket["rd_password_sealed"])).decode(),
                         body["password"])
        # Nor can it hand the ticket to another agent.
        with self.assertRaises(ValueError):
            verify_ticket(queue[0], agent_token=OTHER_AGENT_TOKEN)

    def test_rustdesk_is_a_ticket_kind_the_agent_channel_accepts(self):
        self.assertIn("rustdesk", KINDS)

    def test_every_request_is_written_down(self):
        body = self.post().json()
        rows = events("remote.rustdesk_requested")
        self.assertEqual(rows.count(), 1)
        detail = rows.get().detail
        self.assertEqual(detail["session"], body["id"])
        self.assertEqual(rows.get().target, "desk-host")


@ENABLED
@override_settings(VIGIL_SESSION_BUS="memory")
class AgentStateTests(CodeWavedThrough, TestCase):
    """The agent reports consent and connection state; nothing else may."""

    def setUp(self):
        self.client = APIClient()
        self.host = Host.objects.create(
            hostname="desk-host", agent_token=AGENT_TOKEN,
            status=Host.Status.ONLINE, mode=Host.Mode.MANAGED,
            agent_features=["rustdesk"], agent_pubkey=AGENT_PUBKEY)
        self.other = Host.objects.create(
            hostname="elsewhere", agent_token=OTHER_AGENT_TOKEN,
            status=Host.Status.ONLINE, mode=Host.Mode.MANAGED,
            agent_features=["rustdesk"], agent_pubkey=AGENT_PUBKEY)
        self.admin = make_user("root", Role.ADMIN)
        self.client.force_authenticate(self.admin)
        self.body = self.client.post("/api/v1/remote/rustdesk/sessions/",
                                     {"host": str(self.host.id)}, format="json").json()
        self.session = RustdeskSession.objects.get(pk=self.body["id"])

    def report(self, state, token=AGENT_TOKEN, host=None, reason=None):
        payload = {"state": state}
        if reason:
            payload["reason"] = reason
        sid = (host if host is not None else self.session).pk
        return self.client.post(f"/api/v1/agent/rustdesk/sessions/{sid}/state/",
                                payload, format="json",
                                HTTP_AUTHORIZATION=f"Bearer {token}")

    def state(self):
        return RustdeskSession.objects.get(pk=self.session.pk).state

    def test_the_end_user_consents_and_the_technician_connects(self):
        for state, expected in (("consented", RustdeskSession.State.CONSENTED),
                                ("connected", RustdeskSession.State.CONNECTED),
                                ("ended", RustdeskSession.State.ENDED)):
            resp = self.report(state)
            self.assertEqual(resp.status_code, 200, (state, resp.content))
            self.assertEqual(resp.json()["state"], expected)
            self.assertEqual(self.state(), expected)

        ended = RustdeskSession.objects.get(pk=self.session.pk)
        self.assertIsNotNone(ended.ended_at)
        self.assertEqual(
            [(row.detail["from"], row.detail["to"]) for row in transitions()],
            [("consent_pending", "consented"), ("consented", "connected"),
             ("connected", "ended")])

    def test_a_session_ends_when_the_host_reports_it_ended(self):
        self.report("consented")
        self.report("connected")
        self.report("ended", reason="user closed the session")
        ended = RustdeskSession.objects.get(pk=self.session.pk)
        self.assertEqual(ended.state, RustdeskSession.State.ENDED)
        self.assertEqual(ended.end_reason, "user closed the session")

    def test_the_end_user_can_refuse(self):
        resp = self.report("refused", reason="user clicked Decline")
        self.assertEqual(resp.status_code, 200, resp.content)
        self.assertEqual(self.state(), RustdeskSession.State.REFUSED)
        self.assertEqual(transitions().get().detail["reason"], "user clicked Decline")

    def test_connecting_before_the_end_user_consents_is_refused(self):
        resp = self.report("connected")
        self.assertEqual(resp.status_code, 409, resp.content)
        self.assertEqual(self.state(), RustdeskSession.State.CONSENT_PENDING)
        self.assertEqual(transitions().count(), 0)

    def test_the_end_user_can_change_their_mind_before_anyone_connects(self):
        self.assertEqual(self.report("ended").status_code, 409)     # nothing agreed yet
        self.report("consented")
        self.assertEqual(self.report("ended").status_code, 200)
        self.assertEqual(self.state(), RustdeskSession.State.ENDED)

    def test_running_asks_for_the_state_and_changes_nothing(self):
        self.report("consented")
        self.assertEqual(self.report("running").json(), {"state": "consented"})
        self.assertEqual(transitions().count(), 1)
        self.client.post(f"/api/v1/remote/rustdesk/sessions/{self.session.pk}/end/")
        self.assertEqual(self.report("running").json(), {"state": "ended"})

    def test_a_host_that_is_no_longer_trusted_loses_its_session(self):
        from apps.hosts import agent_keys

        self.report("consented")
        self.report("connected")
        agent_keys.revoke(self.host.pk)
        self.assertEqual(self.state(), RustdeskSession.State.ENDED)
        self.assertIn(self.report("running").status_code, (401, 403))

    def test_a_silent_agent_does_not_keep_a_session_open(self):
        self.report("consented")
        self.report("connected")
        self.assertEqual(expire_due(now() + timedelta(minutes=2)), 0)
        self.assertEqual(expire_due(now() + timedelta(minutes=4)), 1)
        self.assertEqual(self.state(), RustdeskSession.State.ENDED)

    def test_a_terminal_session_answers_nothing_more(self):
        self.report("refused", reason="declined")
        for state in ("consented", "connected", "ended", "refused"):
            resp = self.report(state)
            self.assertEqual(resp.status_code, 409, (state, resp.content))
        self.assertEqual(self.state(), RustdeskSession.State.REFUSED)
        self.assertEqual(transitions().count(), 1)

    def test_an_unknown_state_is_the_agents_mistake(self):
        resp = self.report("approved")
        self.assertEqual(resp.status_code, 400, resp.content)
        self.assertEqual(self.state(), RustdeskSession.State.CONSENT_PENDING)

    def test_a_report_about_an_expired_session_is_refused(self):
        RustdeskSession.objects.filter(pk=self.session.pk).update(
            expires_at=now() - timedelta(seconds=1))
        resp = self.report("consented")
        self.assertEqual(resp.status_code, 409, resp.content)
        self.assertEqual(self.state(), RustdeskSession.State.EXPIRED)
        self.assertEqual(
            [(r.detail["from"], r.detail["to"]) for r in transitions()],
            [("consent_pending", "expired")])

    def test_another_hosts_agent_cannot_report_for_this_session(self):
        resp = self.report("consented", token=OTHER_AGENT_TOKEN)
        self.assertEqual(resp.status_code, 404, resp.content)
        self.assertEqual(self.state(), RustdeskSession.State.CONSENT_PENDING)
        resp = self.report("consented", token=AGENT_TOKEN, host=self.other)
        self.assertEqual(resp.status_code, 404, resp.content)

    def test_nobody_but_an_agent_may_report_a_state(self):
        resp = self.client.post(
            f"/api/v1/agent/rustdesk/sessions/{self.session.pk}/state/",
            {"state": "consented"}, format="json")
        self.assertEqual(resp.status_code, 401, resp.content)

    def test_the_password_is_never_in_an_agent_response(self):
        for state in ("consented", "connected", "ended"):
            self.assertNotIn(self.body["password"],
                             self.report(state).content.decode())

    def test_a_failed_host_answers_with_failed(self):
        resp = self.report("failed", reason="client install failed")
        self.assertEqual(resp.status_code, 200, resp.content)
        self.assertEqual(self.state(), RustdeskSession.State.FAILED)


@ENABLED
@override_settings(VIGIL_SESSION_BUS="memory")
class EndByTechnicianTests(CodeWavedThrough, TestCase):
    def setUp(self):
        self.client = APIClient()
        self.host = Host.objects.create(
            hostname="desk-host", agent_token=AGENT_TOKEN,
            status=Host.Status.ONLINE, mode=Host.Mode.MANAGED,
            agent_features=["rustdesk"], agent_pubkey=AGENT_PUBKEY)
        self.owner = make_user("root", Role.ADMIN)
        self.client.force_authenticate(self.owner)
        self.body = self.client.post("/api/v1/remote/rustdesk/sessions/",
                                     {"host": str(self.host.id)}, format="json").json()

    def end(self, user=None):
        if user is not None:
            self.client.force_authenticate(user)
        return self.client.post(f"/api/v1/remote/rustdesk/sessions/{self.body['id']}/end/")

    def test_the_technician_can_cancel_a_session_that_is_waiting_for_consent(self):
        resp = self.end()
        self.assertEqual(resp.status_code, 202, resp.content)
        session = RustdeskSession.objects.get(pk=self.body["id"])
        self.assertEqual(session.state, RustdeskSession.State.ENDED)
        self.assertIn("root", session.end_reason)
        self.assertIsNotNone(session.ended_at)
        self.assertEqual(transitions().count(), 1)
        self.assertNotIn(self.body["password"], resp.content.decode())

    def test_the_technician_can_pull_the_plug_on_a_connected_session(self):
        self.client.post(f"/api/v1/agent/rustdesk/sessions/{self.body['id']}/state/",
                         {"state": "consented"}, format="json",
                         HTTP_AUTHORIZATION=f"Bearer {AGENT_TOKEN}")
        self.client.post(f"/api/v1/agent/rustdesk/sessions/{self.body['id']}/state/",
                         {"state": "connected"}, format="json",
                         HTTP_AUTHORIZATION=f"Bearer {AGENT_TOKEN}")
        self.assertEqual(self.end().status_code, 202)
        self.assertEqual(
            RustdeskSession.objects.get(pk=self.body["id"]).state,
            RustdeskSession.State.ENDED)

    def test_a_session_that_already_ended_cannot_end_again(self):
        self.end()
        resp = self.end()
        self.assertEqual(resp.status_code, 409, resp.content)
        self.assertEqual(transitions().count(), 1)

    def test_a_stranger_cannot_end_someone_elses_session(self):
        self.assertEqual(self.end(make_user("rando", Role.VIEWER)).status_code, 403)
        self.assertEqual(
            RustdeskSession.objects.get(pk=self.body["id"]).state,
            RustdeskSession.State.CONSENT_PENDING)

    def test_an_unknown_session_is_not_found(self):
        self.client.post(f"/api/v1/remote/rustdesk/sessions/{self.body['id']}/end/")
        resp = self.client.post(
            "/api/v1/remote/rustdesk/sessions/"
            "11111111-1111-1111-1111-111111111111/end/")
        self.assertEqual(resp.status_code, 404)


@ENABLED
@override_settings(VIGIL_SESSION_BUS="memory")
class ExpiryTests(CodeWavedThrough, TestCase):
    def setUp(self):
        self.client = APIClient()
        self.host = Host.objects.create(
            hostname="desk-host", agent_token=AGENT_TOKEN,
            status=Host.Status.ONLINE, mode=Host.Mode.MANAGED,
            agent_features=["rustdesk"], agent_pubkey=AGENT_PUBKEY)
        self.admin = make_user("root", Role.ADMIN)
        self.client.force_authenticate(self.admin)
        self.body = self.client.post("/api/v1/remote/rustdesk/sessions/",
                                     {"host": str(self.host.id)}, format="json").json()
        self.session = RustdeskSession.objects.get(pk=self.body["id"])

    def test_nobody_consented_in_time(self):
        moment = self.session.expires_at + timedelta(seconds=1)
        self.assertEqual(expire_due(moment), 1)
        self.session.refresh_from_db()
        self.assertEqual(self.session.state, RustdeskSession.State.EXPIRED)
        self.assertEqual(transitions().count(), 1)
        self.assertEqual(transitions().get().detail["to"], "expired")

    def test_a_session_that_never_reaches_the_sweep_is_expired_on_read(self):
        RustdeskSession.objects.filter(pk=self.session.pk).update(
            expires_at=now() - timedelta(seconds=1))
        resp = self.client.get(f"/api/v1/remote/rustdesk/sessions/{self.session.pk}/")
        self.assertEqual(resp.status_code, 200, resp.content)
        self.assertEqual(resp.json()["state"], "expired")
        self.session.refresh_from_db()
        self.assertEqual(self.session.state, RustdeskSession.State.EXPIRED)

    def test_a_connected_session_is_not_swept_away_by_the_clock(self):
        for state in ("consented", "connected"):
            self.client.post(f"/api/v1/agent/rustdesk/sessions/{self.session.pk}/state/",
                             {"state": state}, format="json",
                             HTTP_AUTHORIZATION=f"Bearer {AGENT_TOKEN}")
        moment = self.session.expires_at + timedelta(minutes=30)
        RustdeskSession.objects.filter(pk=self.session.pk).update(seen_at=moment)
        self.assertEqual(expire_due(moment), 0)
        self.session.refresh_from_db()
        self.assertEqual(self.session.state, RustdeskSession.State.CONNECTED)

    def test_the_sweep_leaves_a_consented_session_alone_until_its_window_closes(self):
        self.client.post(f"/api/v1/agent/rustdesk/sessions/{self.session.pk}/state/",
                         {"state": "consented"}, format="json",
                         HTTP_AUTHORIZATION=f"Bearer {AGENT_TOKEN}")
        moment = self.session.expires_at - timedelta(seconds=1)
        RustdeskSession.objects.filter(pk=self.session.pk).update(seen_at=moment)
        self.assertEqual(expire_due(moment), 0)
        self.session.refresh_from_db()
        self.assertEqual(self.session.state, RustdeskSession.State.CONSENTED)

    def test_the_sweep_is_idempotent(self):
        moment = self.session.expires_at + timedelta(seconds=1)
        self.assertEqual(expire_due(moment), 1)
        self.assertEqual(expire_due(moment), 0)
        self.assertEqual(transitions().count(), 1)


@override_settings(VIGIL_SESSION_BUS="memory")
class NoRustdeskTicketWithoutTheSwitchTests(CodeWavedThrough, TestCase):
    """A stale row from before the switch went off must not keep issuing
    credentials: the broker refuses, and no ticket is queued."""

    def setUp(self):
        self.client = APIClient()
        self.host = Host.objects.create(
            hostname="desk-host", agent_token=AGENT_TOKEN,
            status=Host.Status.ONLINE, mode=Host.Mode.MANAGED,
            agent_features=["rustdesk"], agent_pubkey=AGENT_PUBKEY)
        self.admin = make_user("root", Role.ADMIN)
        self.client.force_authenticate(self.admin)

    def test_creation_is_refused_while_the_component_is_off(self):
        resp = self.client.post("/api/v1/remote/rustdesk/sessions/",
                                {"host": str(self.host.id)}, format="json")
        self.assertEqual(resp.status_code, 409, resp.content)
        self.assertEqual(peek(WAKE_KEY.format(host_id=self.host.id)), [])

    def test_an_existing_session_can_still_be_read_and_ended(self):
        with self.settings(RUSTDESK_ENABLED=True, **RELAY):
            body = self.client.post("/api/v1/remote/rustdesk/sessions/",
                                    {"host": str(self.host.id)},
                                    format="json").json()
        session = RustdeskSession.objects.get(pk=body["id"])
        RustdeskSession.objects.filter(pk=session.pk).update(
            expires_at=now() + timedelta(minutes=5))
        ended = self.client.post(f"/api/v1/remote/rustdesk/sessions/{session.pk}/end/")
        self.assertEqual(ended.status_code, 202, ended.content)
        self.assertNotIn(body["password"], ended.content.decode())


class PasswordShapeTests(TestCase):
    def test_ids_are_nine_digits_and_passwords_are_long_enough(self):
        from ..rustdesk import new_password, new_session_id

        for _ in range(20):
            self.assertRegex(new_session_id(), r"^[1-9][0-9]{8}$")
            self.assertRegex(new_password(), r"^[A-Za-z0-9]{12}$")

    def test_two_draws_are_not_the_same(self):
        from ..rustdesk import new_session_id

        self.assertNotEqual(new_session_id(), new_session_id())


class ModelShapeTests(TestCase):
    def test_the_states_are_the_ones_the_spec_names(self):
        self.assertEqual(
            set(RustdeskSession.State.values),
            {"requested", "consent_pending", "consented", "connected", "ended",
             "refused", "expired", "failed"})

    def test_no_column_holds_a_plaintext_password(self):
        columns = {field.name for field in RustdeskSession._meta.get_fields()}
        self.assertIn("password_hash", columns)
        self.assertNotIn("password", columns)
        self.assertNotIn("plaintext", " ".join(columns))


@ENABLED
@override_settings(VIGIL_SESSION_BUS="memory")
class RustdeskSecondFactorTests(TestCase):
    """A RustDesk session hands out working desktop credentials, so it takes
    what a shell takes: a 2FA code, and no more than three open at a time."""

    def setUp(self):
        self.client = APIClient()
        self.host = Host.objects.create(
            hostname="desk-2fa", agent_token=AGENT_TOKEN,
            status=Host.Status.ONLINE, mode=Host.Mode.MANAGED,
            agent_features=["rustdesk"], agent_pubkey=AGENT_PUBKEY)
        self.admin = make_user("root2", Role.ADMIN)
        self.client.force_authenticate(self.admin)

    def post(self, **extra):
        return self.client.post("/api/v1/remote/rustdesk/sessions/",
                                {"host": str(self.host.id), **extra}, format="json")

    def test_no_code_no_session(self):
        resp = self.post()
        self.assertEqual(resp.status_code, 401, resp.content)
        self.assertEqual(RustdeskSession.objects.count(), 0)
        self.assertEqual(peek(WAKE_KEY.format(host_id=self.host.id)), [])
        self.assertIn("TOTP", refusal_rows().get().detail["reason"])

    def test_a_user_without_2fa_is_told_to_set_it_up(self):
        UserProfile.objects.filter(user=self.admin).update(
            totp_secret_encrypted=b"", totp_confirmed_at=None)
        self.client.force_authenticate(get_user_model().objects.get(pk=self.admin.pk))
        resp = self.post(totp="123456")
        self.assertEqual(resp.status_code, 403, resp.content)
        self.assertEqual(RustdeskSession.objects.count(), 0)

    def test_a_good_code_opens_one(self):
        from apps.accounts.totp import generate_totp

        resp = self.post(totp=generate_totp("JBSWY3DPEHPK3PXP"))
        self.assertEqual(resp.status_code, 201, resp.content)

    def test_a_fourth_waiting_session_is_refused(self):
        for _ in range(3):
            RustdeskSession.objects.create(
                host=self.host, requested_by=self.admin,
                state=RustdeskSession.State.CONSENT_PENDING, session_id="123456789",
                password_hash="0" * 64, expires_at=now() + timedelta(minutes=10))
        with TWO_FACTOR_OK:
            resp = self.post(totp="000000")
        self.assertEqual(resp.status_code, 429, resp.content)
        self.assertEqual(RustdeskSession.objects.count(), 3)

    def test_ended_sessions_take_no_place(self):
        for _ in range(3):
            RustdeskSession.objects.create(
                host=self.host, requested_by=self.admin,
                state=RustdeskSession.State.ENDED, session_id="123456789",
                password_hash="0" * 64, expires_at=now() + timedelta(minutes=10))
        with TWO_FACTOR_OK:
            self.assertEqual(self.post(totp="000000").status_code, 201)


@ENABLED
@override_settings(VIGIL_SESSION_BUS="memory")
class RemoteControlPageTests(CodeWavedThrough, TestCase):
    URL = "/api/v1/remote/rustdesk/sessions/"

    def setUp(self):
        self.host = self.make_host("desk-1", "a", agent_features=["rustdesk"], agent_pubkey=AGENT_PUBKEY)
        self.admin = make_user("root", Role.ADMIN)
        self.client = APIClient()
        self.client.force_authenticate(self.admin)

    def make_host(self, name, token, **fields):
        return Host.objects.create(hostname=name, agent_token=token * 64, status=Host.Status.ONLINE,
                                   mode=Host.Mode.MANAGED, **fields)

    def as_user(self, user):
        client = APIClient()
        client.force_authenticate(user)
        return client

    def test_it_lists_hosts_with_what_is_missing_and_never_a_password(self):
        self.make_host("old-1", "b")
        password = self.client.post(self.URL, {"host": str(self.host.id)}, format="json").json()["password"]
        response = self.client.get(self.URL)
        page = response.json()
        why = {host["hostname"]: host["why"] for host in page["hosts"]}
        self.assertEqual(why["desk-1"], "")
        self.assertIn("agent 2027.1", why["old-1"])
        self.assertEqual((page["relay"], page["not_ready"]), ("rd.example.com", ""))
        self.assertEqual(page["sessions"][0]["hostname"], "desk-1")
        self.assertNotIn("password", page["sessions"][0])
        for secret in (password, hashlib.sha256(password.encode()).hexdigest(), "relay-public-key"):
            self.assertNotIn(secret, response.content.decode())

    def test_others_see_their_own_sessions_only(self):
        self.client.post(self.URL, {"host": str(self.host.id)}, format="json")
        operator = make_user("op", Role.OPERATOR)
        self.assertEqual(self.as_user(operator).get(self.URL).json()["sessions"], [])
        RustdeskSession.objects.update(requested_by=operator)
        self.assertEqual(len(self.as_user(operator).get(self.URL).json()["sessions"]), 1)
        self.assertEqual(len(self.client.get(self.URL).json()["sessions"]), 1)

    def test_a_viewer_is_offered_no_host(self):
        viewer = self.as_user(make_user("eyes", Role.VIEWER))
        self.assertEqual(viewer.get(self.URL).json()["hosts"], [])

    def test_an_admin_of_one_site_does_not_see_another_sites_sessions(self):
        here, there = (Site.objects.create(name=n, slug=n.lower()) for n in ("Here", "There"))
        HostSiteAssignment.objects.create(host=self.host, site=there)
        self.client.post(self.URL, {"host": str(self.host.id)}, format="json")
        person = make_user("local", Role.VIEWER)
        UserSiteRole.objects.create(user=person, site=here, role=Role.ADMIN)
        UserSiteRole.objects.create(user=person, site=there, role=Role.VIEWER)
        page = self.as_user(person).get(self.URL).json()
        self.assertEqual((page["sessions"], page["hosts"]), ([], []))

    def test_the_connect_menu_offers_it_only_where_it_is_on(self):
        def option():
            return self.client.get("/api/v1/sessions/options/", {"host": str(self.host.id)}).json().get("rustdesk")

        self.assertEqual(option(), {"available": True, "reason": ""})
        Host.objects.update(agent_features=[])
        self.assertFalse(option()["available"])
        with override_settings(RUSTDESK_ENABLED=False):
            self.assertIsNone(option())
            self.assertIn("not enabled", self.client.get(self.URL).json()["not_ready"])
