"""A host's signing key from first use to revocation, with the agent's own key
code on the other end (issue #66)."""

import json
import time
from datetime import timedelta
from pathlib import Path
from unittest import mock

from django.contrib.auth import get_user_model
from django.core.cache import cache
from django.test import Client, TestCase, override_settings
from django.utils.timezone import now

from apps.alerts.models import Alert
from apps.hosts import agent_keys
from apps.hosts.agent_harness import HarnessAgent, agentkey
from apps.hosts.models import Host
from apps.metrics.models import MetricPoint
from apps.tasks.models import Task

RESULT = "/api/v1/tasks/result/"
METRICS = [{"category": "cpu", "metric": "usage_percent", "value": 5.0,
            "time": "2026-12-21T12:00:00Z"}]


def make_admin_client():
    client = Client()
    client.user = get_user_model().objects.create_superuser("root-admin", password="x")
    client.force_login(client.user)
    return client


class _Case(TestCase):
    def setUp(self):
        cache.clear()
        self.agent = HarnessAgent(self)

    def enrol(self):
        """A host whose key the server holds and has confirmed."""
        self.assertEqual(self.agent.register().status_code, 201)
        self.host = Host.objects.get()
        self.set(status=Host.Status.ONLINE)
        self.assertEqual(self.agent.checkin().status_code, 200)
        return self.host

    def set(self, **fields):
        Host.objects.filter(pk=self.host.pk).update(**fields)
        self.host.refresh_from_db()

    def fresh(self):
        self.host.refresh_from_db()
        return self.host


class ProofTests(_Case):
    def test_registering_stores_a_key_that_signed_the_request(self):
        self.agent.register()
        self.assertEqual(Host.objects.get().agent_key_id, self.agent.kid)

    def test_a_key_somebody_only_copied_is_not_stored(self):
        """Public keys travel through relays; one is no proof of anything."""
        self.assertEqual(self.agent.register(sign=False).status_code, 201)
        host = Host.objects.get()
        self.assertEqual((host.agent_pubkey, host.agent_key_enrol_open), ("", True))
        self.assertEqual(self.agent.checkin(sign=False).status_code, 200)
        host.refresh_from_db()
        self.assertEqual(host.agent_pubkey, "")

    def test_another_agents_key_cannot_be_registered(self):
        victim = HarnessAgent(self, token="tok-" + "v" * 32)
        theirs = agentkey.public_b64(victim.keys.signing_key())
        body = {**self.agent.body(public_key=theirs), "agent_token": self.agent.token}
        self.agent.post("/api/v1/register", body)
        self.assertEqual(Host.objects.get().agent_pubkey, "")


class NoTokenTests(_Case):
    def test_the_token_stays_home_once_the_key_is_confirmed(self):
        self.agent.register()
        self.host = Host.objects.get()
        self.assertTrue(self.agent.sends_token)
        self.agent.checkin()
        self.assertFalse(self.agent.sends_token)
        self.set(status=Host.Status.ONLINE)
        self.assertEqual(self.agent.checkin(metrics=METRICS).json()["status"], "ok")
        self.assertEqual(MetricPoint.objects.count(), 1)
        self.agent.restart()
        self.assertFalse(self.agent.sends_token)

    def test_an_id_without_a_good_signature_is_nobody(self):
        self.enrol()
        self.assertEqual(self.agent.checkin(sign=False, token=False).status_code, 401)
        stranger = HarnessAgent(self, token=self.agent.token)
        self.assertEqual(stranger.checkin(token=False).json()["error"], "unknown key id")

    def test_an_id_for_a_host_with_no_key_is_nobody(self):
        self.enrol()
        self.set(agent_pubkey="", agent_key_id="", agent_key_enrol_open=True)
        self.assertEqual(self.agent.checkin(token=False).status_code, 401)
        self.assertEqual(self.fresh().agent_pubkey, "")

    def test_a_relay_cannot_forge_the_confirmation(self):
        self.agent.register()
        answer = self.agent.post("/api/v1/checkin", self.agent.body()).json()
        for change in ({"renew": True}, {"key_id": "0" * 16}, {"issued": 2 ** 40},
                       {"sig": "AAAA"}):
            with self.subTest(change=change):
                self.agent.learn({"agent_key": {**answer["agent_key"], **change}})
                self.assertTrue(self.agent.sends_token)
        self.assertIsNone(self.agent.keys.next_key_offer(self.agent.token))
        self.agent.learn(answer)
        self.assertFalse(self.agent.sends_token)

    def test_the_confirmation_is_for_one_agent_only(self):
        self.enrol()
        answer = self.agent.post("/api/v1/checkin", self.agent.body()).json()
        other = HarnessAgent(self, token="tok-" + "o" * 32)
        other.dir.joinpath("agent_key.ed25519").write_bytes(
            self.agent.dir.joinpath("agent_key.ed25519").read_bytes())
        other.learn(answer)
        self.assertTrue(other.sends_token)

    def test_an_agent_that_does_not_know_it_is_not_sent_the_statement(self):
        old = HarnessAgent(self, features=["signed_v2"])
        old.register()
        self.assertNotIn("agent_key", old.checkin().json())

    def test_a_server_that_lost_the_host_gets_the_token_again(self):
        self.enrol()
        Host.objects.all().delete()
        self.agent.checkin()
        self.assertTrue(self.agent.sends_token)

    def test_a_refusal_the_server_did_not_sign_changes_nothing(self):
        """A relay can answer 401 as often as it likes, or repeat an old answer."""
        old = self.agent.checkin(token=False, answer_lost=True).json()
        self.assertEqual(old["agent_key"]["key_id"], "")
        with mock.patch("apps.hosts.agent_keys.time.time", return_value=time.time() + 5):
            self.enrol()
        for answer in ({"error": "Invalid agent token"}, old,
                       {"agent_key": {**old["agent_key"], "issued": 2 ** 40}}):
            for _ in range(5):
                self.agent.learn(answer)
            self.assertFalse(self.agent.sends_token)

    def test_a_server_that_forgot_the_key_gets_the_token_again(self):
        self.enrol()
        self.set(agent_pubkey="", agent_key_id="", agent_key_enrol_open=True)
        codes = [self.agent.checkin().status_code for _ in range(2)]
        self.assertEqual(codes, [401, 200])
        self.assertEqual(self.fresh().agent_key_id, self.agent.kid)
        self.assertFalse(self.agent.sends_token)


class LostKeyTests(_Case):
    """A container re-created without its data directory comes back with its token
    (in a mounted agent.yml) and a new key."""

    def setUp(self):
        super().setUp()
        self.enrol()
        self.blank = HarnessAgent(self, token=self.agent.token)

    def test_it_keeps_working_while_tokens_are_enough(self):
        for _ in range(3):
            self.assertEqual(self.blank.checkin().json()["status"], "ok")
        self.assertTrue(self.blank.sends_token)
        self.assertEqual(self.fresh().agent_key_id, self.agent.kid)   # the stored key stands

    def test_it_is_refused_once_a_keyed_host_must_sign(self):
        for mode in ("unkeyed", "checkin", "off"):
            with self.settings(VIGIL_AGENT_LEGACY_BEARER=mode):
                self.assertEqual(self.blank.checkin().json()["error"], "unknown key id")

    def test_an_id_never_stands_in_for_the_token(self):
        self.assertEqual(self.blank.checkin(token=False).status_code, 401)


class _AdminCase(_Case):
    def setUp(self):
        super().setUp()
        self.enrol()
        self.admin = make_admin_client()

    def act(self, what, **body):
        with mock.patch("apps.accounts.totp.require_totp_confirmation", return_value=None):
            return self.admin.post(f"/api/v1/hosts/{self.host.pk}/agent-key/{what}/", body,
                                   content_type="application/json")


class RenewTests(_AdminCase):
    def test_a_renewal_replaces_the_key_without_a_gap(self):
        old = self.agent.kid
        self.assertEqual(self.act("renew").status_code, 200)
        self.assertEqual(self.agent.checkin().status_code, 200)   # learns it is due
        self.assertEqual(self.agent.kid, old)
        self.assertEqual(self.agent.checkin().status_code, 200)   # offers, is confirmed
        self.assertNotEqual(self.agent.kid, old)
        self.assertEqual(self.fresh().agent_key_id, self.agent.kid)
        self.assertFalse(self.host.agent_key_rotation_due)
        self.assertEqual(self.agent.checkin().status_code, 200)
        self.assertFalse(self.agent.sends_token)
        self.assertFalse((self.agent.dir / "agent_key.next").exists())

    def test_a_lost_answer_does_not_lock_the_agent_out(self):
        self.act("renew")
        self.agent.checkin()
        self.agent.checkin(answer_lost=True)     # the server has swapped; the agent never heard
        self.agent.restart()
        codes = [self.agent.checkin().status_code for _ in range(2)]
        self.assertEqual(codes, [401, 200])
        self.assertFalse(self.agent.sends_token)
        self.assertEqual(self.fresh().agent_key_id, self.agent.kid)
        self.assertFalse((self.agent.dir / "agent_key.next").exists())

    def test_nobody_may_replace_a_key_unasked(self):
        """Not even the holder of the current key: a thief would lock the agent out."""
        agentkey._write_seed(self.agent.dir / "agent_key.next")
        before = self.host.agent_key_id
        self.agent.checkin(answer_lost=True)
        self.assertEqual(self.fresh().agent_key_id, before)

    def test_a_copied_token_cannot_use_a_due_renewal(self):
        self.act("renew")
        thief = HarnessAgent(self, token=self.agent.token)
        agentkey._write_seed(thief.dir / "agent_key.next")
        before = self.host.agent_key_id
        self.assertEqual(thief.checkin(sign=False).status_code, 200)   # "all": still a check-in
        self.assertEqual(self.fresh().agent_key_id, before)

    def test_an_offer_needs_the_new_keys_own_signature(self):
        self.act("renew")
        stranger = HarnessAgent(self, token="tok-" + "s" * 32)
        agentkey._write_seed(stranger.dir / "agent_key.next")
        # A good proof, but made for another host.
        offer = stranger.keys.next_key_offer(stranger.token)
        before = self.host.agent_key_id
        for bad in (offer, {**offer, "proof": "AAAA"}, {"public_key": offer["public_key"]},
                    "x", None, {"public_key": 5, "proof": 5}):
            with self.subTest(bad=bad):
                self.assertEqual(self.agent.checkin(next_key=bad).status_code, 200)
                self.assertEqual(self.fresh().agent_key_id, before)

    def test_a_host_with_no_key_has_nothing_to_renew(self):
        self.set(agent_pubkey="", agent_key_id="")
        self.assertEqual(self.act("renew").status_code, 409)


class RevokeTests(_AdminCase):
    def test_a_revoked_key_is_dead_and_the_host_waits(self):
        from apps.remote.models import RemoteSession

        session = RemoteSession.objects.create(
            host=self.host, user=self.admin.user, kind="shell",
            state=RemoteSession.State.OPEN)
        self.assertEqual(self.act("revoke").status_code, 200)
        self.assertEqual(self.fresh().status, Host.Status.PENDING)
        self.assertEqual(self.host.agent_pubkey, "")
        session.refresh_from_db()
        self.assertEqual(session.state, RemoteSession.State.CLOSED)
        self.assertEqual(self.agent.post(RESULT, {}).status_code, 401)

    def test_the_way_back_is_a_new_key_and_an_approval(self):
        revoked = self.agent.kid
        self.act("revoke")
        for _ in range(6):
            self.agent.checkin()
        self.assertEqual(self.fresh().agent_pubkey, "")          # the window is shut
        self.assertEqual(self.act("allow").status_code, 200)
        for _ in range(2):
            self.agent.checkin()
        self.assertEqual(self.fresh().agent_key_id, self.agent.kid)
        self.assertNotEqual(self.agent.kid, revoked)
        self.assertEqual(self.host.status, Host.Status.PENDING)  # still a person's call

    def test_a_revoked_key_never_comes_back(self):
        kept = self.agent.dir.joinpath("agent_key.ed25519").read_bytes()
        self.act("revoke")
        self.act("allow")
        thief = HarnessAgent(self, token=self.agent.token, features=["signed_v2"])
        thief.dir.joinpath("agent_key.ed25519").write_bytes(kept)
        thief.checkin()
        self.assertEqual(self.fresh().agent_pubkey, "")

    def test_a_revoked_key_cannot_be_offered_as_the_new_one(self):
        kept = self.agent.dir.joinpath("agent_key.ed25519").read_bytes()
        self.act("revoke")
        self.act("allow")
        thief = HarnessAgent(self, token=self.agent.token)
        thief.dir.joinpath("agent_key.next").write_bytes(kept)
        thief.checkin(public_key="", answer_lost=True)
        self.assertEqual(self.fresh().agent_pubkey, "")

    def test_a_replayed_token_only_check_in_stores_nothing_either(self):
        self.act("revoke")
        self.act("allow")
        self.set(status=Host.Status.ONLINE)
        with self.settings(VIGIL_AGENT_LEGACY_BEARER="checkin"), \
                mock.patch("apps.relays.middleware.from_link", return_value=True), \
                mock.patch("apps.relays.middleware.RelayGateMiddleware._relay_id", return_value="r"):
            resp = self.agent.http.post(
                "/api/v1/checkin", data=json.dumps({"metrics": METRICS}),
                content_type="application/json", HTTP_X_VIGIL_REPLAYED="1",
                HTTP_AUTHORIZATION=f"Bearer {self.agent.token}")
        self.assertEqual(resp.json(), {"status": "ok", "tasks": []})
        self.assertEqual(MetricPoint.objects.count(), 0)

    def test_a_revoked_keys_signature_counts_for_nothing(self):
        self.act("revoke")
        self.act("allow")
        self.set(status=Host.Status.ONLINE)
        with self.settings(VIGIL_AGENT_LEGACY_BEARER="checkin"):
            for _ in range(3):
                answer = self.agent.checkin(token=True, metrics=METRICS, answer_lost=True)
        self.assertEqual(answer.json()["auth"], "token-only")
        self.assertEqual(MetricPoint.objects.count(), 0)

    def test_a_revoked_key_does_not_come_back_through_a_new_registration(self):
        kept = self.agent.dir.joinpath("agent_key.ed25519").read_bytes()
        self.act("revoke")
        self.set(status=Host.Status.ONLINE)
        again = HarnessAgent(self, token="tok-" + "n" * 32)
        again.dir.joinpath("agent_key.ed25519").write_bytes(kept)
        again.register()
        with mock.patch("apps.accounts.totp.require_totp_confirmation", return_value=None):
            pending = Host.objects.get(status=Host.Status.PENDING)
            self.assertEqual(self.admin.post(f"/api/v1/hosts/{pending.pk}/approve/").status_code, 200)
        self.assertEqual(self.fresh().agent_pubkey, "")
        self.assertTrue(self.host.agent_key_enrol_open)

    def test_a_rejected_host_stays_rejected(self):
        self.set(status=Host.Status.REJECTED)
        self.act("revoke")
        self.assertEqual(self.fresh().status, Host.Status.REJECTED)

    def test_only_an_admin_with_a_code_may_do_any_of_it(self):
        viewer = Client()
        viewer.force_login(get_user_model().objects.create_user("viewer", password="x"))
        for what in ("renew", "revoke", "allow"):
            with self.subTest(what=what):
                url = f"/api/v1/hosts/{self.host.pk}/agent-key/{what}/"
                self.assertEqual(viewer.post(url).status_code, 403)
                with mock.patch("apps.accounts.totp.require_totp_confirmation",
                                return_value="2FA code required"):
                    self.assertEqual(self.admin.post(url).status_code, 401)
        self.assertTrue(self.fresh().agent_pubkey)

    def test_a_keyed_host_cannot_be_opened(self):
        self.assertEqual(self.act("allow").status_code, 409)

    def test_each_action_is_announced(self):
        with mock.patch("vigil.hooks.emit") as emit:
            self.act("revoke")
        event, kwargs = emit.call_args.args[0], emit.call_args.kwargs
        self.assertEqual((event, kwargs["change"], kwargs["key_id"], kwargs["user"]),
                         ("agent_key_changed", "revoked", self.agent.kid, self.admin.user))


class LegacyBearerTests(_Case):
    """What a token alone still does, per VIGIL_AGENT_LEGACY_BEARER."""

    def setUp(self):
        super().setUp()
        self.enrol()
        self.old = HarnessAgent(self, token="tok-" + "o" * 32, hostname="old-01",
                                machine_id="mid-2", features=["signed_v2"])
        self.old_host = Host.objects.create(hostname="old-01", agent_token=self.old.token,
                                            status=Host.Status.ONLINE, mode="managed",
                                            machine_id="mid-2", agent_features=["signed_v2"])

    def codes(self):
        """(keyed host result, keyed check-in, old result, old check-in), all unsigned."""
        out = []
        for agent in (self.agent, self.old):
            out.append(agent.post(RESULT, {}, sign=False, token=True).status_code)
            out.append(agent.checkin(sign=False, token=True, metrics=METRICS).status_code)
        return out

    def test_each_mode(self):
        # 400: authentication passed and the view read the empty body.
        for mode, want in (("all", [400, 200, 400, 200]),
                           ("unkeyed", [401, 401, 400, 200]),
                           ("checkin", [401, 401, 401, 200]),
                           ("off", [401, 401, 401, 401])):
            with self.subTest(mode=mode), override_settings(VIGIL_AGENT_LEGACY_BEARER=mode):
                self.assertEqual(self.codes(), want)
                # Signing always works, with or without the token.
                self.assertEqual(self.agent.checkin().status_code, 200)

    @override_settings(VIGIL_AGENT_LEGACY_BEARER="checkin")
    def test_a_token_only_check_in_gets_the_upgrade_and_nothing_else(self):
        other = Task.objects.create(host=self.old_host, action="run_command", nonce="n" * 32,
                                    params={"command": "id"}, state=Task.State.PENDING)
        with mock.patch("apps.agent_dist.views.all_binary_sha256",
                        return_value={"linux-amd64": "a" * 64}):
            first = self.old.checkin(sign=False, metrics=METRICS, hostname="renamed",
                                     docker_containers=[]).json()
            second = self.old.checkin(sign=False).json()
        self.assertEqual([t["action"] for t in first["tasks"]], ["update_agent"])
        self.assertEqual(first["auth"], "token-only")
        self.assertNotIn("relays", first)
        self.assertEqual(second["tasks"], [])          # once a day, not every 15 seconds
        self.assertEqual(MetricPoint.objects.count(), 0)
        self.old_host.refresh_from_db()
        other.refresh_from_db()
        self.assertEqual(self.old_host.hostname, "old-01")
        self.assertIsNotNone(self.old_host.last_checkin)
        self.assertEqual(other.state, Task.State.PENDING)

    @override_settings(VIGIL_AGENT_LEGACY_BEARER="checkin")
    def test_a_pending_host_gets_no_task_that_way(self):
        Host.objects.filter(pk=self.old_host.pk).update(status=Host.Status.PENDING)
        with mock.patch("apps.agent_dist.views.all_binary_sha256",
                        return_value={"linux-amd64": "a" * 64}):
            answer = self.old.checkin(sign=False).json()
        self.assertEqual((answer["status"], answer["tasks"]), ("pending", []))
        self.assertFalse(Task.objects.exists())

    def test_a_new_agent_enrols_and_recovers_with_tokens_off(self):
        with override_settings(VIGIL_AGENT_LEGACY_BEARER="off"):
            new = HarnessAgent(self, token="tok-" + "n" * 32, machine_id="mid-3")
            self.assertEqual(new.register().status_code, 201)
            self.assertEqual(new.checkin().status_code, 200)
            host = Host.objects.by_token(new.token).get()
            agent_keys.revoke(host.pk)
            for _ in range(4):
                new.checkin()
            agent_keys.allow_enrolment(host.pk)
            for _ in range(2):
                new.checkin()
            host.refresh_from_db()
            self.assertEqual(host.agent_key_id, new.kid)

    def test_a_bad_value_stops_the_server(self):
        import os
        import subprocess
        import sys

        env = {**os.environ, "VIGIL_AGENT_LEGACY_BEARER": "of"}
        out = subprocess.run([sys.executable, "-c", "import vigil.settings"], env=env,
                             cwd=Path(__file__).resolve().parents[2],
                             capture_output=True, text=True, timeout=60)
        self.assertNotEqual(out.returncode, 0)
        self.assertIn("VIGIL_AGENT_LEGACY_BEARER must be", out.stderr)


class MachineChangeTests(_Case):
    def setUp(self):
        super().setUp()
        self.enrol()

    def test_another_machine_waits_for_approval(self):
        self.agent.machine_id = "mid-other"
        answer = self.agent.checkin(metrics=METRICS).json()
        self.assertEqual((answer["status"], answer["tasks"]), ("pending", []))
        self.assertEqual(self.fresh().status, Host.Status.PENDING)
        self.assertEqual(self.host.machine_id, "mid-other")
        self.assertTrue(self.host.agent_pubkey)      # it did sign, so the key stays
        self.assertEqual(MetricPoint.objects.count(), 0)
        self.assertEqual(self.agent.post(RESULT, {}).status_code, 403)
        alert = Alert.objects.get()
        self.assertIn("different machine ID", alert.message)
        self.agent.checkin()
        self.assertEqual(Alert.objects.count(), 1)

    def test_approving_settles_it(self):
        self.agent.machine_id = "mid-other"
        self.agent.checkin()
        with mock.patch("apps.accounts.totp.require_totp_confirmation", return_value=None):
            make_admin_client().post(f"/api/v1/hosts/{self.host.pk}/approve/")
        self.assertEqual(self.agent.checkin().json()["status"], "ok")
        self.assertEqual(Alert.objects.get().state, Alert.State.RESOLVED)

    def test_a_copied_token_cannot_take_a_signing_host_down(self):
        self.agent.machine_id = "mid-other"
        self.assertEqual(self.agent.checkin(sign=False, token=True).status_code, 401)
        self.assertEqual(self.fresh().status, Host.Status.ONLINE)
        self.assertEqual(self.host.machine_id, "mid-1")

    def test_no_machine_id_and_a_first_one_change_nothing(self):
        for value in ("", "mid-1"):
            self.agent.machine_id = value
            self.agent.checkin()
            self.assertEqual((self.fresh().status, self.host.machine_id),
                             (Host.Status.ONLINE, "mid-1"))
        self.set(machine_id="")
        self.agent.machine_id = "mid-9"
        self.agent.checkin()
        self.assertEqual((self.fresh().status, self.host.machine_id),
                         (Host.Status.ONLINE, "mid-9"))

    def test_registering_again_does_not_rebind_the_host(self):
        self.agent.machine_id = "mid-other"
        self.assertEqual(self.agent.register().status_code, 200)
        self.assertEqual(self.fresh().machine_id, "mid-1")


class RebuildTests(_Case):
    def test_a_rebuilt_machine_brings_its_own_key_and_machine_id(self):
        """The old system's key and ID went with its disk. Held to them, the
        rebuilt host would be refused at its first check-in for ever."""
        from apps.reprovision import jobs
        from apps.reprovision.models import InstallProfile, OSImage, RebuildJob

        self.enrol()
        image = OSImage.objects.create(
            name="U", os_family=OSImage.Family.UBUNTU, version="24.04",
            architecture="x86_64", sha256="a" * 64, status=OSImage.Status.READY)
        profile = InstallProfile.objects.create(
            name="std", image=image, disk_target="/dev/sda", admin_username="v")
        job = RebuildJob.objects.create(
            host=self.host, image=image, profile=profile, state=RebuildJob.State.INSTALLING,
            enroll_token_hash=jobs.hash_token("one-time-token"),
            deadline=now() + timedelta(minutes=60))
        rebuilt = HarnessAgent(self, token="tok-" + "r" * 32, machine_id="mid-new")
        resp = rebuilt.http.post("/api/v1/reprovision/enroll", json.dumps(
            {"enroll_token": "one-time-token", "agent_token": rebuilt.token}),
            content_type="application/json")
        self.assertEqual(resp.status_code, 200, resp.content)
        self.assertEqual(rebuilt.checkin().json()["status"], "ok")
        self.assertEqual(self.fresh().agent_key_id, rebuilt.kid)
        self.assertEqual(self.host.status, Host.Status.ONLINE)
        job.refresh_from_db()
        self.assertEqual(job.state, RebuildJob.State.COMPLETED)
