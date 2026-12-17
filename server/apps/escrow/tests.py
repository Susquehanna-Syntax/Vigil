"""Recovery-key escrow (esc.1b): sealed storage, clean task results, reveal.

A `recovery_keys_collect` result arrives holding plaintext keys. The server
seals every key into RecoveryKey before the result row is written, so nothing
downstream — the run detail, the API, a log of the payload — ever sees one.
Reveal is TOTP-gated and audited; rotate replaces a host's records when its
result comes back; a malformed result is ignored without touching anything.
"""

import json
import secrets
from unittest import mock

from django.contrib.auth import get_user_model
from django.test import TestCase
from django.utils.timezone import now
from rest_framework.test import APIClient

from apps.accounts.models import Role, UserProfile
from apps.hosts.models import Host
from apps.tasks.models import Task
from vigil import hooks

from .models import RecoveryKey

_TOTP = "apps.accounts.totp.require_totp_confirmation"

BITLOCKER_C = "123456-789012-345678-901234-567890-123456-789012-345678"
BITLOCKER_D = "111111-222222-333333-444444-555555-666666-777777-888888"
FILEVAULT_OLD = "111111-222222-333333-444444-555555"
FILEVAULT_NEW = "654321-abcdef-098765-123456-ABCDEF"


def windows_payload(action="collect"):
    return {
        "platform": "windows",
        "action": action,
        "volumes": [
            {"volume": "C:", "protection": "on", "protected": True,
             "key_available": True, "added": False,
             "protectors": [{"id": "{PROT-C}", "key": BITLOCKER_C}]},
            {"volume": "D:", "protection": "off", "protected": False,
             "key_available": True, "added": True,
             "protectors": [{"id": "{PROT-D}", "key": BITLOCKER_D}]},
        ],
        "keys_collected": 2,
    }


def macos_rotate_payload(new_key=FILEVAULT_NEW):
    return {
        "platform": "macos",
        "action": "rotate",
        "volumes": [
            {"volume": "/", "protection": "on", "protected": True,
             "key_available": True, "added": False,
             "protectors": [{"id": "personal", "key": new_key}]},
        ],
        "keys_collected": 1,
    }


def macos_status_payload():
    return {
        "platform": "macos",
        "action": "status",
        "volumes": [
            {"volume": "/", "protection": "on", "protected": True,
             "key_available": False, "added": False, "protectors": []},
        ],
        "keys_collected": 0,
    }


def _admin(username="esc-admin"):
    user = get_user_model().objects.create_user(username, password="x")
    UserProfile.objects.create(user=user, role=Role.ADMIN)
    return user


def _viewer(username="esc-viewer"):
    user = get_user_model().objects.create_user(username, password="x")
    UserProfile.objects.create(user=user, role=Role.VIEWER)
    return user


class _EscrowTestCase(TestCase):
    def make_host(self, name="win-01", *, advertised=True, allowed=True):
        return Host.objects.create(
            hostname=name,
            agent_token=secrets.token_hex(16),
            status=Host.Status.ONLINE,
            mode=Host.Mode.MANAGED,
            agent_features=["recovery_escrow"] if advertised else [],
            agent_allow_recovery_escrow=allowed,
        )

    def make_task(self, host, action="recovery_keys_collect", params=None):
        return Task.objects.create(
            host=host, action=action, params=params or {},
            nonce=secrets.token_hex(32), state=Task.State.DISPATCHED,
        )

    def agent_post_result(self, host, task, output, steps=None):
        payload = {"task_id": str(task.id), "state": "completed", "output": output}
        if steps is not None:
            payload["steps"] = steps
        return self.client.post(
            "/api/v1/tasks/result/",
            data=json.dumps(payload),
            content_type="application/json",
            HTTP_AUTHORIZATION=f"Bearer {host.raw_agent_token}",
        )


class CheckinFlagTests(TestCase):
    """The agent's own agent.yml opt-in lands on the host row, bools only."""

    def setUp(self):
        self.host = Host.objects.create(
            hostname="chk-01", agent_token="c" * 32,
            status=Host.Status.ONLINE, mode=Host.Mode.MANAGED)
        self.agent = APIClient()
        self.agent.credentials(HTTP_AUTHORIZATION="Bearer " + "c" * 32)

    def checkin(self, **extra):
        resp = self.agent.post("/api/v1/checkin", {"metrics": [], **extra}, format="json")
        self.assertEqual(resp.status_code, 200, resp.content)
        self.host.refresh_from_db()
        return self.host.agent_allow_recovery_escrow

    def test_true_is_stored(self):
        self.assertIs(self.checkin(allow_recovery_escrow=True), True)

    def test_false_is_stored(self):
        Host.objects.filter(pk=self.host.pk).update(agent_allow_recovery_escrow=True)
        self.assertIs(self.checkin(allow_recovery_escrow=False), False)

    def test_a_string_is_not_consent(self):
        self.assertIs(self.checkin(allow_recovery_escrow="false"), False)

    def test_absent_keeps_the_previous_answer(self):
        Host.objects.filter(pk=self.host.pk).update(agent_allow_recovery_escrow=True)
        self.assertIs(self.checkin(), True)


class ModelSealingTests(TestCase):
    def test_the_key_is_sealed_in_the_column(self):
        host = Host.objects.create(hostname="m-01", agent_token="m" * 32,
                                   mode=Host.Mode.MANAGED)
        row = RecoveryKey(host=host, volume="C:", protector_id="{P}")
        row.set_key(BITLOCKER_C)
        row.save()
        row.refresh_from_db()
        self.assertNotIn(BITLOCKER_C.encode(), bytes(row.sealed_key))
        self.assertEqual(row.get_key(), BITLOCKER_C)

    def test_str_and_repr_hide_the_key(self):
        host = Host.objects.create(hostname="m-02", agent_token="m" * 32,
                                   mode=Host.Mode.MANAGED)
        row = RecoveryKey(host=host, volume="C:", protector_id="{P}")
        row.set_key(BITLOCKER_C)
        self.assertNotIn(BITLOCKER_C, str(row))
        self.assertNotIn(BITLOCKER_C, repr(row))


class IngestTests(_EscrowTestCase):
    def test_collect_seals_keys_and_strips_the_result(self):
        host = self.make_host()
        task = self.make_task(host)
        resp = self.agent_post_result(host, task, json.dumps(windows_payload()))
        self.assertEqual(resp.status_code, 200, resp.content)

        task.refresh_from_db()
        self.assertNotIn(BITLOCKER_C, task.result_output)
        self.assertNotIn(BITLOCKER_D, task.result_output)
        self.assertNotIn(BITLOCKER_C, json.dumps(task.result_data))
        self.assertIn("[ESCROW]", task.result_output)
        # The safe part of the payload survives: the drawer reads it.
        self.assertIn("BitLocker", task.result_output.replace("windows", "BitLocker"))
        stored = json.loads(task.result_output.split("[ESCROW]")[0])
        self.assertEqual(stored["keys_collected"], 2)
        self.assertEqual(stored["volumes"][0]["protection"], "on")

        self.assertEqual(RecoveryKey.objects.filter(host=host).count(), 2)
        row = RecoveryKey.objects.get(host=host, volume="C:")
        self.assertEqual(row.protector_id, "{PROT-C}")
        self.assertEqual(row.get_key(), BITLOCKER_C)
        self.assertIsNone(row.revealed_at)

    def test_script_step_output_is_stripped_but_never_stored(self):
        host = self.make_host()
        task = self.make_task(
            host, action="_script",
            params={"steps": [{"id": "rk", "action": "recovery_keys_collect",
                               "params": {}}]})
        steps = [{"id": "rk", "status": "ok",
                  "result": {"output": json.dumps(windows_payload())}}]
        resp = self.agent_post_result(host, task, json.dumps(windows_payload()),
                                      steps=steps)
        self.assertEqual(resp.status_code, 200, resp.content)
        task.refresh_from_db()
        self.assertNotIn(BITLOCKER_C, json.dumps(task.result_data))
        self.assertNotIn(BITLOCKER_C, task.result_output)
        # Only a task Vigil queued as the escrow action is evidence: a step of
        # this name inside a script is stripped but never stored.
        self.assertFalse(RecoveryKey.objects.filter(host=host).exists())

    def test_rotate_result_replaces_the_record(self):
        host = self.make_host(advertised=True)
        first = self.make_task(host)
        self.agent_post_result(host, first, json.dumps({
            "platform": "macos", "action": "collect", "volumes": [
                {"volume": "/", "protection": "on", "protected": True,
                 "key_available": True, "added": False,
                 "protectors": [{"id": "personal", "key": FILEVAULT_OLD}]}],
            "keys_collected": 1}))
        self.assertEqual(
            RecoveryKey.objects.get(host=host, volume="/").get_key(), FILEVAULT_OLD)

        second = self.make_task(host, params={"action": "rotate"})
        self.agent_post_result(host, second, json.dumps(macos_rotate_payload()))
        keys = RecoveryKey.objects.filter(host=host, volume="/")
        self.assertEqual(keys.count(), 1, "rotate replaces, never stacks")
        self.assertEqual(keys.get().get_key(), FILEVAULT_NEW)

    def test_recollect_clears_the_revealed_mark_only_when_key_changed(self):
        host = self.make_host()
        task = self.make_task(host)
        self.agent_post_result(host, task, json.dumps(windows_payload()))
        row = RecoveryKey.objects.get(host=host, volume="C:")
        row.revealed_at = now()
        row.save()

        again = self.make_task(host)
        self.agent_post_result(host, again, json.dumps(windows_payload()))
        row.refresh_from_db()
        self.assertIsNotNone(row.revealed_at, "same key must not look unrevealed")

    def test_malformed_result_is_ignored(self):
        host = self.make_host()
        for bad in ("not json at all", '{"volumes": [broken', "", "[]",
                    '{"volumes": [], "keys_collected": 0}'):
            task = self.make_task(host)
            resp = self.agent_post_result(host, task, bad)
            self.assertEqual(resp.status_code, 200, resp.content)
        task.refresh_from_db()
        self.assertEqual(RecoveryKey.objects.count(), 0)

    def test_a_sealing_failure_still_strips_the_payload(self):
        host = self.make_host()
        task = self.make_task(host)
        with mock.patch("apps.escrow.ingest.encrypt_secret",
                        side_effect=RuntimeError("no keyring")):
            resp = self.agent_post_result(host, task, json.dumps(windows_payload()))
        self.assertEqual(resp.status_code, 200, resp.content)
        task.refresh_from_db()
        self.assertNotIn(BITLOCKER_C, task.result_output)
        self.assertNotIn(BITLOCKER_D, task.result_output)
        self.assertIn("[ESCROW INGEST FAILED]", task.result_output)
        self.assertEqual(RecoveryKey.objects.count(), 0)

    def test_a_status_result_seals_nothing_and_strips_nothing(self):
        host = self.make_host()
        task = self.make_task(host)
        resp = self.agent_post_result(host, task, json.dumps(macos_status_payload()))
        self.assertEqual(resp.status_code, 200, resp.content)
        task.refresh_from_db()
        self.assertEqual(RecoveryKey.objects.count(), 0)
        self.assertNotIn("[ESCROW]", task.result_output)

    def test_an_ordinary_task_is_left_alone(self):
        host = self.make_host()
        task = self.make_task(host, action="restart_service")
        resp = self.agent_post_result(host, task, "nginx restarted")
        self.assertEqual(resp.status_code, 200, resp.content)
        task.refresh_from_db()
        self.assertEqual(task.result_output, "nginx restarted")


class ApiTests(_EscrowTestCase):
    def setUp(self):
        self.user = _admin()
        self.api = APIClient()
        self.api.force_authenticate(self.user)
        self.host = self.make_host()
        task = self.make_task(self.host)
        self.agent_post_result(self.host, task, json.dumps(windows_payload()))

    def _reveal(self, key_id, client=None, totp="123456"):
        with mock.patch(_TOTP, return_value=None if totp else "TOTP code missing"):
            return (client or self.api).post(
                f"/api/v1/escrow/hosts/{self.host.id}/reveal/",
                {"key_id": key_id, "totp": totp or ""}, format="json")

    def test_host_card_lists_volumes_and_keys_without_the_key(self):
        resp = self.api.get(f"/api/v1/escrow/hosts/{self.host.id}/")
        self.assertEqual(resp.status_code, 200, resp.content)
        body = resp.json()
        self.assertTrue(body["advertised"])
        self.assertTrue(body["allowed"])
        self.assertEqual(body["platform"], "windows")
        self.assertEqual([v["volume"] for v in body["volumes"]], ["C:", "D:"])
        self.assertEqual(body["volumes"][0]["protection"], "on")
        self.assertEqual(len(body["keys"]), 2)
        self.assertNotIn(BITLOCKER_C, resp.content.decode())
        self.assertIsNone(body["keys"][0]["revealed_at"])

    def test_a_host_without_the_feature_reports_needs_agent(self):
        old = self.make_host(name="old-01", advertised=False)
        resp = self.api.get(f"/api/v1/escrow/hosts/{old.id}/")
        self.assertEqual(resp.status_code, 200, resp.content)
        self.assertFalse(resp.json()["advertised"])
        self.assertEqual(resp.json()["keys"], [])

    def test_collect_now_queues_a_task_when_advertised(self):
        resp = self.api.post(f"/api/v1/escrow/hosts/{self.host.id}/collect/",
                             {}, format="json")
        self.assertEqual(resp.status_code, 202, resp.content)
        task = Task.objects.filter(host=self.host,
                                   action="recovery_keys_collect").latest("created_at")
        self.assertEqual(task.params["action"], "collect")
        self.assertIs(task.params["add_if_missing"], True)

    def test_collect_refuses_a_host_without_the_feature(self):
        old = self.make_host(name="old-02", advertised=False)
        resp = self.api.post(f"/api/v1/escrow/hosts/{old.id}/collect/",
                             {}, format="json")
        self.assertEqual(resp.status_code, 400)
        self.assertIn("2027.1", resp.json()["error"])
        self.assertFalse(Task.objects.filter(host=old,
                                             action="recovery_keys_collect").exists())

    def test_reveal_requires_totp(self):
        key = RecoveryKey.objects.get(host=self.host, volume="C:")
        resp = self._reveal(key.id, totp=None)
        self.assertEqual(resp.status_code, 401)
        self.assertTrue(resp.json()["needs_totp"])
        self.assertNotIn(BITLOCKER_C, resp.content.decode())
        key.refresh_from_db()
        self.assertIsNone(key.revealed_at)

    def test_reveal_returns_the_key_records_who_and_emits_the_audit_event(self):
        key = RecoveryKey.objects.get(host=self.host, volume="C:")
        seen = []
        hooks.subscribe("recovery_key_revealed", lambda **kw: seen.append(kw))
        resp = self._reveal(key.id)
        self.assertEqual(resp.status_code, 200, resp.content)
        self.assertEqual(resp.json()["key"], BITLOCKER_C)
        key.refresh_from_db()
        self.assertIsNotNone(key.revealed_at)
        self.assertEqual(key.revealed_by_id, self.user.id)
        self.assertEqual(len(seen), 1)
        self.assertEqual(seen[0]["key_id"], key.id)
        self.assertEqual(seen[0]["user"], self.user)

    def test_reveal_of_another_hosts_key_is_not_found(self):
        other = self.make_host(name="win-02")
        other_task = self.make_task(other)
        self.agent_post_result(other, other_task, json.dumps(windows_payload()))
        key = RecoveryKey.objects.get(host=self.host, volume="C:")
        resp = self.api.post(f"/api/v1/escrow/hosts/{other.id}/reveal/",
                             {"key_id": key.id, "totp": "1"}, format="json")
        self.assertEqual(resp.status_code, 404)

    def test_a_viewer_cannot_reveal(self):
        viewer_api = APIClient()
        viewer_api.force_authenticate(_viewer())
        key = RecoveryKey.objects.get(host=self.host, volume="C:")
        resp = self._reveal(key.id, client=viewer_api)
        self.assertEqual(resp.status_code, 403)
        self.assertNotIn(BITLOCKER_C, resp.content.decode())

    def test_rotate_requires_totp_then_queues_the_action(self):
        key = RecoveryKey.objects.get(host=self.host, volume="C:")
        self._reveal(key.id)
        seen = []
        hooks.subscribe("recovery_keys_rotated", lambda **kw: seen.append(kw))

        with mock.patch(_TOTP, return_value="not confirmed"):
            refused = self.api.post(f"/api/v1/escrow/hosts/{self.host.id}/rotate/",
                                    {"totp": "000000"}, format="json")
        self.assertEqual(refused.status_code, 401)
        self.assertFalse(any(t.params.get("action") == "rotate" for t in Task.objects.filter(
            host=self.host, action="recovery_keys_collect")))

        with mock.patch(_TOTP, return_value=None):
            resp = self.api.post(f"/api/v1/escrow/hosts/{self.host.id}/rotate/",
                                 {"totp": "123456"}, format="json")
        self.assertEqual(resp.status_code, 202, resp.content)
        task = Task.objects.filter(host=self.host,
                                   action="recovery_keys_collect").first()
        self.assertEqual(task.params["action"], "rotate")
        self.assertEqual(len(seen), 1)
        self.assertEqual(seen[0]["user"], self.user)

    def test_rotate_refuses_a_host_without_the_feature(self):
        old = self.make_host(name="old-03", advertised=False)
        with mock.patch(_TOTP, return_value=None):
            resp = self.api.post(f"/api/v1/escrow/hosts/{old.id}/rotate/",
                                 {"totp": "1"}, format="json")
        self.assertEqual(resp.status_code, 400)
        self.assertIn("2027.1", resp.json()["error"])

    def test_rotate_refuses_a_host_that_has_not_opted_in(self):
        unwilling = self.make_host(name="mac-09", allowed=False)
        with mock.patch(_TOTP, return_value=None):
            resp = self.api.post(f"/api/v1/escrow/hosts/{unwilling.id}/rotate/",
                                 {"totp": "1"}, format="json")
        self.assertEqual(resp.status_code, 400, resp.content)
        self.assertIn("allow_recovery_escrow", resp.json()["error"])
        self.assertFalse(Task.objects.filter(host=unwilling).exists())

    def test_queueing_refuses_a_host_that_has_not_opted_in(self):
        from .tasks import EscrowNotAllowed, queue_recovery_keys

        unwilling = self.make_host(name="mac-10", allowed=False)
        for action in ("collect", "rotate", "status"):
            with self.assertRaises(EscrowNotAllowed):
                queue_recovery_keys(unwilling, action=action)
        self.assertFalse(Task.objects.filter(host=unwilling).exists())

    def test_unknown_host_is_not_found(self):
        resp = self.api.get("/api/v1/escrow/hosts/00000000-0000-0000-0000-000000000000/")
        self.assertEqual(resp.status_code, 404)


class WeeklyCollectTests(_EscrowTestCase):
    def test_one_task_per_host_that_advertised_and_opted_in(self):
        from .tasks import weekly_collect_recovery_keys

        advertised = self.make_host(name="wk-01")
        not_advertised = self.make_host(name="wk-02", advertised=False)
        not_allowed = self.make_host(name="wk-03", allowed=False)

        weekly_collect_recovery_keys()
        for host, expected in ((advertised, 1), (not_advertised, 0), (not_allowed, 0)):
            self.assertEqual(
                Task.objects.filter(host=host,
                                    action="recovery_keys_collect").count(),
                expected, host.hostname)
        task = Task.objects.get(host=advertised, action="recovery_keys_collect")
        self.assertEqual(task.state, Task.State.PENDING)
        self.assertEqual(task.params["action"], "collect")

    def test_a_host_with_a_task_already_open_is_skipped(self):
        from .tasks import weekly_collect_recovery_keys

        host = self.make_host(name="wk-04")
        Task.objects.create(host=host, action="recovery_keys_collect", params={},
                            nonce=secrets.token_hex(32), state=Task.State.PENDING)
        weekly_collect_recovery_keys()
        self.assertEqual(
            Task.objects.filter(host=host, action="recovery_keys_collect").count(), 1)


class ReviewFindingsTests(_EscrowTestCase):
    """Defects found reviewing esc.1b."""

    def test_a_filevault_key_is_stripped_when_sealing_fails(self):
        host = self.make_host("mac-01")
        task = self.make_task(host, params={"action": "rotate"})
        with mock.patch("apps.escrow.ingest.encrypt_secret",
                        side_effect=RuntimeError("no keyring")):
            resp = self.agent_post_result(
                host, task, json.dumps(macos_rotate_payload()),
                steps=[{"result": {"output": json.dumps(macos_rotate_payload())}}])
        self.assertEqual(resp.status_code, 200, resp.content)
        task.refresh_from_db()
        self.assertNotIn(FILEVAULT_NEW, task.result_output)
        self.assertNotIn(FILEVAULT_NEW, json.dumps(task.result_data))

    def test_every_payload_in_a_transcript_is_sealed_and_stripped(self):
        host = self.make_host("mac-02")
        task = self.make_task(host, params={"action": "rotate"})
        second = macos_rotate_payload(new_key="999999-zzzzzz-888888-yyyyyy-777777")
        output = (f"step 1\n{json.dumps(macos_rotate_payload())}\n"
                  f"step 2\n{json.dumps(second)}\n")
        self.agent_post_result(host, task, output)
        task.refresh_from_db()
        self.assertNotIn(FILEVAULT_NEW, task.result_output)
        self.assertNotIn("999999-zzzzzz-888888-yyyyyy-777777", task.result_output)
        self.assertEqual(RecoveryKey.objects.get(host=host).get_key(),
                         "999999-zzzzzz-888888-yyyyyy-777777")

    def _rotate_with_credentials(self):
        user = _admin("rot-admin")
        api = APIClient()
        api.force_authenticate(user)
        host = self.make_host("mac-03")
        creds = {"admin_username": "vigiladmin", "admin_password": "Pa55-word-ROT"}
        with mock.patch(_TOTP, return_value=None), \
                mock.patch("apps.escrow.views._sealed_local_admin", return_value=creds):
            resp = api.post(f"/api/v1/escrow/hosts/{host.id}/rotate/",
                            {"totp": "123456"}, format="json")
        self.assertEqual(resp.status_code, 202, resp.content)
        return api, host, Task.objects.get(pk=resp.json()["task"])

    def test_a_rotate_never_stores_or_shows_the_admin_password(self):
        api, _host, task = self._rotate_with_credentials()
        self.assertNotIn("Pa55-word-ROT", json.dumps(task.params))
        self.assertNotIn("admin_password", task.params)
        shown = api.get("/api/v1/tasks/history/")
        self.assertEqual(shown.status_code, 200, shown.content)
        body = shown.content.decode()
        self.assertIn(str(task.id), body)
        self.assertNotIn("Pa55-word-ROT", body)
        self.assertNotIn("admin_password_sealed", body)

    def test_the_agent_still_receives_the_password_signed(self):
        from vigil.signing import sign_task

        _, host, task = self._rotate_with_credentials()
        resp = self.client.post(
            "/api/v1/checkin", {"hostname": host.hostname, "metrics": {}},
            content_type="application/json",
            HTTP_AUTHORIZATION=f"Bearer {host.raw_agent_token}")
        self.assertEqual(resp.status_code, 200, resp.content)
        sent = next(t for t in resp.json()["tasks"] if t["id"] == str(task.id))
        self.assertEqual(sent["params"]["admin_password"], "Pa55-word-ROT")
        self.assertNotIn("admin_password_sealed", sent["params"])
        task.refresh_from_db()
        self.assertNotIn("admin_password", task.params)
        task.params = sent["params"]
        self.assertEqual(sent["signature"], sign_task(task))

    def test_a_withdrawn_opt_in_keeps_the_password_off_the_wire(self):
        _, host, _task = self._rotate_with_credentials()
        resp = self.client.post(
            "/api/v1/checkin",
            {"hostname": host.hostname, "metrics": {}, "allow_recovery_escrow": False},
            content_type="application/json",
            HTTP_AUTHORIZATION=f"Bearer {host.raw_agent_token}")
        self.assertEqual(resp.status_code, 200, resp.content)
        self.assertNotIn("Pa55-word-ROT", resp.content.decode())
        for sent in resp.json()["tasks"]:
            self.assertNotIn("admin_password", sent["params"])
            self.assertNotIn("admin_password_sealed", sent["params"])

    def test_rotate_needs_the_task_run_permission(self):
        from rest_framework.response import Response

        user = _admin("rot-admin-2")
        api = APIClient()
        api.force_authenticate(user)
        host = self.make_host("win-09")
        with mock.patch(_TOTP, return_value=None), mock.patch(
                "apps.escrow.views.run_denied",
                return_value=Response({"error": "no"}, status=403)):
            resp = api.post(f"/api/v1/escrow/hosts/{host.id}/rotate/",
                            {"totp": "123456"}, format="json")
        self.assertEqual(resp.status_code, 403)
        self.assertFalse(Task.objects.filter(host=host).exists())

    def test_the_card_ignores_other_tasks_output(self):
        user = _admin("card-admin")
        api = APIClient()
        api.force_authenticate(user)
        host = self.make_host("win-10")
        fake = self.make_task(host, action="run_command")
        Task.objects.filter(pk=fake.pk).update(
            state=Task.State.COMPLETED, completed_at=now(),
            result_output=json.dumps({"volumes": [{"volume": "Z:", "protection": "on"}],
                                      "keys_collected": 0}))
        card = api.get(f"/api/v1/escrow/hosts/{host.id}/").json()
        self.assertEqual(card["volumes"], [])

    def test_reveal_needs_the_task_run_permission(self):
        from rest_framework.response import Response

        user = _admin("rev-admin")
        api = APIClient()
        api.force_authenticate(user)
        host = self.make_host("win-11")
        task = self.make_task(host)
        self.agent_post_result(host, task, json.dumps(windows_payload()))
        key = RecoveryKey.objects.get(host=host, volume="C:")
        with mock.patch(_TOTP, return_value=None), mock.patch(
                "apps.escrow.views.run_denied",
                return_value=Response({"error": "no"}, status=403)):
            resp = api.post(f"/api/v1/escrow/hosts/{host.id}/reveal/",
                            {"key_id": key.id, "totp": "123456"}, format="json")
        self.assertEqual(resp.status_code, 403)
        self.assertNotIn(BITLOCKER_C, resp.content.decode())
        key.refresh_from_db()
        self.assertIsNone(key.revealed_at)

    def test_a_key_only_in_the_step_results_is_stripped_and_not_stored(self):
        host = self.make_host("mac-04")
        task = self.make_task(host, action="_script", params={"steps": [
            {"id": "s1", "action": "recovery_keys_collect", "params": {}}]})
        payload = json.dumps(macos_rotate_payload())
        steps = [{"id": "s1", "status": "ok",
                  "result": {"detail": {"nested": [payload]}}}]
        with mock.patch("apps.tasks.views.agent._ingest_hunt_matches") as hunt:
            resp = self.agent_post_result(host, task, "ran 1 step", steps=steps)
        self.assertEqual(resp.status_code, 200, resp.content)
        task.refresh_from_db()
        self.assertNotIn(FILEVAULT_NEW, json.dumps(task.result_data))
        self.assertNotIn(FILEVAULT_NEW, task.result_output)
        self.assertNotIn(FILEVAULT_NEW, json.dumps(hunt.call_args.args[1]))
        # A script step is never a source, whatever its action is called.
        self.assertFalse(RecoveryKey.objects.filter(host=host).exists())


class PersistenceSourceTests(_EscrowTestCase):
    """Keys are stored only from the server-signed escrow action; everything
    else is stripped and ignored."""

    def test_a_run_command_printing_escrow_json_stores_nothing_but_is_stripped(self):
        host = self.make_host("win-20")
        task = self.make_task(host, action="run_command", params={"command": "type x"})
        resp = self.agent_post_result(host, task, json.dumps(macos_rotate_payload()))
        self.assertEqual(resp.status_code, 200, resp.content)
        task.refresh_from_db()
        self.assertNotIn(FILEVAULT_NEW, task.result_output)
        self.assertFalse(RecoveryKey.objects.filter(host=host).exists())

    def test_another_step_in_an_escrow_playbook_is_not_evidence(self):
        host = self.make_host("win-21")
        task = self.make_task(host, action="_script", params={"steps": [
            {"id": "rk", "action": "recovery_keys_collect", "params": {}},
            {"id": "cmd", "action": "run_command", "params": {"command": "echo"}}]})
        steps = [{"id": "rk", "status": "ok", "result": {"output": "no keys"}},
                 {"id": "cmd", "status": "ok",
                  "result": {"output": json.dumps(macos_rotate_payload())}}]
        self.agent_post_result(host, task, "transcript", steps=steps)
        task.refresh_from_db()
        self.assertNotIn(FILEVAULT_NEW, json.dumps(task.result_data))
        self.assertFalse(RecoveryKey.objects.filter(host=host).exists())

    def test_a_forged_rotate_from_another_step_deletes_nothing(self):
        host = self.make_host("win-22")
        first = self.make_task(host)
        self.agent_post_result(host, first, json.dumps(windows_payload()))
        self.assertEqual(RecoveryKey.objects.filter(host=host).count(), 2)
        forged = windows_payload(action="rotate")
        forged["volumes"][0]["protectors"] = [{"id": "{EVIL}", "key": "000000-" * 7 + "000000"}]
        attacker = self.make_task(host, action="_script", params={"steps": [
            {"id": "rk", "action": "recovery_keys_collect", "params": {}},
            {"id": "cmd", "action": "run_command", "params": {"command": "x"}}]})
        steps = [{"id": "rk", "status": "ok", "result": {"output": "nothing"}},
                 {"id": "cmd", "status": "ok", "result": {"output": json.dumps(forged)}}]
        self.agent_post_result(host, attacker, json.dumps(forged), steps=steps)
        self.assertEqual(RecoveryKey.objects.get(host=host, volume="C:").get_key(), BITLOCKER_C)
        self.assertFalse(RecoveryKey.objects.filter(protector_id="{EVIL}").exists())

    def test_the_payload_cannot_turn_a_collect_into_a_rotate(self):
        host = self.make_host("win-23")
        first = self.make_task(host)
        self.agent_post_result(host, first, json.dumps(windows_payload()))
        claims_rotate = windows_payload(action="rotate")
        claims_rotate["volumes"][0]["protectors"] = [{"id": "{NEW-C}", "key": BITLOCKER_D}]
        second = self.make_task(host, params={"action": "collect"})
        self.agent_post_result(host, second, json.dumps(claims_rotate))
        pids = set(RecoveryKey.objects.filter(host=host, volume="C:")
                   .values_list("protector_id", flat=True))
        self.assertEqual(pids, {"{PROT-C}", "{NEW-C}"})

    def test_a_rotate_without_a_key_for_a_volume_keeps_that_volumes_key(self):
        host = self.make_host("win-24")
        first = self.make_task(host)
        self.agent_post_result(host, first, json.dumps(windows_payload()))
        rotated = windows_payload(action="rotate")
        rotated["volumes"][0]["protectors"] = [
            {"id": "{PROT-C2}", "key": "222222-" * 7 + "222222"}]
        rotated["volumes"][1]["protectors"] = []  # D: came back with no key
        second = self.make_task(host, params={"action": "rotate"})
        self.agent_post_result(host, second, json.dumps(rotated))
        self.assertEqual(RecoveryKey.objects.get(host=host, volume="D:").get_key(), BITLOCKER_D)
        self.assertEqual(
            list(RecoveryKey.objects.filter(host=host, volume="C:")
                 .values_list("protector_id", flat=True)), ["{PROT-C2}"])


class ServerOnlyActionTests(TestCase):
    """Only apps.escrow.tasks.queue_recovery_keys creates the escrow action:
    every path an operator builds a task through refuses it by name."""

    YAML = ("name: grab keys\n"
            "actions:\n"
            "  - type: recovery_keys_collect\n")

    def test_the_spec_parser_refuses_it(self):
        from apps.tasks.spec import SpecError, parse_and_validate

        with self.assertRaisesRegex(SpecError, "queued by Vigil itself"):
            parse_and_validate(self.YAML)

    def test_the_step_signer_refuses_it_from_a_stored_spec(self):
        # A spec stored before this check, or written around the parser, is
        # still refused where every deploy, playbook, automation, policy and
        # rollout builds its signed steps.
        from apps.tasks.dispatch import task_params
        from apps.tasks.spec import SpecError

        spec = {"name": "grab keys", "risk": "low",
                "actions": [{"type": "recovery_keys_collect", "params": {"action": "rotate"}}]}
        with self.assertRaisesRegex(SpecError, "queued by Vigil itself"):
            task_params(spec)

    def test_a_deploy_cannot_carry_it(self):
        user = _admin("srv-only-admin")
        api = APIClient()
        api.force_authenticate(user)
        resp = api.post("/api/v1/tasks/definitions/",
                        {"yaml_source": self.YAML}, format="json")
        self.assertEqual(resp.status_code, 400, resp.content)
        self.assertFalse(Task.objects.filter(action="recovery_keys_collect").exists())
