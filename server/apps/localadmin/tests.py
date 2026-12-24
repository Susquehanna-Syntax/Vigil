"""Local admin passwords: chosen here, sent once, shown only with a code."""

import json
from datetime import timedelta
from unittest.mock import patch

from django.contrib.auth import get_user_model
from django.test import TestCase
from django.utils.timezone import now
from rest_framework.test import APIClient

from apps.accounts.models import Role, UserProfile
from apps.hosts.models import Host
from apps.tasks.models import Task
from vigil import hooks

from .models import LocalAdminPolicy, LocalAdminSecret
from .rotation import ACTION, FEATURE, new_password, settle
from .tasks import rotate_due

TOKEN = "a" * 64
TOTP = "apps.accounts.totp.require_totp_confirmation"


class _Case(TestCase):
    def setUp(self):
        self.host = self.make_host("web-1", TOKEN)
        self.policy = LocalAdminPolicy.objects.create(name="servers", tag="srv")

    def make_host(self, name, token, **extra):
        return Host.objects.create(**{
            "hostname": name, "agent_token": token, "status": Host.Status.ONLINE, "os": "Debian 13",
            "mode": Host.Mode.MANAGED, "tags": ["srv"], "agent_features": [FEATURE],
            "agent_allow_local_admin": True, **extra})

    def client_as(self, role=Role.ADMIN):
        user = get_user_model().objects.create_user(f"{role}-{get_user_model().objects.count()}", password="pw")
        UserProfile.objects.create(user=user, role=role)
        client = APIClient()
        client.force_authenticate(user)
        return client

    def check_in(self, **body):
        response = APIClient().post(
            "/api/v1/checkin",
            {"hostname": self.host.hostname, "mode": "managed", "features": [FEATURE],
             "allow_local_admin": True, **body},
            format="json", HTTP_AUTHORIZATION=f"Bearer {TOKEN}")
        self.assertEqual(response.status_code, 200, response.content)
        return response.json()["tasks"]

    def answer(self, task_id, state="completed", output="ok", **extra):
        return APIClient().post("/api/v1/tasks/result/",
                                {"task_id": str(task_id), "state": state, "output": output, **extra},
                                format="json", HTTP_AUTHORIZATION=f"Bearer {TOKEN}")

    def rotated(self, state="completed", **extra):
        """One whole rotation by the schedule; the password the host was sent."""
        rotate_due()
        [task] = self.check_in()
        self.answer(task["id"], state, **extra)
        settle(self.host)
        return task["params"]["password"]

    def states(self):
        return [s.state for s in self.host.local_admin_secrets.all()]

    def url(self, tail=""):
        return f"/api/v1/local-admin/hosts/{self.host.pk}/{tail}"


class RotationTests(_Case):
    def test_the_host_is_told_once_and_vigil_keeps_it_sealed(self):
        rotate_due()
        task = Task.objects.get(action=ACTION)
        password = task.local_admin_secret.get_password()
        [sent] = self.check_in()
        self.assertEqual(sent["params"], {"account": "vigiladmin", "create_if_missing": False,
                                          "password": password})
        self.assertEqual(self.check_in(), [])
        self.assertNotIn(password.encode(), bytes(task.local_admin_secret.sealed_password))
        self.assertNotIn(password, json.dumps(Task.objects.values_list("params", flat=True)[0]))
        seen = self.client_as().get("/api/v1/tasks/").content.decode()
        self.assertNotIn(password, seen)

        self.assertEqual(self.states(), ["pending"])
        self.assertEqual(self.answer(sent["id"], output=f"set to {password}",
                                     steps=[{"id": "x", "status": "ok", "output": password}]).status_code, 200)
        task.refresh_from_db()
        self.assertNotIn(password, task.result_output + json.dumps(task.result_data))
        settle(self.host)
        current = LocalAdminSecret.objects.get()
        self.assertEqual((current.state, current.get_password()), ("current", password))
        self.assertAlmostEqual(current.rotation_due, now() + timedelta(days=30), delta=timedelta(minutes=1))

    def test_a_failure_keeps_both_passwords(self):
        first = self.rotated()
        LocalAdminSecret.objects.update(rotation_due=now())
        second = self.rotated("failed", output="chpasswd failed")
        self.assertEqual(self.states(), ["unconfirmed", "current"])
        self.assertEqual([s.get_password() for s in self.host.local_admin_secrets.all()], [second, first])
        rotate_due()
        self.assertEqual(self.states(), ["unconfirmed", "current"], "not again within a day")
        LocalAdminSecret.objects.update(created_at=now() - timedelta(days=2))
        self.rotated()
        self.assertEqual(self.states(), ["current", "previous", "previous"])

    def test_the_schedule_gives_up_after_a_few_tries_but_loses_nothing(self):
        for _ in range(7):
            rotate_due()
            for task in self.check_in():
                self.answer(task["id"], "failed")
            settle(self.host)
            LocalAdminSecret.objects.update(created_at=now() - timedelta(days=2))
        self.assertEqual(self.states(), ["unconfirmed"] * 5)

    def test_a_task_that_never_left_leaves_nothing(self):
        rotate_due()
        Task.objects.update(state=Task.State.EXPIRED)
        settle(self.host)
        self.assertEqual(self.states(), [])

    def test_a_silent_host_and_an_answer_that_comes_late(self):
        rotate_due()
        [task] = self.check_in()
        Task.objects.update(state=Task.State.EXPIRED, completed_at=now())
        settle(self.host)
        self.assertEqual(self.states(), ["unconfirmed"])
        Task.objects.filter(pk=task["id"]).update(state=Task.State.COMPLETED)
        settle(self.host)
        self.assertEqual(self.states(), ["current"])

    def test_a_late_answer_does_not_replace_a_newer_password(self):
        rotate_due()
        self.check_in()
        old = LocalAdminSecret.objects.get()
        Task.objects.update(state=Task.State.EXPIRED, completed_at=now())
        settle(self.host)
        LocalAdminSecret.objects.update(created_at=now() - timedelta(days=2))
        newer = self.rotated()
        Task.objects.filter(pk=old.task_id).update(state=Task.State.COMPLETED)
        settle(self.host)
        self.assertEqual(self.host.local_admin_secrets.get(state="current").get_password(), newer)

    def test_a_deleted_task_does_not_take_the_password_with_it(self):
        self.rotated()
        rotate_due()
        LocalAdminSecret.objects.update(rotation_due=now())
        rotate_due()
        self.check_in()
        Task.objects.all().delete()
        settle(self.host)
        self.assertEqual(self.states(), ["unconfirmed", "current"])

    def test_only_three_earlier_ones_are_kept(self):
        for _ in range(6):
            self.rotated()
            LocalAdminSecret.objects.update(rotation_due=now())
        self.assertEqual(self.states(), ["current"] + ["previous"] * 3)

    def test_who_is_changed(self):
        self.make_host("other-tag", "b" * 64, tags=["srv2"])
        self.make_host("not-opted-in", "c" * 64, agent_allow_local_admin=False)
        self.make_host("old-agent", "d" * 64, agent_features=[])
        self.make_host("monitor", "e" * 64, mode=Host.Mode.MONITOR)
        self.make_host("waiting", "f" * 64, status=Host.Status.PENDING)
        windows = self.make_host("pc", "g" * 64, os="Windows 11 Pro")
        rotate_due()
        rotate_due()
        self.assertEqual({(s.host.hostname, s.account) for s in LocalAdminSecret.objects.all()},
                         {("web-1", "vigiladmin"), ("pc", "Administrator")})
        self.assertEqual(LocalAdminSecret.objects.filter(host=windows).count(), 1)
        LocalAdminPolicy.objects.update(enabled=False)
        LocalAdminSecret.objects.all().delete()
        rotate_due()
        self.assertFalse(LocalAdminSecret.objects.exists())

    def test_consent_withdrawn_after_queueing(self):
        rotate_due()
        [task] = self.check_in(allow_local_admin=False)
        self.assertNotIn("password", task["params"])

    def test_a_password_goes_only_with_its_own_task(self):
        rotate_due()
        mine = Task.objects.get()
        Task.objects.create(host=self.host, action=ACTION, params=mine.params, nonce="n" * 64,
                            state=Task.State.PENDING)
        sent = {t["id"]: "password" in t["params"] for t in self.check_in()}
        self.assertEqual(sorted(sent.values()), [False, True])
        self.assertTrue(sent[str(mine.pk)])

    def test_nobody_can_build_a_task_with_it(self):
        from apps.tasks.registry import ACTION_REGISTRY, SERVER_ONLY_ACTIONS
        self.assertIn(ACTION, SERVER_ONLY_ACTIONS)
        self.assertNotIn(ACTION, ACTION_REGISTRY)

    def test_passwords(self):
        words = {new_password(14) for _ in range(200)}
        self.assertEqual(len(words), 200)
        for word in words:
            self.assertRegex(word, r"^(?=.*[a-z])(?=.*[A-Z])(?=.*\d)(?=.*[!#%+=@_-])[A-Za-z0-9!#%+=@_-]{14}$")


class ApiTests(_Case):
    def test_reveal(self):
        password = self.rotated()
        secret = LocalAdminSecret.objects.get()
        client, body = self.client_as(), {"password_id": secret.pk, "totp": "1"}
        with patch(TOTP, return_value="wrong code"):
            refused = client.post(self.url("reveal/"), body, format="json")
        self.assertEqual((refused.status_code, refused.json()["needs_totp"]), (401, True))
        secret.refresh_from_db()
        self.assertIsNone(secret.revealed_at)

        with patch(TOTP, return_value=None), patch.object(hooks, "emit") as emit:
            shown = client.post(self.url("reveal/"), body, format="json")
        self.assertEqual(shown.json()["password"], password)
        self.assertEqual(shown["Cache-Control"], "no-store")
        self.assertEqual(emit.call_args.args, ("local_admin_revealed",))
        self.assertNotIn(password, str(emit.call_args))
        secret.refresh_from_db()
        self.assertAlmostEqual(secret.rotation_due, now() + timedelta(hours=8), delta=timedelta(minutes=1))

        card = client.get(self.url())
        self.assertNotIn(password, card.content.decode())
        self.assertEqual(card.json()["passwords"][0]["state"], "current")

    def test_the_page_lists_covered_hosts_and_those_with_a_password(self):
        password = self.rotated()
        self.make_host("plain", "p" * 64, tags=[])
        client, url = self.client_as(), "/api/v1/local-admin/hosts/"
        answer = client.get(url)
        self.assertNotIn(password, answer.content.decode())
        [row] = answer.json()
        self.assertEqual((row["hostname"], row["passwords"][0]["state"]), (self.host.hostname, "current"))
        LocalAdminPolicy.objects.all().delete()
        [row] = client.get(url).json()
        self.assertIsNone(row["policy"])
        with patch("apps.localadmin.views.is_admin_of", return_value=False):
            self.assertEqual(client.get(url).json(), [])
        self.assertEqual(self.client_as(Role.OPERATOR).get(url).status_code, 403)

    def test_the_page_knows_a_change_that_just_finished(self):
        rotate_due()
        [task] = self.check_in()
        self.answer(task["id"])
        [row] = self.client_as().get("/api/v1/local-admin/hosts/").json()
        self.assertEqual(row["passwords"][0]["state"], "current")

    def test_a_password_seen_while_it_is_being_set_is_still_replaced_soon(self):
        rotate_due()
        [task] = self.check_in()
        with patch(TOTP, return_value=None):
            self.client_as().post(self.url("reveal/"), {"password_id": LocalAdminSecret.objects.get().pk,
                                                       "totp": "1"}, format="json")
        self.answer(task["id"])
        settle(self.host)
        self.assertLess(LocalAdminSecret.objects.get().rotation_due, now() + timedelta(hours=9))

    def test_another_hosts_password_is_not_here(self):
        self.rotated()
        secret = LocalAdminSecret.objects.get()
        other = self.make_host("web-2", "b" * 64)
        with patch(TOTP, return_value=None):
            response = self.client_as().post(f"/api/v1/local-admin/hosts/{other.pk}/reveal/",
                                             {"password_id": secret.pk, "totp": "1"}, format="json")
        self.assertEqual(response.status_code, 404)

    def test_rotate_now(self):
        client = self.client_as()
        with patch(TOTP, return_value="no"):
            self.assertEqual(client.post(self.url("rotate/"), {}, format="json").status_code, 401)
        self.assertFalse(Task.objects.exists())
        with patch(TOTP, return_value=None):
            self.assertEqual(client.post(self.url("rotate/"), {}, format="json").status_code, 202)
            again = client.post(self.url("rotate/"), {}, format="json")
        self.assertEqual((again.status_code, Task.objects.count()), (409, 1))

    def test_a_host_that_would_refuse_is_not_asked(self):
        Host.objects.update(agent_allow_local_admin=False)
        with patch(TOTP, return_value=None):
            response = self.client_as().post(self.url("rotate/"), {}, format="json")
        self.assertEqual(response.status_code, 409)
        self.assertIn("allow_local_admin: true", response.json()["detail"])
        self.assertFalse(LocalAdminSecret.objects.exists())

    def test_someone_who_may_not_run_tasks_here(self):
        from rest_framework.response import Response

        self.rotated()
        client, body = self.client_as(), {"password_id": LocalAdminSecret.objects.get().pk, "totp": "1"}
        for tail in ("reveal/", "rotate/"):
            with patch(TOTP, return_value=None), patch("apps.localadmin.views.run_denied",
                                                       return_value=Response(status=403)):
                self.assertEqual(client.post(self.url(tail), body, format="json").status_code, 403)

    def test_admins_only_and_in_scope_only(self):
        for role in (Role.VIEWER, Role.OPERATOR):
            client = self.client_as(role)
            for call in (client.get(self.url()), client.post(self.url("reveal/")), client.post(self.url("rotate/")),
                         client.get("/api/v1/local-admin/policies/")):
                self.assertEqual(call.status_code, 403)
        admin = self.client_as()
        with patch("vigil.scoping.writes.visible_host", return_value=None):
            for call in (admin.get(self.url()), admin.post(self.url("reveal/")), admin.post(self.url("rotate/"))):
                self.assertEqual(call.status_code, 404)

    def test_policies(self):
        client, url = self.client_as(), "/api/v1/local-admin/policies/"
        made = client.post(url, {"name": "pcs", "tag": "pc", "rotate_days": 7}, format="json")
        self.assertEqual((made.status_code, made.json()["length"]), (201, 24))
        for bad in ({"tag": ""}, {"linux_account": "root"}, {"linux_account": "a:b"}, {"length": 8},
                    {"windows_account": "DOM\\x"}, {"rotate_days": 0}):
            self.assertEqual(client.post(url, {"name": "n", "tag": "t", **bad}, format="json").status_code, 400, bad)
        one = f"{url}{made.json()['id']}/"
        self.assertEqual(client.patch(one, {"enabled": False}, format="json").json()["enabled"], False)
        with patch("vigil.scoping.is_instance_admin", return_value=False):
            self.assertEqual(client.post(url, {"name": "z", "tag": "t"}, format="json").status_code, 403)
            self.assertEqual(client.patch(one, {}, format="json").status_code, 403)
            self.assertEqual(client.delete(one).status_code, 403)
        self.assertEqual(client.delete(one).status_code, 204)

    def test_a_device_lock_leaves_the_managed_account_open(self):
        self.rotated()
        Host.objects.update(agent_allow_device_lock=True, agent_features=[FEATURE, "device_lock"])
        LocalAdminSecret.objects.update(account="helpdesk")
        with patch(TOTP, return_value=None):
            response = self.client_as().post(f"/api/v1/hosts/{self.host.pk}/lock/",
                                             {"message": "Call us", "totp": "1"}, format="json")
        self.assertLess(response.status_code, 300, response.content)
        self.assertEqual(Task.objects.get(action="device_lock").params["managed_admin"], "helpdesk")
