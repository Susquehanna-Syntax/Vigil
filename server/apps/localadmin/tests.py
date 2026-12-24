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
from .rotation import ACTION, FEATURE, new_password, policies_for, settle
from .tasks import rotate_due

TOKEN = "a" * 64
TOTP = "apps.accounts.totp.require_totp_confirmation"


class _Case(TestCase):
    def setUp(self):
        self.host = self.make_host("web-1", TOKEN)
        self.policy = LocalAdminPolicy.objects.create(name="servers", target_tags=["srv"], proven_at=now())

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
        self.assertEqual(card.json()[0]["passwords"][0]["state"], "current")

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
        good = {"name": "pcs", "target_tags": ["pc"], "rotate_days": 7}
        with patch(TOTP, return_value="no"):
            self.assertEqual(client.post(url, good, format="json").status_code, 401)
        with patch(TOTP, return_value=None):
            made = client.post(url, good, format="json")
            self.assertEqual((made.status_code, made.json()["length"]), (201, 24), made.content)
            for bad in ({"target_tags": []}, {"target": "site"}, {"target": "hosts"}, {"target": "x"},
                        {"linux_account": "root"}, {"linux_account": "a:b"}, {"length": 8},
                        {"windows_account": "DOM\\x"}, {"rotate_days": 0},
                        {"windows_account": "", "linux_account": ""}):
                answer = client.post(url, {"name": "n", "target_tags": ["t"], **bad}, format="json")
                self.assertEqual(answer.status_code, 400, bad)
            one = f"{url}{made.json()['id']}/"
            self.assertEqual(client.patch(one, {"enabled": False}, format="json").json()["enabled"], False)
            with patch("vigil.scoping.is_instance_admin", return_value=False):
                self.assertEqual(client.post(url, good, format="json").status_code, 403)
                self.assertEqual(client.patch(one, {}, format="json").status_code, 403)
                self.assertEqual(client.delete(one).status_code, 403)
                self.assertEqual(client.post(f"{one}rotate/").status_code, 403)
                self.assertEqual(client.get("/api/v1/local-admin/accounts/").status_code, 403)
        with patch(TOTP, return_value="no"):
            self.assertEqual(client.patch(one, {"enabled": True}, format="json").status_code, 401)
            self.assertEqual(client.post(f"{one}rotate/").status_code, 401)
        self.assertEqual(client.delete(one).status_code, 204)

    def test_the_accounts_to_choose_from(self):
        from apps.hosts.models import HostAccount

        pc = self.make_host("pc", "g" * 64, os="Windows 11 Pro")
        for host, name, admin in ((self.host, "ops", True), (self.host, "root", True),
                                  (self.host, "guest", False), (pc, "Administrator", True)):
            HostAccount.objects.create(host=host, name=name, uid=name, admin=admin)
        self.assertEqual(self.client_as().get("/api/v1/local-admin/accounts/").json(), [
            {"name": "Administrator", "system": "windows", "hosts": 1},
            {"name": "ops", "system": "linux", "hosts": 1}])

    def test_change_now_for_all_machines_of_a_policy(self):
        self.make_host("web-2", "b" * 64)
        url = f"/api/v1/local-admin/policies/{self.policy.pk}/rotate/"
        with patch(TOTP, return_value=None):
            client = self.client_as()
            self.assertEqual(client.post(url, {}, format="json").json(), {"queued": 2})
            self.assertEqual(client.post(url, {}, format="json").json(), {"queued": 0})

    def test_which_account_has_to_be_said_when_there_are_two(self):
        LocalAdminPolicy.objects.create(name="z", target="all", linux_account="ops", proven_at=now())
        client = self.client_as()
        with patch(TOTP, return_value=None):
            for body in ({}, {"account": "nobody"}, {"account": ["ops"]}):
                self.assertEqual(client.post(self.url("rotate/"), body, format="json").status_code, 409)
            self.assertEqual(client.post(self.url("rotate/"), {"account": "ops"}, format="json").status_code, 202)
        self.assertEqual(LocalAdminSecret.objects.get().account, "ops")

    def test_a_device_lock_leaves_the_managed_account_open(self):
        self.rotated()
        Host.objects.update(agent_allow_device_lock=True, agent_features=[FEATURE, "device_lock"])
        LocalAdminSecret.objects.update(account="helpdesk")
        for account, state in (("ops", "unconfirmed"), ("gone", "previous")):
            LocalAdminSecret.objects.create(host=self.host, account=account, state=state, sealed_password=b"x")
        with patch(TOTP, return_value=None):
            response = self.client_as().post(f"/api/v1/hosts/{self.host.pk}/lock/",
                                             {"message": "Call us", "totp": "1"}, format="json")
        self.assertLess(response.status_code, 300, response.content)
        self.assertEqual(Task.objects.get(action="device_lock").params["managed_admins"], ["helpdesk", "ops"])


class SeveralAccountsTests(_Case):
    def test_two_accounts_of_one_machine_do_not_touch_each_other(self):
        LocalAdminPolicy.objects.create(name="z", target="all", linux_account="ops", proven_at=now())
        rotate_due()
        first, second = self.check_in()
        self.answer(first["id"])
        self.answer(second["id"], "failed")
        settle(self.host)
        states = {s.account: s.state for s in self.host.local_admin_secrets.all()}
        self.assertEqual(sorted(states.values()), ["current", "unconfirmed"])

    def test_the_first_policy_by_name_has_the_account(self):
        LocalAdminPolicy.objects.create(name="a first", target="all", linux_account="vigiladmin")
        self.assertEqual({a: p.name for a, p in policies_for(self.host).items()}, {"vigiladmin": "a first"})
        LocalAdminPolicy.objects.filter(name="a first").update(linux_account="")
        self.assertEqual(policies_for(self.host), {"vigiladmin": self.policy})

    def test_which_machines(self):
        other = self.make_host("web-2", "b" * 64, tags=["db"])
        for fields, wanted in (({"target": "all"}, [True, True]),
                               ({"target": "tags", "target_tags": ["SRV"]}, [True, False]),
                               ({"target": "tags", "target_tags": []}, [False, False]),
                               ({"target": "hosts", "target_hosts": [str(other.pk)]}, [False, True]),
                               ({"target": "site", "target_site": None}, [False, False])):
            policy = LocalAdminPolicy(name="x", **fields)
            self.assertEqual([policy.covers(self.host), policy.covers(other)], wanted, fields)


class OneMachineFirstTests(_Case):
    def setUp(self):
        super().setUp()
        LocalAdminPolicy.objects.update(proven_at=None)
        self.make_host("web-2", "b" * 64)
        self.host.last_checkin = now()
        self.host.save()

    def test_the_others_follow_once_one_has_confirmed(self):
        self.rotated()
        self.assertEqual(LocalAdminSecret.objects.count(), 1)
        rotate_due()
        self.assertEqual(LocalAdminSecret.objects.count(), 2)

    def test_nothing_more_happens_when_it_fails_until_someone_says_so(self):
        self.rotated("failed", output="there is no account vigiladmin on this host")
        LocalAdminSecret.objects.update(created_at=now() - timedelta(days=9))
        rotate_due()
        self.assertEqual(LocalAdminSecret.objects.count(), 1)
        with patch(TOTP, return_value=None):
            answer = self.client_as().post(f"/api/v1/local-admin/policies/{self.policy.pk}/rotate/")
        self.assertEqual(answer.json(), {"queued": 1})
        self.assertEqual(LocalAdminSecret.objects.first().host.hostname, "web-2")

    def test_another_account_starts_with_one_machine_again(self):
        LocalAdminPolicy.objects.update(proven_at=now())
        url = f"/api/v1/local-admin/policies/{self.policy.pk}/"
        with patch(TOTP, return_value=None):
            client = self.client_as()
            self.assertIsNotNone(client.patch(url, {"rotate_days": 9}, format="json").json()["proven_at"])
            client.patch(url, {"linux_account": "ops"}, format="json")
        self.policy.refresh_from_db()
        self.assertIsNone(self.policy.proven_at)


class SamePasswordTests(_Case):
    def setUp(self):
        super().setUp()
        LocalAdminPolicy.objects.update(same_everywhere=True)
        self.other = self.make_host("web-2", "b" * 64)

    def words(self):
        return {s.get_password() for s in LocalAdminSecret.objects.exclude(state="previous")}

    def confirm_all(self):
        rotate_due()
        Task.objects.filter(state=Task.State.PENDING).update(
            state=Task.State.COMPLETED, completed_at=now(), dispatched_at=now())
        settle(self.host)
        settle(self.other)

    def test_one_word_for_all_and_all_change_together(self):
        self.confirm_all()
        [first] = self.words()
        self.assertNotIn(first.encode(), bytes(LocalAdminPolicy.objects.get().shared_password))
        # A machine that joins later gets the same one, and changes with the rest.
        late = self.make_host("web-3", "c" * 64)
        self.confirm_all()
        settle(late)
        self.assertEqual((self.words(), LocalAdminSecret.objects.count()), ({first}, 3))
        self.assertEqual(len(set(LocalAdminSecret.objects.values_list("rotation_due", flat=True))), 1)
        past = now() - timedelta(minutes=1)
        LocalAdminPolicy.objects.update(shared_until=past)
        self.confirm_all()
        settle(late)
        [second] = self.words()
        self.assertNotEqual(first, second)

    def test_seen_once_it_is_replaced_everywhere(self):
        self.confirm_all()
        secret = self.host.local_admin_secrets.get()
        with patch(TOTP, return_value=None):
            client = self.client_as()
            client.post(self.url("reveal/"), {"password_id": secret.pk, "totp": "1"}, format="json")
            self.assertEqual(client.post(self.url("rotate/"), {}, format="json").status_code, 409)
        for row in LocalAdminSecret.objects.all():
            self.assertLess(row.rotation_due, now() + timedelta(hours=9))
        self.assertLess(LocalAdminPolicy.objects.get().shared_until, now() + timedelta(hours=9))

    def test_it_stays_after_a_look_when_the_policy_says_so(self):
        LocalAdminPolicy.objects.update(change_after_reveal=False)
        self.confirm_all()
        with patch(TOTP, return_value=None):
            self.client_as().post(self.url("reveal/"), {
                "password_id": self.host.local_admin_secrets.get().pk, "totp": "1"}, format="json")
        self.assertGreater(self.host.local_admin_secrets.get().rotation_due, now() + timedelta(days=29))

    def test_a_policy_that_changes_to_one_for_all(self):
        LocalAdminPolicy.objects.update(same_everywhere=False)
        self.confirm_all()
        self.assertEqual(len(self.words()), 2)
        LocalAdminPolicy.objects.update(same_everywhere=True)
        self.confirm_all()
        self.assertEqual(len(self.words()), 1)

    def test_back_to_one_for_each(self):
        self.confirm_all()
        with patch(TOTP, return_value=None):
            self.client_as().patch(f"/api/v1/local-admin/policies/{self.policy.pk}/",
                                   {"same_everywhere": False}, format="json")
        self.assertIsNone(LocalAdminPolicy.objects.get().shared_password)
        self.confirm_all()
        self.assertEqual(len(self.words()), 2)

    def test_one_that_was_still_on_its_way_is_replaced_too(self):
        for ends in (Task.State.COMPLETED, Task.State.FAILED):
            LocalAdminSecret.objects.all().delete()
            LocalAdminPolicy.objects.update(same_everywhere=True, proven_at=now())
            rotate_due()
            LocalAdminPolicy.objects.update(same_everywhere=False, shared_password=None,
                                            shared_since=None, shared_until=None)
            Task.objects.filter(state=Task.State.PENDING).update(
                state=ends, completed_at=now(), dispatched_at=now())
            rotate_due()
            self.assertEqual(LocalAdminSecret.objects.filter(state="pending", shared=False).count(), 2, ends)

    def test_only_an_install_admin_sees_a_password_that_opens_other_machines(self):
        self.confirm_all()
        LocalAdminPolicy.objects.all().delete()     # it still opens them
        secret = self.host.local_admin_secrets.get()
        client = self.client_as()
        body = {"password_id": secret.pk, "totp": "1"}
        with patch(TOTP, return_value=None):
            with patch("vigil.scoping.is_instance_admin", return_value=False):
                refused = client.post(self.url("reveal/"), body, format="json")
            self.assertEqual((refused.status_code, "password" in refused.json()), (403, False))
            self.assertEqual(client.post(self.url("reveal/"), body, format="json").status_code, 200)
