"""Local account inventory ingest, fleet reads, and account actions."""
from unittest.mock import patch

from django.contrib.auth import get_user_model
from django.test import TestCase
from rest_framework.test import APIClient

from apps.accounts.models import Role, UserProfile
from apps.hosts.models import Host
from apps.tasks.models import Task


TOKEN = "a" * 64


def _account_model():
    from apps.hosts.models import HostAccount
    return HostAccount


def _account(name="alice", uid=1001, admin=True, **extra):
    return {
        "name": name,
        "uid": uid,
        "admin": admin,
        "disabled": False,
        "shell": "/bin/bash",
        "last_login": None,
        "keys": [],
        "keys_unreadable": False,
        **extra,
    }


class AccountInventoryTests(TestCase):
    def setUp(self):
        self.host = Host.objects.create(
            hostname="accounts-1", agent_token=TOKEN, status=Host.Status.ONLINE,
            mode=Host.Mode.MANAGED, os="Debian 13")
        self.client = APIClient()

    def checkin(self, payload):
        return self.client.post(
            "/api/v1/checkin", {"hostname": self.host.hostname, **payload},
            format="json", HTTP_AUTHORIZATION=f"Bearer {TOKEN}")

    def test_a_report_replaces_the_hosts_whole_inventory(self):
        response = self.checkin({"accounts_inventory": [
            _account(), _account("bob", 1002, False, disabled=None),
        ]})
        self.assertEqual(response.status_code, 200, response.content)
        HostAccount = _account_model()
        rows = {row.name: row for row in HostAccount.objects.filter(host=self.host)}
        self.assertEqual(set(rows), {"alice", "bob"})
        self.assertEqual(rows["alice"].uid, "1001")
        self.assertIsNone(rows["bob"].disabled)

        response = self.checkin({"accounts_inventory": [_account("carol", 1003)]})
        self.assertEqual(response.status_code, 200, response.content)
        self.assertEqual(list(HostAccount.objects.filter(host=self.host).values_list("name", flat=True)),
                         ["carol"])
        self.checkin({"accounts_inventory": []})
        self.assertFalse(HostAccount.objects.filter(host=self.host).exists())

    def test_bad_reports_are_refused_without_breaking_checkin(self):
        self.checkin({"accounts_inventory": [_account()]})
        HostAccount = _account_model()
        before = list(HostAccount.objects.filter(host=self.host).values_list("name", flat=True))
        bad_reports = [
            None, {}, "not-a-list",
            [_account(name=7)],
            [_account(name="a\x00b")],
            [_account(uid=True)],
            [_account(admin="yes")],
            [_account(disabled="no")],
            [_account(shell="x" * 300)],
            [_account(last_login="not-a-date")],
            [_account(keys=[{"fingerprint": "SHA256:x", "comment": "x", "key": "secret"}])],
            [_account(keys=[{} for _ in range(51)])],
            [_account() for _ in range(501)],
        ]
        for report in bad_reports:
            with self.subTest(report=str(report)[:100]):
                response = self.checkin({"accounts_inventory": report})
                self.assertEqual(response.status_code, 200, response.content)
                self.assertEqual(
                    list(HostAccount.objects.filter(host=self.host).values_list("name", flat=True)),
                    before)

    def test_unreadable_keys_are_data_not_a_failed_checkin(self):
        response = self.checkin({"accounts_inventory": [
            _account(keys_unreadable=True),
        ]})
        self.assertEqual(response.status_code, 200, response.content)
        row = _account_model().objects.get(host=self.host, name="alice")
        self.assertIsInstance(row.keys, dict)
        self.assertIs(row.keys["unreadable"], True)
        self.assertEqual(row.keys["items"], [])

    def test_grouped_search_and_admin_filter(self):
        other = Host.objects.create(
            hostname="accounts-2", agent_token="b" * 64, status=Host.Status.ONLINE,
            mode=Host.Mode.MANAGED, os="Debian 13")
        HostAccount = _account_model()
        HostAccount.objects.create(host=self.host, name="alice", uid="1001", admin=True)
        HostAccount.objects.create(host=other, name="alice", uid="1002", admin=False)
        HostAccount.objects.create(host=other, name="bob", uid="1003", admin=True)
        user = get_user_model().objects.create_user("account-admin", password="pw")
        UserProfile.objects.create(user=user, role=Role.ADMIN)
        self.client.force_authenticate(user)

        response = self.client.get("/api/v1/accounts/local/?q=alice")
        self.assertEqual(response.status_code, 200, response.content)
        body = response.json()
        self.assertEqual(body["count"], 1)
        self.assertEqual(body["results"][0]["name"], "alice")
        self.assertEqual({h["hostname"] for h in body["results"][0]["hosts"]},
                         {"accounts-1", "accounts-2"})

        response = self.client.get("/api/v1/accounts/local/?admin=1")
        self.assertEqual(response.status_code, 200, response.content)
        rows = {row["name"]: row for row in response.json()["results"]}
        self.assertEqual(set(rows), {"alice", "bob"})
        self.assertEqual([h["hostname"] for h in rows["alice"]["hosts"]], ["accounts-1"])

        response = self.client.get("/api/v1/accounts/local/?q=accounts-2")
        self.assertEqual(response.status_code, 200, response.content)
        self.assertEqual({h["hostname"] for row in response.json()["results"]
                          for h in row["hosts"]}, {"accounts-2"})

    def test_vigil_managed_account_and_key_are_marked(self):
        import base64
        import hashlib
        import uuid

        from apps.localadmin.models import LocalAdminPolicy
        from apps.sshkeys.models import SshKeyPlacement, SshKeySet

        raw_key = "ssh-ed25519 " + "A" * 68 + " alice@laptop"
        blob = base64.b64decode(raw_key.split()[1])
        fingerprint = "SHA256:" + base64.b64encode(
            hashlib.sha256(blob).digest()).rstrip(b"=").decode()
        HostAccount = _account_model()
        HostAccount.objects.create(
            host=self.host, name="alice", uid="1001", admin=True,
            keys=[{"fingerprint": fingerprint, "comment": "alice@laptop"}])
        HostAccount.objects.create(host=self.host, name="vigiladmin", uid="1004", admin=True)
        self.host.tags = ["srv"]
        self.host.save()
        key_set = SshKeySet.objects.create(
            id=uuid.uuid4(), name="ops", tag="srv", user="alice", keys=[raw_key])
        SshKeyPlacement.objects.create(
            host=self.host, set_id=key_set.pk, set_name="ops", user="alice")
        LocalAdminPolicy.objects.create(name="servers", target_tags=["srv"], linux_account="vigiladmin")
        user = get_user_model().objects.create_user("marker-admin", password="pw")
        UserProfile.objects.create(user=user, role=Role.ADMIN)
        self.client.force_authenticate(user)

        response = self.client.get("/api/v1/accounts/local/")
        self.assertEqual(response.status_code, 200, response.content)
        rows = {row["name"]: row for row in response.json()["results"]}
        alice = next(h for h in rows["alice"]["hosts"] if h["host"] == str(self.host.pk))
        self.assertIs(alice["keys"][0]["managed"], True)
        self.assertEqual(alice["keys"][0]["set_names"], ["ops"])
        vigil = next(h for h in rows["vigiladmin"]["hosts"] if h["host"] == str(self.host.pk))
        self.assertIs(vigil["managed"], True)


class AccountActionTests(TestCase):
    def setUp(self):
        self.host = Host.objects.create(
            hostname="actions-1", agent_token="c" * 64, status=Host.Status.ONLINE,
            mode=Host.Mode.MANAGED, os="Debian 13")
        HostAccount = _account_model()
        HostAccount.objects.create(host=self.host, name="alice", uid="1001", admin=True)
        self.user = get_user_model().objects.create_user("action-admin", password="pw")
        UserProfile.objects.create(user=self.user, role=Role.ADMIN)
        self.client = APIClient()
        self.client.force_authenticate(self.user)
        self.totp = patch("apps.accounts.totp.require_totp_confirmation", return_value=None)
        self.totp.start()
        self.addCleanup(self.totp.stop)

    def url(self, name, action):
        return f"/api/v1/accounts/local/{self.host.id}/{name}/{action}/"

    def test_disable_enable_and_delete_queue_normal_tasks(self):
        for action, expected in (("disable", "set_user_disabled"),
                                 ("enable", "set_user_disabled"),
                                 ("delete", "delete_user")):
            with self.subTest(action=action), patch("vigil.hooks.emit") as emit:
                response = self.client.post(self.url("alice", action), {}, format="json")
                self.assertEqual(response.status_code, 202, response.content)
                task = Task.objects.filter(host=self.host, action=expected,
                                           params__username="alice").latest("created_at")
                self.assertEqual(task.requested_by, self.user)
                self.assertEqual(task.state, Task.State.PENDING)
                if expected == "set_user_disabled":
                    self.assertIs(task.params["disabled"], action == "disable")
                emit.assert_called_once()

    def test_each_action_needs_a_code_and_an_operator_gets_403(self):
        self.totp.stop()
        with patch("apps.accounts.totp.require_totp_confirmation", return_value="bad code"):
            response = self.client.post(self.url("alice", "disable"), {}, format="json")
            self.assertEqual(response.status_code, 401)
        operator = get_user_model().objects.create_user("account-operator", password="pw")
        UserProfile.objects.create(user=operator, role=Role.OPERATOR)
        self.client.force_authenticate(operator)
        response = self.client.post(self.url("alice", "delete"), {}, format="json")
        self.assertEqual(response.status_code, 403)
        self.assertFalse(Task.objects.filter(host=self.host).exists())

    def test_a_mac_account_is_not_deleted(self):
        self.host.os = "macOS 15"
        self.host.save()
        response = self.client.post(self.url("alice", "delete"), {}, format="json")
        self.assertEqual(response.status_code, 409, response.content)
        self.assertFalse(Task.objects.filter(host=self.host).exists())

    def test_root_is_refused_even_without_an_inventory_row(self):
        response = self.client.post(self.url("root", "disable"), {}, format="json")
        self.assertEqual(response.status_code, 409, response.content)
        self.assertFalse(Task.objects.filter(host=self.host).exists())

    def test_root_and_managed_admins_are_refused_before_a_task_is_queued(self):
        HostAccount = _account_model()
        HostAccount.objects.create(host=self.host, name="root", uid="0", admin=True)
        HostAccount.objects.create(host=self.host, name="vigiladmin", uid="1004", admin=True)
        for name in ("root", "vigiladmin"):
            with self.subTest(name=name):
                response = self.client.post(self.url(name, "disable"), {}, format="json")
                self.assertEqual(response.status_code, 409, response.content)
        self.assertFalse(Task.objects.filter(host=self.host).exists())
