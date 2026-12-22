"""The Files page's overview, and who may fetch a file over a live session (#98)."""

from datetime import timedelta
from unittest.mock import patch

from django.contrib.auth import get_user_model
from django.test import TestCase
from django.utils.timezone import now

from apps.accounts.models import Role, UserProfile
from apps.hosts.models import Host
from apps.remote.models import RemoteSession
from apps.remote.ws import _issue_files_send
from apps.tasks.models import Task, TaskRun

from .models import FileTicket, FileUpload, StagedFile

URL = "/api/v1/files/"
ALL = ["file_browse", "file_transfer", "file_pull"]


class FilesPageTests(TestCase):
    def setUp(self):
        self.user = get_user_model().objects.create_user("stem", password="pw")
        self.profile = UserProfile.objects.create(user=self.user, role=Role.ADMIN)
        self.client.force_login(self.user)
        self.host = self.make_host("web-1")

    def make_host(self, name, **extra):
        return Host.objects.create(**{
            "hostname": name, "agent_token": name.ljust(64, "x"), "status": Host.Status.ONLINE, "os": "Debian 13",
            "mode": Host.Mode.MANAGED, "agent_features": ALL, "agent_allow_remote_shell": True, **extra})

    def ticket(self, direction="pull", dest="/var/log/app.log", minutes=30, **extra):
        return FileTicket.objects.create(host=self.host, direction=direction, dest=dest,
                                         expires_at=now() + timedelta(minutes=minutes), **extra)

    def upload(self, ticket, days=7):
        return FileUpload.objects.create(ticket=ticket, host=self.host, name="app.log", size=12, sha256="a" * 64,
                                         blob="x", expires_at=now() + timedelta(days=days))

    def test_each_host_says_what_it_can_do_and_why_not(self):
        self.make_host("a-windows", os="Windows 11")
        self.make_host("b-monitor", mode=Host.Mode.MONITOR)
        self.make_host("c-old", agent_features=["file_transfer"])
        self.make_host("d-no-shell", agent_allow_remote_shell=False)
        self.make_host("e-offline", status=Host.Status.OFFLINE)
        self.make_host("f-pending", status=Host.Status.PENDING)
        rows = {h["hostname"]: h for h in self.client.get(URL).json()["hosts"]}
        self.assertEqual({n: (h["browse"], h["send"], h["fetch"]) for n, h in rows.items()}, {
            "a-windows": (False, False, False), "b-monitor": (False, False, False), "c-old": (False, True, False),
            "d-no-shell": (False, True, True), "e-offline": (False, True, True), "web-1": (True, True, True)})
        self.assertTrue(all(h["why"] for n, h in rows.items() if n != "web-1"))

    def test_transfers_say_how_far_they_are(self):
        done = self.ticket(completed_at=now())
        upload = self.upload(done)
        self.ticket(minutes=-1, dest="/late")
        staged = StagedFile.objects.create(name="n.conf", size=5, sha256="b" * 64, blob="y",
                                           expires_at=now() + timedelta(hours=1))
        push = self.ticket("push", "/etc/n.conf", staged=staged)
        failed = self.ticket(dest="/nope")
        Task.objects.create(host=self.host, run=TaskRun.objects.create(name_snapshot="x"), action="upload_file",
                            params={"ticket_id": str(failed.pk)}, state=Task.State.FAILED, result_output="no such file",
                            expires_at=now(), nonce="n")
        rows = {r["path"]: r for r in self.client.get(URL).json()["transfers"]}
        self.assertEqual({p: r["state"] for p, r in rows.items()}, {
            "/var/log/app.log": "done", "/late": "expired", "/etc/n.conf": "waiting", "/nope": "failed"})
        self.assertEqual(rows["/var/log/app.log"]["upload_id"], str(upload.pk))
        self.assertEqual((rows["/etc/n.conf"]["id"], rows["/etc/n.conf"]["size"]), (str(push.pk), 5))
        self.assertEqual(rows["/nope"]["detail"], "no such file")

    def test_a_file_that_is_gone_offers_no_download(self):
        self.upload(self.ticket(completed_at=now()), days=-1)
        self.assertIsNone(self.client.get(URL).json()["transfers"][0]["upload_id"])

    def test_only_an_admin_of_the_hosts_site(self):
        self.ticket()
        with patch("apps.filetransfer.views.is_admin_of", return_value=False):
            answer = self.client.get(URL).json()
        self.assertEqual((answer["hosts"], answer["transfers"]), ([], []))
        self.profile.role = Role.OPERATOR
        self.profile.save()
        self.assertEqual(self.client.get(URL).status_code, 403)

    def test_a_live_fetch_needs_an_admin_of_that_host(self):
        session = RemoteSession.objects.create(host=self.host, user=self.user, username="stem",
                                               kind=RemoteSession.Kind.FILES)
        frame = {"id": 1, "op": "send", "path": "/etc/hosts"}
        with patch("apps.accounts.permissions.is_admin_of", return_value=False), \
                self.assertRaisesMessage(ValueError, "needs an administrator"):
            _issue_files_send(session, frame)
        self.assertFalse(FileTicket.objects.exists())
        self.assertEqual(_issue_files_send(session, frame)["ticket_id"], str(FileTicket.objects.get().pk))
