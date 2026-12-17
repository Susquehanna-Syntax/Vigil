"""Staged file transfer (issue #98 phase 1): staging an upload, the push
that signs one one-time ticket per host, and the chunked Range redemption
the agent walks. The bytes live in the staged blob and nowhere else — a
task carries the ticket, never the content."""
import hashlib
import shutil
import tempfile
from datetime import timedelta
from unittest.mock import patch

from django.contrib.auth import get_user_model
from django.core.files.uploadedfile import SimpleUploadedFile
from django.test import TestCase, override_settings
from django.utils.timezone import now

from apps.accounts.models import Role, UserProfile
from apps.filetransfer.models import FileTicket, StagedFile
from apps.hosts.models import Host

DATA = b"vigil" * 400  # 2000 bytes — three 800-byte pieces, but the wire cap is what it is
SHA = hashlib.sha256(DATA).hexdigest()
CHUNK = 8 * 1024 * 1024


def _admin(name="stem"):
    user = get_user_model().objects.create_user(username=name, password="pw")
    UserProfile.objects.create(user=user, role=Role.ADMIN)
    return user


def _host(name):
    return Host.objects.create(hostname=name, agent_token=f"tok-{name}",
                               status=Host.Status.ONLINE)


def _stage(name="note.bin", data=DATA, **over) -> StagedFile:
    staged = StagedFile.objects.create(
        name=name, size=len(data), sha256=hashlib.sha256(data).hexdigest(),
        expires_at=now() + timedelta(hours=24), **over)
    staged.blob.save(name, SimpleUploadedFile(name, data), save=True)
    return staged


class StagingTests(TestCase):
    def setUp(self):
        self.media = tempfile.mkdtemp()
        self._override = override_settings(MEDIA_ROOT=self.media)
        self._override.enable()
        self.user = _admin()
        self.client.force_login(self.user)

    def tearDown(self):
        self._override.disable()
        shutil.rmtree(self.media, ignore_errors=True)

    def _upload(self, data, **over):
        return self.client.post("/api/v1/files/staged/", {
            "file": SimpleUploadedFile("note.bin", data,
                                       content_type="application/octet-stream"),
        }, **over)

    def test_upload_lands_staged_with_the_digest(self):
        resp = self._upload(DATA)
        self.assertEqual(resp.status_code, 201, resp.content)
        body = resp.json()
        self.assertEqual(body["name"], "note.bin")
        self.assertEqual(body["size"], len(DATA))
        self.assertEqual(body["sha256"], SHA)
        staged = StagedFile.objects.get(pk=body["id"])
        self.assertEqual(staged.blob.read(), DATA)
        self.assertIsNotNone(staged.expires_at)

    @override_settings(VIGIL_FILE_TRANSFER_MAX_BYTES=16)
    def test_over_the_cap_is_413(self):
        resp = self._upload(b"x" * 17)
        self.assertEqual(resp.status_code, 413, resp.content)
        self.assertEqual(StagedFile.objects.count(), 0)

    @override_settings(VIGIL_FILE_TRANSFER_MAX_BYTES=16)
    def test_exactly_at_the_cap_is_kept(self):
        self.assertEqual(self._upload(b"x" * 16).status_code, 201)


class PushTests(TestCase):
    def setUp(self):
        self.media = tempfile.mkdtemp()
        self._override = override_settings(MEDIA_ROOT=self.media)
        self._override.enable()
        self.user = _admin()
        self.client.force_login(self.user)
        self.staged = _stage()
        self.hosts = [_host(f"push-{i}") for i in range(3)]

    def tearDown(self):
        self._override.disable()
        shutil.rmtree(self.media, ignore_errors=True)

    def _push(self, host_ids=None, **over):
        body = {"staged_id": str(self.staged.id),
                "host_ids": ([str(h.id) for h in self.hosts] if host_ids is None
                             else host_ids),
                "dest_path": "/srv/note.bin", "owner": "root", "group": "root",
                "mode": "0644", "totp": "123456", **over}
        with patch("apps.accounts.totp.require_totp_confirmation", return_value=None):
            return self.client.post("/api/v1/files/push/", body,
                                    content_type="application/json")

    def test_push_without_confirmation_is_401(self):
        resp = self.client.post("/api/v1/files/push/", {
            "staged_id": str(self.staged.id),
            "host_ids": [str(self.hosts[0].id)], "dest_path": "/srv/note.bin",
            "owner": "root", "group": "root", "totp": "000000",
        }, content_type="application/json")
        self.assertEqual(resp.status_code, 401, resp.content)
        self.assertEqual(FileTicket.objects.count(), 0)

    def test_a_viewer_cannot_push(self):
        viewer = get_user_model().objects.create_user(username="viewer", password="pw")
        UserProfile.objects.create(user=viewer, role=Role.VIEWER)
        self.client.force_login(viewer)
        resp = self._push()
        self.assertEqual(resp.status_code, 403, resp.content)
        self.assertEqual(FileTicket.objects.count(), 0)

    def test_a_viewer_cannot_stage(self):
        viewer = get_user_model().objects.create_user(username="viewer2", password="pw")
        UserProfile.objects.create(user=viewer, role=Role.VIEWER)
        self.client.force_login(viewer)
        resp = self.client.post("/api/v1/files/staged/", {
            "file": SimpleUploadedFile("x.bin", b"x", content_type="application/octet-stream")})
        self.assertEqual(resp.status_code, 403, resp.content)

    def test_more_than_two_hundred_hosts_is_400(self):
        many = Host.objects.bulk_create(
            [Host(hostname=f"bulk-{i}", agent_token=f"tok-bulk-{i}") for i in range(201)])
        resp = self._push(host_ids=[str(h.id) for h in many])
        self.assertEqual(resp.status_code, 400, resp.content)
        self.assertEqual(FileTicket.objects.count(), 0)

    def test_one_ticket_and_one_task_per_host(self):
        resp = self._push()
        self.assertEqual(resp.status_code, 201, resp.content)
        body = resp.json()
        self.assertIn("run", body)
        self.assertEqual(len(body["tickets"]), 3)

        for host in self.hosts:
            ticket = FileTicket.objects.get(host=host)
            self.assertEqual(ticket.direction, FileTicket.Direction.PUSH)
            self.assertEqual(ticket.staged_id, self.staged.id)
            self.assertIsNone(ticket.completed_at)
            task = host.tasks.get()
            self.assertEqual(task.action, "fetch_file")
            self.assertEqual(task.state, task.State.PENDING)
            self.assertEqual(task.risk_level, "high")
            params = task.params
            self.assertEqual(params["ticket_id"], str(ticket.id))
            self.assertEqual(params["sha256"], SHA)
            self.assertEqual(params["size"], len(DATA))
            self.assertEqual(params["chunk_bytes"], CHUNK)
            self.assertEqual(params["dest"], "/srv/note.bin")
            self.assertEqual(params["mode"], "0644")
            self.assertEqual(params["owner"], "root")
            self.assertEqual(params["group"], "root")
            # The bytes never enter the task.
            self.assertNotIn("content", params)

    def test_push_rejects_a_dest_that_is_not_absolute(self):
        resp = self._push(dest_path="relative/note.bin")
        self.assertEqual(resp.status_code, 400, resp.content)
        self.assertEqual(FileTicket.objects.count(), 0)

    def test_push_refuses_a_host_whose_agent_lacks_the_feature(self):
        # An agent that has spoken and never mentioned file_transfer cannot
        # run the task the push would queue — say so before queueing anything.
        self.hosts[1].agent_features = ["relevant", "branches"]
        self.hosts[1].save(update_fields=["agent_features"])
        resp = self._push()
        self.assertEqual(resp.status_code, 400, resp.content)
        self.assertIn("push-1", resp.json()["detail"])
        self.assertEqual(FileTicket.objects.count(), 0)

    def test_push_accepts_hosts_that_advertise_the_feature(self):
        for host in self.hosts:
            host.agent_features = ["file_transfer"]
            host.save(update_fields=["agent_features"])
        self.assertEqual(self._push().status_code, 201)


class RedemptionTests(TestCase):
    def setUp(self):
        self.media = tempfile.mkdtemp()
        self._override = override_settings(MEDIA_ROOT=self.media)
        self._override.enable()
        self.host = _host("web-01")
        self.other = _host("web-02")
        self.staged = _stage()
        self.ticket = FileTicket.objects.create(
            staged=self.staged, host=self.host, direction=FileTicket.Direction.PUSH,
            expires_at=now() + timedelta(hours=1))

    def tearDown(self):
        self._override.disable()
        shutil.rmtree(self.media, ignore_errors=True)

    def _get(self, range_header, host=None, ticket=None):
        ticket = ticket or self.ticket
        host = host or self.host
        return self.client.get(
            f"/api/v1/agent/file-ticket/{ticket.id}/",
            HTTP_AUTHORIZATION=f"Bearer {host.raw_agent_token}",
            **({"HTTP_RANGE": range_header} if range_header is not None else {}))

    def test_a_middle_range_is_handed_over_unmarked(self):
        resp = self._get("bytes=0-999")
        self.assertEqual(resp.status_code, 206, resp.content)
        self.assertEqual(resp.content, DATA[:1000])
        self.assertEqual(resp["X-Vigil-Total-Size"], str(len(DATA)))
        self.ticket.refresh_from_db()
        self.assertIsNone(self.ticket.completed_at)

    def test_the_last_chunk_marks_the_ticket_used(self):
        resp = self._get(f"bytes=0-{len(DATA) - 1}")
        self.assertEqual(resp.status_code, 206)
        self.assertEqual(resp.content, DATA)
        self.ticket.refresh_from_db()
        self.assertIsNotNone(self.ticket.completed_at)

    def test_redemption_after_completion_is_404(self):
        self._get(f"bytes=0-{len(DATA) - 1}")
        resp = self._get(f"bytes=0-{len(DATA) - 1}")
        self.assertEqual(resp.status_code, 404)
        self.assertEqual(resp.json()["detail"], "ticket unknown, used or expired")

    def test_a_range_past_the_end_is_refused(self):
        resp = self._get(f"bytes=0-{len(DATA)}")
        self.assertEqual(resp.status_code, 404)
        resp = self._get(f"bytes={len(DATA)}-{len(DATA) + 9}")
        self.assertEqual(resp.status_code, 404)
        self.ticket.refresh_from_db()
        self.assertIsNone(self.ticket.completed_at)

    def test_a_range_wider_than_a_chunk_is_refused(self):
        resp = self._get(f"bytes=0-{CHUNK}")
        self.assertEqual(resp.status_code, 404)

    def test_no_range_is_refused(self):
        self.assertEqual(self._get(None).status_code, 404)

    def test_another_hosts_token_gets_404(self):
        resp = self._get("bytes=0-9", host=self.other)
        self.assertEqual(resp.status_code, 404)

    def test_an_expired_ticket_gets_404(self):
        FileTicket.objects.filter(pk=self.ticket.pk).update(
            expires_at=now() - timedelta(seconds=1))
        self.assertEqual(self._get("bytes=0-9").status_code, 404)

    def test_an_unknown_ticket_gets_404(self):
        import uuid
        resp = self.client.get(f"/api/v1/agent/file-ticket/{uuid.uuid4()}/",
                               HTTP_AUTHORIZATION=f"Bearer {self.host.raw_agent_token}",
                               HTTP_RANGE="bytes=0-9")
        self.assertEqual(resp.status_code, 404)
