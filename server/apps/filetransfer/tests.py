"""Staged file transfer (issue #98 phase 1): staging an upload, the push
that signs one one-time ticket per host, and the chunked Range redemption
the agent walks. The bytes live in the staged blob and nowhere else — a
task carries the ticket, never the content.

Phase 2 turns the flow around: a pull, the agent's chunked PUT back, the
FileUpload the last chunk creates, its admin-only download, the prune task,
and the sliding window that keeps a slow transfer's ticket alive.
"""
import hashlib
import shutil
import tempfile
import uuid
from datetime import timedelta
from unittest.mock import patch

from django.contrib.auth import get_user_model
from django.core.files.base import ContentFile
from django.core.files.storage import default_storage
from django.core.files.uploadedfile import SimpleUploadedFile
from django.test import TestCase, override_settings
from django.utils.timezone import now

from apps.accounts.models import Role, UserProfile
from apps.filetransfer.models import (
    FileTicket,
    FileUpload,
    StagedFile,
    upload_part_path,
)
from apps.filetransfer.tasks import prune_expired_transfers
from apps.hosts.models import Host

DATA = b"vigil" * 400  # 2000 bytes — three 800-byte pieces, but the wire cap is what it is
SHA = hashlib.sha256(DATA).hexdigest()
CHUNK = 8 * 1024 * 1024
PULL_MAX = 25 * 1024 * 1024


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

    def test_an_absurdly_long_range_number_is_refused(self):
        # Six thousand digits is not a file size anyone owns: the view
        # answers like it did for any other range it will not serve,
        # rather than trying to turn the header into a number.
        self.assertEqual(self._get("bytes=0-" + "9" * 6000).status_code, 404)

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


def _viewer(name):
    user = get_user_model().objects.create_user(username=name, password="pw")
    UserProfile.objects.create(user=user, role=Role.VIEWER)
    return user


def _pull_ticket(host, expires_in=timedelta(hours=1)):
    return FileTicket.objects.create(
        staged=None, host=host, direction=FileTicket.Direction.PULL,
        dest="/var/log/app.log", expires_at=now() + expires_in)


class PullTests(TestCase):
    def setUp(self):
        self.media = tempfile.mkdtemp()
        self._override = override_settings(MEDIA_ROOT=self.media)
        self._override.enable()
        self.user = _admin()
        self.client.force_login(self.user)
        self.host = _host("pull-01")
        self.host.agent_features = ["file_pull"]
        self.host.save(update_fields=["agent_features"])

    def tearDown(self):
        self._override.disable()
        shutil.rmtree(self.media, ignore_errors=True)

    def _pull(self, host=None, **over):
        body = {"host_id": str((host or self.host).id), "path": "/var/log/app.log",
                "totp_code": "123456", **over}
        with patch("apps.accounts.totp.require_totp_confirmation", return_value=None):
            return self.client.post("/api/v1/files/pull/", body,
                                    content_type="application/json")

    def test_pull_queues_a_pull_ticket_and_an_upload_task(self):
        resp = self._pull()
        self.assertEqual(resp.status_code, 201, resp.content)
        body = resp.json()
        self.assertIn("run", body)
        ticket = FileTicket.objects.get(pk=body["ticket_id"])
        self.assertEqual(ticket.direction, FileTicket.Direction.PULL)
        self.assertIsNone(ticket.staged)
        self.assertEqual(ticket.dest, "/var/log/app.log")
        self.assertIsNone(ticket.completed_at)

        task = self.host.tasks.get()
        self.assertEqual(task.action, "upload_file")
        self.assertEqual(task.state, task.State.PENDING)
        self.assertEqual(task.risk_level, "standard")
        params = task.params
        self.assertEqual(params["ticket_id"], str(ticket.id))
        self.assertEqual(params["path"], "/var/log/app.log")
        self.assertEqual(params["chunk_bytes"], CHUNK)
        # The server pulls at the ceiling the agent clamps to, so a normal
        # log (the 15 MiB case) never trips the agent's 10 MiB default.
        self.assertEqual(params["size_limit"], PULL_MAX)
        self.assertIsNotNone(task.nonce)
        self.assertEqual(task.result_output, "")

    @override_settings(DATA_UPLOAD_MAX_MEMORY_SIZE=3 * 1024 * 1024)
    def test_the_pieces_fit_what_this_server_accepts(self):
        self._pull()
        self.assertEqual(self.host.tasks.get().params["chunk_bytes"], 3 * 1024 * 1024)

    def test_asking_and_downloading_are_audited(self):
        with patch("apps.filetransfer.views._audit") as audit:
            self._pull()
        self.assertEqual(audit.call_args.args[1:], ("file.pulled", f"{self.host.hostname}:/var/log/app.log"))

    @override_settings(VIGIL_FILE_TRANSFER_MAX_BYTES=1000)
    def test_the_queued_size_limit_follows_the_instance_cap(self):
        # The agent refuses an over-large file before it reads a byte, so
        # the task must carry this instance's pull ceiling — a limit the
        # upload endpoint would enforce mid-transfer instead leaves the
        # host reading and hashing a file the server will not keep.
        resp = self._pull()
        self.assertEqual(resp.status_code, 201, resp.content)
        self.assertEqual(self.host.tasks.get().params["size_limit"], 1000)

    def test_pull_without_confirmation_is_401(self):
        resp = self.client.post("/api/v1/files/pull/", {
            "host_id": str(self.host.id), "path": "/var/log/app.log",
            "totp_code": "000000",
        }, content_type="application/json")
        self.assertEqual(resp.status_code, 401, resp.content)
        self.assertEqual(FileTicket.objects.count(), 0)
        self.assertEqual(self.host.tasks.count(), 0)

    def test_a_viewer_cannot_pull(self):
        self.client.force_login(_viewer("pull-viewer"))
        resp = self._pull()
        self.assertEqual(resp.status_code, 403, resp.content)
        self.assertEqual(FileTicket.objects.count(), 0)

    def test_a_relative_path_is_400(self):
        resp = self._pull(path="app.log")
        self.assertEqual(resp.status_code, 400, resp.content)
        self.assertEqual(FileTicket.objects.count(), 0)

    def test_an_unknown_host_is_404(self):
        resp = self._pull(host_id=str(uuid.uuid4()))
        self.assertEqual(resp.status_code, 404, resp.content)

    def test_a_host_without_file_pull_is_refused_not_failed(self):
        self.host.agent_features = ["file_transfer"]
        self.host.save(update_fields=["agent_features"])
        resp = self._pull()
        self.assertEqual(resp.status_code, 400, resp.content)
        self.assertIn("pull-01", resp.json()["detail"])
        self.assertEqual(FileTicket.objects.count(), 0)
        self.assertEqual(self.host.tasks.count(), 0)

    def test_a_silent_agent_is_still_queued(self):
        # Predates feature reporting: the check-in gate is what refuses and
        # upgrades it, exactly as for push.
        self.host.agent_features = []
        self.host.save(update_fields=["agent_features"])
        self.assertEqual(self._pull().status_code, 201)


class UploadRedemptionTests(TestCase):
    def setUp(self):
        self.media = tempfile.mkdtemp()
        self._override = override_settings(MEDIA_ROOT=self.media)
        self._override.enable()
        self.host = _host("up-01")
        self.other = _host("up-02")
        self.ticket = _pull_ticket(self.host)

    def tearDown(self):
        self._override.disable()
        shutil.rmtree(self.media, ignore_errors=True)

    def _put(self, start, end, total, data, sha=None, host=None, ticket=None):
        ticket = ticket or self.ticket
        host = host or self.host
        extra = {"HTTP_AUTHORIZATION": f"Bearer {host.raw_agent_token}",
                 "HTTP_CONTENT_RANGE": f"bytes {start}-{end}/{total}"}
        if sha is not None:
            extra["HTTP_VIGIL_FILE_SHA256"] = sha
        return self.client.post(f"/api/v1/agent/file-upload/{ticket.id}/",
                               data=data, content_type="application/octet-stream",
                               **extra)

    def test_a_chunk_survives_a_relay(self):
        """The method and the hash header are ones the relay link forwards."""
        from apps.relays.link import forward_headers, forwardable

        self.assertTrue(forwardable("POST", f"/api/v1/agent/file-upload/{self.ticket.id}/"))
        sent = {"Content-Range": "bytes 0-0/1", "Vigil-File-Sha256": SHA}
        self.assertEqual(sent, {k: v for k, v in forward_headers(sent, "r1", "").items() if k in sent})

    def test_in_order_chunks_complete_an_upload(self):
        body = DATA + DATA[:800]  # 2800 bytes, three 800-900 byte pieces
        resp = self._put(0, 899, len(body), body[:900])
        self.assertEqual(resp.status_code, 202, resp.content)
        self.assertEqual(resp.json(), {"received": 900, "total": len(body)})
        self.ticket.refresh_from_db()
        self.assertIsNone(self.ticket.completed_at)

        resp = self._put(900, 1799, len(body), body[900:1800])
        self.assertEqual(resp.status_code, 202, resp.content)
        resp = self._put(1800, len(body) - 1, len(body), body[1800:],
                         sha=hashlib.sha256(body).hexdigest())
        self.assertEqual(resp.status_code, 201, resp.content)

        upload = FileUpload.objects.get()
        self.assertEqual(upload.host, self.host)
        self.assertEqual(upload.name, "app.log")
        self.assertEqual(upload.size, len(body))
        self.assertEqual(upload.sha256, hashlib.sha256(body).hexdigest())
        self.assertEqual(upload.blob.read(), body)
        self.assertGreater(upload.expires_at, now() + timedelta(days=6))
        self.ticket.refresh_from_db()
        self.assertIsNotNone(self.ticket.completed_at)
        self.assertEqual(resp.json()["id"], str(upload.id))
        self.assertFalse(default_storage.exists(upload_part_path(self.ticket.id)))

    def test_a_single_chunk_upload_completes_directly(self):
        resp = self._put(0, len(DATA) - 1, len(DATA), DATA, sha=SHA)
        self.assertEqual(resp.status_code, 201, resp.content)
        self.assertEqual(FileUpload.objects.get().blob.read(), DATA)

    def test_two_eight_mib_chunks_land_a_15_mib_log(self):
        total = 15 * 1024 * 1024
        first, second = b"a" * CHUNK, b"b" * (total - CHUNK)
        self.assertEqual(self._put(0, CHUNK - 1, total, first).status_code, 202)
        resp = self._put(CHUNK, total - 1, total, second,
                         sha=hashlib.sha256(first + second).hexdigest())
        self.assertEqual(resp.status_code, 201, resp.content)
        upload = FileUpload.objects.get()
        self.assertEqual(upload.size, total)
        self.assertEqual(upload.blob.read(), first + second)

    def test_out_of_order_or_replayed_chunks_are_409(self):
        self.assertEqual(self._put(900, 1799, 2800, b"x" * 900).status_code, 409)
        self.assertEqual(self._put(0, 899, 2800, b"x" * 900).status_code, 202)
        self.assertEqual(self._put(0, 899, 2800, b"x" * 900).status_code, 409)
        self.assertEqual(FileUpload.objects.count(), 0)

    def test_restarting_from_zero_after_a_refused_final_is_allowed(self):
        self.assertEqual(self._put(0, len(DATA) - 1, len(DATA), DATA,
                                   sha="0" * 64).status_code, 422)
        self.assertEqual(self._put(0, 899, len(DATA), DATA[:900]).status_code, 202)
        self.assertEqual(self._put(900, len(DATA) - 1, len(DATA), DATA[900:],
                                   sha=SHA).status_code, 201)

    def test_a_final_chunk_without_the_sha_is_400(self):
        resp = self._put(0, len(DATA) - 1, len(DATA), DATA)
        self.assertEqual(resp.status_code, 400, resp.content)
        self.assertEqual(FileUpload.objects.count(), 0)

    def test_a_body_that_does_not_fill_its_range_is_400(self):
        self.assertEqual(self._put(0, 899, len(DATA), b"x" * 500).status_code, 400)

    def test_a_missing_content_range_is_400(self):
        resp = self.client.post(
            f"/api/v1/agent/file-upload/{self.ticket.id}/", data=b"x",
            content_type="application/octet-stream",
            HTTP_AUTHORIZATION=f"Bearer {self.host.raw_agent_token}")
        self.assertEqual(resp.status_code, 400, resp.content)

    def test_an_absurdly_long_range_number_is_a_400(self):
        # Six thousand digits in any position of the header is refused as
        # the unreadable header it is, not turned into a number.
        resp = self._put("9" * 6000, 9, len(DATA), b"x" * 10)
        self.assertEqual(resp.status_code, 400, resp.content)
        resp = self._put(0, 9, "9" * 6000, b"x" * 10)
        self.assertEqual(resp.status_code, 400, resp.content)

    def test_a_total_over_the_pull_ceiling_is_413(self):
        resp = self._put(0, 9, PULL_MAX + 1, b"x" * 10)
        self.assertEqual(resp.status_code, 413, resp.content)
        self.assertEqual(FileUpload.objects.count(), 0)

    @override_settings(VIGIL_FILE_TRANSFER_MAX_BYTES=1000)
    def test_the_instance_cap_binds_pulls_too(self):
        self.assertEqual(self._put(0, 9, 1001, b"x" * 10).status_code, 413)

    def test_a_range_wider_than_a_chunk_is_413(self):
        # The view refuses on the header before touching the body, so this
        # stays cheap even at header widths over the wire cap.
        resp = self._put(0, CHUNK, CHUNK + 1000, b"x" * 10)
        self.assertEqual(resp.status_code, 413, resp.content)

    def test_a_redeemed_upload_cannot_be_reopened(self):
        self._put(0, len(DATA) - 1, len(DATA), DATA, sha=SHA)
        resp = self._put(0, 9, len(DATA), b"x" * 10)
        self.assertEqual(resp.status_code, 404, resp.content)
        self.assertEqual(FileUpload.objects.count(), 1)

    def test_a_push_ticket_is_not_redeemable_as_a_pull(self):
        staged = _stage()
        push = FileTicket.objects.create(
            staged=staged, host=self.host, direction=FileTicket.Direction.PUSH,
            expires_at=now() + timedelta(hours=1))
        resp = self._put(0, 9, 100, b"x" * 10, ticket=push)
        self.assertEqual(resp.status_code, 404, resp.content)

    def test_another_hosts_token_gets_404(self):
        self.assertEqual(self._put(0, 9, len(DATA), b"x" * 10, host=self.other).status_code, 404)

    def test_an_expired_ticket_gets_404(self):
        FileTicket.objects.filter(pk=self.ticket.pk).update(
            expires_at=now() - timedelta(seconds=1))
        self.assertEqual(self._put(0, 9, len(DATA), b"x" * 10).status_code, 404)

    def test_an_unknown_ticket_gets_404(self):
        resp = self.client.post(f"/api/v1/agent/file-upload/{uuid.uuid4()}/",
                               data=b"x", content_type="application/octet-stream",
                               HTTP_AUTHORIZATION=f"Bearer {self.host.raw_agent_token}",
                               HTTP_CONTENT_RANGE="bytes 0-0/1")
        self.assertEqual(resp.status_code, 404)

    def test_each_chunk_extends_the_ticket(self):
        FileTicket.objects.filter(pk=self.ticket.pk).update(
            expires_at=now() + timedelta(minutes=1))
        self.assertEqual(self._put(0, 9, len(DATA), b"x" * 10).status_code, 202)
        self.ticket.refresh_from_db()
        self.assertGreater(self.ticket.expires_at, now() + timedelta(minutes=50))


class UploadDownloadTests(TestCase):
    def setUp(self):
        self.media = tempfile.mkdtemp()
        self._override = override_settings(MEDIA_ROOT=self.media)
        self._override.enable()
        self.user = _admin("dl-admin")
        self.client.force_login(self.user)
        self.host = _host("dl-01")
        self.upload = FileUpload.objects.create(
            host=self.host, name="app.log", size=len(DATA), sha256=SHA,
            expires_at=now() + timedelta(days=7))
        self.upload.blob.save("app.log", SimpleUploadedFile("app.log", DATA), save=True)

    def tearDown(self):
        self._override.disable()
        shutil.rmtree(self.media, ignore_errors=True)

    def test_admin_downloads_the_pulled_bytes(self):
        resp = self.client.get(f"/api/v1/files/uploads/{self.upload.id}/download/")
        self.assertEqual(resp.status_code, 200)  # a FileResponse has no .content
        self.assertEqual(b"".join(resp.streaming_content), DATA)
        self.assertEqual(resp["X-Vigil-Sha256"], SHA)
        self.assertEqual(resp["X-Vigil-Total-Size"], str(len(DATA)))
        self.assertIn("attachment", resp["Content-Disposition"])
        self.assertIn("app.log", resp["Content-Disposition"])
        self.assertEqual(resp["Cache-Control"], "no-store")

    def test_a_non_admin_gets_403(self):
        self.client.force_login(_viewer("dl-viewer"))
        resp = self.client.get(f"/api/v1/files/uploads/{self.upload.id}/download/")
        self.assertEqual(resp.status_code, 403, resp.content)

    def test_an_unknown_upload_gets_404(self):
        resp = self.client.get(f"/api/v1/files/uploads/{uuid.uuid4()}/download/")
        self.assertEqual(resp.status_code, 404)


class PruneTests(TestCase):
    def setUp(self):
        self.media = tempfile.mkdtemp()
        self._override = override_settings(MEDIA_ROOT=self.media)
        self._override.enable()
        self.host = _host("prune-01")

    def tearDown(self):
        self._override.disable()
        shutil.rmtree(self.media, ignore_errors=True)

    def _upload_row(self, expires_at) -> FileUpload:
        upload = FileUpload.objects.create(
            host=self.host, name="old.log", size=len(DATA), sha256=SHA,
            expires_at=expires_at)
        upload.blob.save("old.log", SimpleUploadedFile("old.log", DATA), save=True)
        return upload

    def test_prune_removes_expired_rows_and_blobs(self):
        past, future = now() - timedelta(seconds=1), now() + timedelta(hours=1)
        staged_dead = _stage(name="dead.bin")
        StagedFile.objects.filter(pk=staged_dead.pk).update(expires_at=past)
        staged_alive = _stage(name="alive.bin")
        upload_dead = self._upload_row(past)
        upload_alive = self._upload_row(future)
        ticket_dead = _pull_ticket(self.host, expires_in=timedelta(seconds=-1))
        dead_part = upload_part_path(ticket_dead.id)
        default_storage.save(dead_part, ContentFile(b"half a log"))
        ticket_alive = _pull_ticket(self.host)
        alive_part = upload_part_path(ticket_alive.id)
        default_storage.save(alive_part, ContentFile(b"streaming"))

        removed = prune_expired_transfers()

        self.assertEqual({s.pk for s in StagedFile.objects.all()}, {staged_alive.pk})
        self.assertEqual({u.pk for u in FileUpload.objects.all()}, {upload_alive.pk})
        self.assertFalse(default_storage.exists(staged_dead.blob.name))
        self.assertFalse(default_storage.exists(upload_dead.blob.name))
        self.assertTrue(default_storage.exists(staged_alive.blob.name))
        self.assertFalse(default_storage.exists(dead_part))
        self.assertTrue(default_storage.exists(alive_part))
        self.assertFalse(FileTicket.objects.filter(pk=ticket_dead.pk).exists())
        self.assertTrue(FileTicket.objects.filter(pk=ticket_alive.pk).exists())
        self.assertGreaterEqual(removed, 2)

    def test_prune_is_on_the_beat_schedule(self):
        from django.conf import settings

        tasks = {e["task"] for e in settings.CELERY_BEAT_SCHEDULE.values()}
        self.assertIn("filetransfer.prune_expired_transfers", tasks)


class TicketSlidingWindowTests(TestCase):
    def setUp(self):
        self.media = tempfile.mkdtemp()
        self._override = override_settings(MEDIA_ROOT=self.media)
        self._override.enable()
        self.host = _host("slide-01")
        self.staged = _stage()
        self.ticket = FileTicket.objects.create(
            staged=self.staged, host=self.host, direction=FileTicket.Direction.PUSH,
            expires_at=now() + timedelta(minutes=1))

    def tearDown(self):
        self._override.disable()
        shutil.rmtree(self.media, ignore_errors=True)

    def _get(self, rng):
        return self.client.get(f"/api/v1/agent/file-ticket/{self.ticket.id}/",
                               HTTP_AUTHORIZATION=f"Bearer {self.host.raw_agent_token}",
                               HTTP_RANGE=rng)

    def test_a_redeemed_push_chunk_extends_the_ticket(self):
        self.assertEqual(self._get("bytes=0-999").status_code, 206)
        self.ticket.refresh_from_db()
        self.assertGreater(self.ticket.expires_at, now() + timedelta(minutes=50))

    def test_the_window_never_outlives_24_hours_from_creation(self):
        old = now() - timedelta(hours=23, minutes=30)
        FileTicket.objects.filter(pk=self.ticket.pk).update(
            created_at=old, expires_at=now() + timedelta(minutes=10))
        self.assertEqual(self._get("bytes=0-999").status_code, 206)
        self.ticket.refresh_from_db()
        ceiling = old + timedelta(hours=24)
        self.assertLessEqual(self.ticket.expires_at, ceiling + timedelta(seconds=2))
        self.assertGreater(self.ticket.expires_at, now() + timedelta(minutes=20))
