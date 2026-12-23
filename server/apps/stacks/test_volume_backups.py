"""Volume backups and restores, the server's half (vbk.1, vbk.2)."""

import base64
import json
import os
import uuid
import struct
import threading
from contextlib import contextmanager
from datetime import timedelta
from http.server import BaseHTTPRequestHandler, HTTPServer
from io import BytesIO
from types import SimpleNamespace
from unittest import mock

import requests
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from django.contrib.auth import get_user_model
from django.core import signing
from django.db import connection
from django.db.migrations.executor import MigrationExecutor
from django.test import TestCase, TransactionTestCase
from django.utils.timezone import now
from django_celery_beat.models import PeriodicTask
from nacl.public import SealedBox
from nacl.signing import SigningKey
from rest_framework.test import APIClient

from apps.accounts.models import Role, UserProfile
from apps.alerts.models import Alert
from apps.hosts.crypto import decrypt_secret, encrypt_secret
from apps.hosts.models import Host
from apps.instance import offsite, sealing
from apps.tasks.models import Task
from apps.tasks.registry import SERVER_ONLY_ACTIONS
from apps.tasks.spec import parse_and_validate
from vigil import hooks

from . import backup_views, backups
from .models import BackupStore, ManagedStack, VolumeBackup, VolumeBackupPolicy, VolumeRestore

COMPOSE = """
services: {db: {image: postgres}, app: {image: nginx}}
volumes: {data: {}, cache: , shared: {external: true}}
"""
IMAGE = "alpine@sha256:" + "a" * 64
SETTINGS = {"VIGIL_BACKUP_S3_URL": "https://s3.example", "VIGIL_BACKUP_S3_BUCKET": "main",
            "VIGIL_BACKUP_S3_ACCESS_KEY": "AK", "VIGIL_BACKUP_S3_SECRET_KEY": "SK",
            "VIGIL_VOLUME_BACKUP_HELPER_IMAGE": IMAGE}
State = VolumeBackup.State
_real_bucket = offsite.Bucket


class Storage:
    """S3 with files in memory. ``fail[what]`` makes one call raise."""

    def __init__(self):
        self.files, self.uploads, self.aborted, self.logins, self.fail = {}, [], [], [], {}

    def __call__(self, url, bucket, region, key, secret, check=None):
        self.check = check
        self.logins.append((url, bucket, key, secret))
        return self

    def _maybe(self, what):
        if what in self.fail:
            raise self.fail[what]

    def create_multipart(self, key):
        self._maybe("create")
        self.uploads.append(key)
        return f"up{len(self.uploads)}"

    def presign_part(self, key, upload_id, number):
        return f"https://s3.example/{key}?{upload_id}&{number}"

    def presign_get(self, key):
        return f"https://s3.example/{key}"

    def complete_multipart(self, key, upload_id, parts):
        self._maybe("complete")
        self.files[key] = 100
        self.parts = parts

    def abort_multipart(self, key, upload_id):
        self._maybe("abort")
        self.aborted.append(key)

    def size(self, key):
        return self.files.get(key)

    def delete(self, key):
        self._maybe("delete")
        self.files.pop(key, None)

PLANS, FILES, STORES = (f"/api/v1/backups/{kind}/" for kind in ("plans", "files", "stores"))


class Base(TestCase):
    def setUp(self):
        self.agent_key = SigningKey.generate()
        self.host = self.make_host("nas")
        self.stack = ManagedStack.objects.create(
            host=self.host, name="web", compose_yaml=COMPOSE, working_dir="/x")
        self.policy = VolumeBackupPolicy.objects.create(stack=self.stack, volumes=["data"])
        self.storage = Storage()
        self.settings_now = dict(SETTINGS)
        self.sent, self.events = [], []
        for patcher in (
                mock.patch.object(backups, "Bucket", self.storage),
                mock.patch.object(backups, "instance_setting",
                                  side_effect=lambda key: self.settings_now.get(key, "")),
                mock.patch("apps.alerts.notifications.dispatch_alert_notification",
                           side_effect=lambda alert, event: self.sent.append(event)),
                mock.patch.object(hooks, "emit",
                                  side_effect=lambda name, **kw: self.events.append((name, kw)))):
            patcher.start()
            self.addCleanup(patcher.stop)
        self.admin = self.make_user("boss", Role.ADMIN)
        self.api = APIClient()
        self.api.force_authenticate(self.admin)
        self.url = f"/api/v1/stacks/{self.stack.id}/backups/"

    def make_host(self, name):
        return Host.objects.create(
            hostname=name, agent_token=f"{name}-token", status=Host.Status.ONLINE,
            mode="managed", agent_features=["volume_backup", "volume_restore"],
            agent_pubkey=base64.b64encode(bytes(self.agent_key.verify_key)).decode())

    def place(self, **over):
        return BackupStore.objects.create(**{
            "name": "Offsite", "s3_url": "https://203.0.113.9", "s3_bucket": "own",
            "s3_access_key": "AK2", "s3_secret_encrypted": encrypt_secret("hush"), **over})

    def make_user(self, name, role):
        user = get_user_model().objects.create_user(name, password="pw")
        UserProfile.objects.update_or_create(user=user, defaults={"role": role})
        return user

    @contextmanager
    def confirmed(self, error=None):
        with mock.patch("apps.accounts.totp.require_totp_confirmation", return_value=error):
            yield

    def agent(self, kind, item, what, body=None, host=None):
        return APIClient().post(
            f"/api/v1/agent/volume-{kind}/{item.id}/{what}/", body or {}, format="json",
            HTTP_AUTHORIZATION=f"Bearer {(host or self.host).hostname}-token")

    def opened(self, sealed):
        box = SealedBox(self.agent_key.to_curve25519_private_key())
        return box.decrypt(base64.b64decode(sealed)).decode()

    def start(self, policy=None):
        task = backups.start_backup(policy or self.policy, self.admin)
        return VolumeBackup.objects.get(task=task)

    def finish(self, row, **over):
        self.agent("backups", row, "parts", {"from_part": 1, "count": 4})
        return self.agent("backups", row, "finish", {
            "size": 100, "sha256": "b" * 64, "etags": ['"1"', '"2"'], **over})

    def good(self, policy=None):
        row = self.start(policy)
        self.assertEqual(self.finish(row).status_code, 200)
        row.refresh_from_db()
        self.assertEqual(row.state, State.SUCCESS)
        return row


class StartTests(Base):
    def test_the_task_holds_nothing_that_opens_or_reaches_the_backup(self):
        self.policy.pre_hook = {"service": "db", "argv": ["pg_dump"]}
        self.policy.save()
        row = self.start()
        params = row.task.params
        wanted = params["backups"][0]
        key = decrypt_secret(bytes(row.key_encrypted))
        self.assertEqual(self.opened(wanted["key"]), key)
        self.assertEqual(len(base64.b64decode(key)), 32)
        self.assertNotIn(key, str(params))
        # Without the encrypted key: random text can spell anything.
        others = str(params).replace(wanted["key"], "")
        self.assertNotIn("http", others)
        self.assertNotIn("SK", others)
        self.assertEqual((params["project"], params["helper_image"], params["pre_hook"]),
                         ("web", IMAGE, self.policy.pre_hook))
        self.assertEqual((row.state, row.volume), (State.PENDING, "data"))
        self.assertEqual(row.task.risk_level, Task.RiskLevel.HIGH)
        self.assertEqual(self.storage.uploads, [])      # nothing before the agent asks

    def test_every_volume_of_its_own_when_none_is_named(self):
        self.policy.volumes = []
        self.policy.save()
        backups.start_backup(self.policy)
        rows = VolumeBackup.objects.all()
        self.assertEqual({row.volume for row in rows}, {"data", "cache"})
        self.assertEqual(len({bytes(row.key_encrypted) for row in rows}), 2)

    def test_what_stops_a_run(self):
        def host(**fields):
            Host.objects.filter(pk=self.host.pk).update(**fields)

        for change, says in (
                (lambda: host(agent_features=[]), "agent.yml"),
                (lambda: host(agent_pubkey=""), "no key"),
                (lambda: self.settings_now.update(VIGIL_VOLUME_BACKUP_HELPER_IMAGE="alpine:3"),
                 "helper image"),
                (lambda: self.settings_now.update(VIGIL_BACKUP_S3_URL=""), "no storage"),
                (lambda: ManagedStack.objects.update(compose_yaml="services: {}"), "no volumes")):
            self.settings_now = dict(SETTINGS)
            host(agent_features=self.host.agent_features, agent_pubkey=self.host.agent_pubkey)
            VolumeBackupPolicy.objects.update(volumes=[])
            change()
            with self.assertRaisesRegex(backups.BackupError, says):
                backups.start_backup(VolumeBackupPolicy.objects.get())
        self.assertFalse(Task.objects.exists())

    def test_one_run_at_a_time(self):
        self.start()
        with self.assertRaises(backups.AlreadyRunning):
            self.start()

    def test_nobody_can_put_these_actions_in_a_task_of_their_own(self):
        for action in ("volume_backup", "volume_restore"):
            with self.assertRaises(Exception) as caught:
                parse_and_validate(f"name: x\nactions:\n  - type: {action}\n")
            self.assertIn(action, str(caught.exception))
            self.assertIn(action, SERVER_ONLY_ACTIONS)      # also refused as a step


class AgentTests(Base):
    def test_a_backup_from_first_part_to_stored(self):
        row = self.start()
        answer = self.agent("backups", row, "parts", {"from_part": 3, "count": 99})
        self.assertEqual([p["part"] for p in answer.json()["parts"]], list(range(3, 19)))
        self.agent("backups", row, "parts", {"from_part": 5, "count": 1})
        self.assertEqual(self.storage.uploads, [row.object_key])
        self.assertEqual(self.finish(row).status_code, 200)
        row.refresh_from_db()
        self.assertEqual((row.state, row.size, row.sha256), (State.SUCCESS, 100, "b" * 64))
        self.assertEqual(self.storage.parts, [(1, '"1"'), (2, '"2"')])
        self.assertEqual(self.finish(row).json(), {"ok": True})     # said twice
        self.assertEqual(self.agent("backups", row, "parts").status_code, 409)

    def test_only_the_stacks_own_host_is_answered(self):
        other = self.make_host("other")
        good = self.good()
        restore = backups.start_restore(good, self.admin, False)
        row = self.start()
        for kind, item, what in (("backups", row, "parts"), ("backups", row, "finish"),
                                 ("restores", restore, "source"), ("restores", restore, "finish")):
            self.assertEqual(self.agent(kind, item, what, {"error": "x"}, host=other).status_code,
                             404)
            self.assertIn(APIClient().post(f"/api/v1/agent/volume-{kind}/{item.id}/{what}/")
                          .status_code, (401, 403))
        row.refresh_from_db()
        restore.refresh_from_db()
        self.assertEqual({row.state, restore.state}, {State.PENDING})

    def test_bad_part_numbers_and_reports(self):
        row = self.start()
        for body in ({"from_part": 0}, {"from_part": 10001}, {"from_part": "x"}, {"count": 0}):
            self.assertEqual(self.agent("backups", row, "parts", body).status_code, 400, body)
        for over in ({"size": "9"}, {"size": 0}, {"sha256": "x"}, {"etags": []},
                     {"etags": [1]}, {"etags": ["e"] * 10001}):
            self.assertEqual(self.finish(row, **over).status_code, 400, over)

    def test_a_file_the_storage_does_not_have_whole_is_not_a_backup(self):
        row = self.start()
        self.assertEqual(self.finish(row, size=101).status_code, 409)
        row.refresh_from_db()
        self.assertEqual(row.state, State.FAILED)
        self.assertIn("100 bytes of 101", row.error)

    def test_a_storage_that_does_not_answer_is_asked_again(self):
        row = self.start()
        for trouble in (requests.ConnectionError(), offsite.OffsiteError("x", 503)):
            self.storage.fail = {"complete": trouble}
            self.assertEqual(self.finish(row).status_code, 503)
        self.storage.fail = {}
        self.assertEqual(self.finish(row).status_code, 200)
        row.refresh_from_db()
        self.assertEqual(row.state, State.SUCCESS)

    def test_an_upload_an_earlier_try_closed_counts(self):
        row = self.start()
        self.storage.files[row.object_key] = 100
        self.storage.fail = {"complete": offsite.OffsiteError("no such upload", 404)}
        self.finish(row)
        row.refresh_from_db()
        self.assertEqual(row.state, State.SUCCESS)

    def test_a_failure_ends_the_upload_and_tells_people_until_one_works(self):
        row = self.start()
        self.agent("backups", row, "parts")
        self.agent("backups", row, "finish", {"error": "tar broke"})
        row.refresh_from_db()
        self.assertEqual((row.state, row.error), (State.FAILED, "tar broke"))
        self.assertEqual(self.storage.aborted, [row.object_key])
        alert = Alert.objects.get()
        self.assertIn("web failed: data: tar broke", alert.message)
        self.finish(self.start(), warning="app did not start")
        alert.refresh_from_db()
        self.assertEqual(alert.state, Alert.State.FIRING)
        self.assertIn("app did not start", alert.message)
        self.good()
        alert.refresh_from_db()
        self.assertEqual(alert.state, Alert.State.RESOLVED)
        self.assertEqual(self.sent, ["firing", "resolved"])

    def test_one_good_volume_does_not_hide_a_bad_one(self):
        self.policy.volumes = ["data", "cache"]
        self.policy.save()
        backups.start_backup(self.policy)
        bad, fine = VolumeBackup.objects.all()
        self.agent("backups", bad, "finish", {"error": "no"})
        self.finish(fine)
        self.assertEqual(Alert.objects.get().state, Alert.State.FIRING)
        backups.start_backup(self.policy)
        first, second = VolumeBackup.objects.filter(state=State.PENDING)
        self.finish(first)
        self.assertEqual(Alert.objects.get().state, Alert.State.FIRING)     # not yet known
        self.finish(second)
        self.assertEqual(Alert.objects.get().state, Alert.State.RESOLVED)

    def test_a_task_the_agent_refused_ends_its_rows(self):
        row = self.start()
        row.task.state, row.task.result_output = Task.State.COMPLETED, "Started"
        backups.task_ended(row.task)
        row.refresh_from_db()
        self.assertEqual(row.state, State.PENDING)
        row.task.state, row.task.result_output = Task.State.REJECTED, "not allowed"
        backups.task_ended(row.task)
        row.refresh_from_db()
        self.assertEqual((row.state, row.error), (State.FAILED, "not allowed"))


class CleaningTests(Base):
    def test_only_the_newest_good_ones_stay(self):
        VolumeBackupPolicy.objects.update(retention=2)
        self.policy.refresh_from_db()
        rows = [self.good() for _ in range(3)]
        rows[0].refresh_from_db()
        self.assertEqual((rows[0].state, bytes(rows[0].key_encrypted)), (State.PRUNED, b""))
        self.assertEqual(set(self.storage.files), {rows[1].object_key, rows[2].object_key})

    def test_one_that_is_being_restored_stays(self):
        VolumeBackupPolicy.objects.update(retention=1)
        self.policy.refresh_from_db()
        old = self.good()
        backups.start_restore(old, self.admin, False)
        self.good()
        self.assertIn(old.object_key, self.storage.files)

    def test_the_sweep_gives_up_only_on_the_silent(self):
        def after(model, row, **fields):
            model.objects.filter(pk=row.pk).update(**fields)
            backups.sweep()
            row.refresh_from_db()
            return row.state

        row, long_ago = self.start(), now() - timedelta(hours=25)
        self.assertEqual(after(VolumeBackup, row), State.PENDING)
        self.assertEqual(after(VolumeBackup, row, created_at=long_ago), State.FAILED)
        row = self.start()
        Task.objects.filter(pk=row.task_id).update(state=Task.State.EXPIRED)
        self.assertEqual(after(VolumeBackup, row), State.FAILED)

        self.policy.volumes = ["data", "cache"]
        self.policy.save()
        backups.start_backup(self.policy)
        first, second = VolumeBackup.objects.filter(state=State.PENDING)
        old = dict(state=State.RUNNING, active_at=now() - timedelta(hours=7))
        VolumeBackup.objects.filter(pk=second.pk).update(state=State.RUNNING, active_at=now())
        self.assertEqual(after(VolumeBackup, first, **old), State.RUNNING)      # its turn is later
        self.assertEqual(after(VolumeBackup, second, **old), State.FAILED)

    def test_the_schedule_follows_the_policy_and_says_when_it_cannot_run(self):
        backups.sync_schedule(self.policy)
        job = PeriodicTask.objects.get(name=f"volume-backup:{self.policy.id}")
        self.assertEqual((job.crontab.hour, job.task), ("3", "stacks.run_volume_backup_policy"))
        self.assertIn("started", backups.run_scheduled(str(self.policy.id)))
        self.assertEqual(backups.run_scheduled(str(self.policy.id)), "still running")
        self.assertFalse(Alert.objects.exists())
        VolumeBackup.objects.update(state=State.SUCCESS)
        Host.objects.update(agent_features=[])
        self.assertIn("refused", backups.run_scheduled(str(self.policy.id)))
        self.assertIn("agent.yml", Alert.objects.get().message)
        self.policy.delete()
        backups.run_scheduled(str(job.args[2:-2]))
        self.assertFalse(PeriodicTask.objects.filter(pk=job.pk).exists())


class PageTests(Base):
    def test_a_plan_is_checked_confirmed_and_goes_to_its_storage_place(self):
        store = self.place()
        body = {"cron": "0 4 * * *", "retention": 3, "volumes": ["data"], "store": str(store.id),
                "pre_hook": {"service": "db", "argv": ["pg_dump", "-f", "/x"]}}
        with self.confirmed("no code"):
            self.assertEqual(self.api.post(self.url, body, format="json").status_code, 401)
        self.assertEqual(VolumeBackupPolicy.objects.count(), 1)
        with self.confirmed():
            answer = self.api.post(self.url, body, format="json")
        self.assertEqual(answer.status_code, 201, answer.content)
        self.assertEqual(answer.json()["store_name"], "Offsite")
        policy = VolumeBackupPolicy.objects.get(pk=answer.json()["id"])
        self.good(policy)
        self.assertEqual(self.storage.logins[-1], ("https://203.0.113.9", "own", "AK2", "hush"))
        with self.assertRaises(backups.BackupError):
            self.storage.check("127.0.0.1", 80)
        with self.confirmed():
            moved = self.api.patch(f"{PLANS}{policy.id}/", {"store": None}, format="json")
            kept = self.api.patch(f"{PLANS}{policy.id}/", {"enabled": False}, format="json")
        self.assertEqual((moved.status_code, kept.status_code), (400, 200))
        self.assertFalse(PeriodicTask.objects.filter(name__endswith=str(policy.id)).exists())

    def test_the_storage_does_not_change_under_a_running_backup(self):
        store = self.place()
        VolumeBackupPolicy.objects.update(store=store)
        row = self.start(VolumeBackupPolicy.objects.get())
        for state, code in ((State.PENDING, 400), (State.RUNNING, 400), (State.SUCCESS, 400),
                            (State.FAILED, 200)):
            VolumeBackup.objects.filter(pk=row.pk).update(state=state)
            with self.confirmed():
                address = self.api.patch(f"{STORES}{store.id}/", {
                    "s3_url": "https://203.0.113.10", "s3_secret": "hush"}, format="json")
                plan = self.api.patch(f"{PLANS}{self.policy.id}/", {"store": None}, format="json")
            self.assertEqual((address.status_code, plan.status_code), (code, code), state)

    def test_what_a_policy_may_not_say(self):
        with self.confirmed():
            for bad in ({"cron": "every day"}, {"cron": "61 3 * * *"}, {"cron": "0 3 * * MON#1"},
                        {"retention": 0}, {"retention": "3"}, {"volumes": ["shared"]},
                        {"volumes": "data"}, {"enabled": "false"},
                        {"pre_hook": {"service": "nope", "argv": ["x"]}},
                        {"post_hook": {"service": "db", "argv": "rm -rf"}},
                        {"store": "nope"}, {"store": str(uuid.uuid4())}):
                answer = self.api.patch(f"{PLANS}{self.policy.id}/", bad, format="json")
                self.assertEqual(answer.status_code, 400, bad)

    def test_only_an_admin_with_run_rights_and_a_code(self):
        row = self.good()
        calls = [("post", self.url), ("patch", f"{PLANS}{self.policy.id}/"),
                 ("delete", f"{PLANS}{self.policy.id}/"),
                 ("post", f"{PLANS}{self.policy.id}/run/"),
                 ("post", f"{FILES}{row.id}/restore/"),
                 ("post", f"{FILES}{row.id}/download/")]
        tasks = Task.objects.count()
        viewer = APIClient()
        viewer.force_authenticate(self.make_user("eyes", Role.VIEWER))
        for method, url in calls:
            self.assertEqual(getattr(viewer, method)(url, {}, format="json").status_code, 403)
            with self.confirmed("no code"):
                self.assertEqual(getattr(self.api, method)(url, {}, format="json").status_code, 401)
            with self.confirmed(), mock.patch.object(
                    backup_views, "run_denied",
                    side_effect=lambda *a: backup_views.Response(status=403)):
                self.assertEqual(getattr(self.api, method)(url, {}, format="json").status_code, 403)
        self.assertEqual(viewer.get(self.url).status_code, 403)
        self.assertEqual(Task.objects.count(), tasks)
        self.assertTrue(VolumeBackupPolicy.objects.exists())

    def test_run_now(self):
        with self.confirmed():
            answer = self.api.post(f"{PLANS}{self.policy.id}/run/", {}, format="json")
            again = self.api.post(f"{PLANS}{self.policy.id}/run/", {}, format="json")
        self.assertEqual((answer.status_code, again.status_code), (201, 400))
        self.assertEqual(self.events[-1][0], "volume_backup_started")

    def test_deleting_a_policy_deletes_its_files_or_nothing(self):
        row = self.good()
        url = f"{PLANS}{self.policy.id}/"
        with self.confirmed():
            self.storage.fail = {"delete": requests.ConnectionError()}
            self.assertEqual(self.api.delete(url).status_code, 400)
            row.refresh_from_db()
            self.assertEqual(row.state, State.SUCCESS)
            self.storage.fail = {}
            self.assertEqual(self.api.delete(url).status_code, 204)
        self.assertEqual(self.storage.files, {})
        self.assertFalse(VolumeBackup.objects.exists())

    def test_a_storage_that_is_gone_for_good_can_be_let_go(self):
        self.good()
        self.storage.fail = {"delete": requests.ConnectionError()}
        with self.confirmed():
            answer = self.api.delete(f"{PLANS}{self.policy.id}/", {"keep_files": True},
                                     format="json")
        self.assertEqual(answer.status_code, 204)
        self.assertTrue(self.events[-1][1]["kept_files"])

    def test_a_stack_or_host_with_backups_is_not_deleted_from_under_them(self):
        self.good()
        self.assertEqual(self.api.delete(f"/api/v1/stacks/{self.stack.id}/").status_code, 409)
        self.assertEqual(self.api.delete(f"/api/v1/hosts/{self.host.id}/").status_code, 409)
        VolumeBackup.objects.update(state=State.PRUNED)
        self.assertEqual(self.api.delete(f"/api/v1/stacks/{self.stack.id}/").status_code, 204)


class FolderTests(Base):
    def setUp(self):
        super().setUp()
        Host.objects.update(os="Debian 13", agent_features=["folder_backup", "folder_restore"])
        self.host.refresh_from_db()
        self.settings_now.pop("VIGIL_VOLUME_BACKUP_HELPER_IMAGE")      # folders need no image

    def make(self, **over):
        with self.confirmed():
            return self.api.post(PLANS, {"host": str(self.host.id), "name": "Shared files",
                                         "folders": ["/srv/shares", "/etc"], **over},
                                 format="json")

    def made(self, **over):
        answer = self.make(**over)
        self.assertEqual(answer.status_code, 201, answer.content)
        return VolumeBackupPolicy.objects.get(pk=answer.json()["id"])

    def test_it_says_what_is_copied_from_where_and_where_to(self):
        self.made(store=str(self.place().id))
        shown = next(row for row in self.api.get(PLANS).json()["plans"] if row["folders"])
        self.assertEqual(
            [shown[key] for key in ("name", "hostname", "folders", "stack", "store_name")],
            ["Shared files", "nas", ["/srv/shares", "/etc"], None, "Offsite"])

    def test_what_a_folder_may_be(self):
        for bad in ([], "/srv", ["srv"], ["/srv/../etc"], ["/srv", "/srv/a"], ["/" + "a" * 300],
                    ["C:\\x"], [7]):
            self.assertEqual(self.make(folders=bad).status_code, 400, bad)
        Host.objects.update(os="Windows Server 2022")
        self.assertEqual(self.make(folders=["/srv"]).status_code, 400)
        self.assertEqual(self.made(folders=["C:\\Shares", "D:\\"]).folders,
                         ["C:\\Shares", "D:\\"])

    def test_the_task_names_the_folders_and_opens_nothing(self):
        task = backups.start_backup(self.made(), self.admin)
        self.assertEqual((task.action, task.host), ("folder_backup", self.host))
        rows = VolumeBackup.objects.filter(task=task)
        self.assertEqual({row.volume for row in rows}, {"/srv/shares", "/etc"})
        self.assertEqual(set(task.params), {"backups"})
        for row, spec in ((rows.get(volume=spec["path"]), spec) for spec in task.params["backups"]):
            key = decrypt_secret(bytes(row.key_encrypted))
            self.assertEqual(self.opened(spec["key"]), key)
            self.assertNotIn(key, json.dumps(task.params))
            self.assertNotIn("shares", row.object_key)

    def test_out_and_back_to_a_new_folder(self):
        row = self.good(self.made(folders=["/etc"]))
        url = f"{FILES}{row.id}/restore/"
        with self.confirmed():
            self.assertEqual(self.api.post(url, {"in_place": True}, format="json").status_code, 400)
            self.assertEqual(self.api.post(url, {"target": "etc"}, format="json").status_code, 400)
            answer = self.api.post(url, {}, format="json")
        self.assertEqual(answer.status_code, 201, answer.content)
        restore = VolumeRestore.objects.get()
        self.assertEqual(restore.task.action, "folder_restore")
        self.assertRegex(restore.task.params["target"], r"^/etc-restore-\d{8}-[0-9a-f]{8}$")
        self.agent("restores", restore, "finish", {"volume": restore.target})
        with self.confirmed():
            chosen = self.api.post(url, {"target": "/srv/back"}, format="json")
        self.assertEqual(chosen.json()["target"], "/srv/back")

    def test_the_host_must_allow_it_and_keeps_its_backups(self):
        plan = self.made(folders=["/etc"])
        self.good(plan)
        self.assertEqual(self.api.delete(f"/api/v1/hosts/{self.host.id}/").status_code, 409)
        Host.objects.update(agent_features=["volume_backup"])
        with self.assertRaisesMessage(backups.BackupError, "allow_folder_backup"):
            backups.start_backup(plan, self.admin)

    def test_a_failure_is_an_alert_with_the_plans_name(self):
        row = self.start(self.made(folders=["/etc"]))
        self.agent("backups", row, "finish", {"error": "there is no folder /etc"})
        self.assertIn("Shared files", Alert.objects.get().message)

    def test_a_host_or_stack_out_of_reach_reads_as_absent(self):
        plan = self.made()
        with mock.patch.object(backup_views.scoping, "host_in_scope", return_value=False):
            self.assertEqual(self.make().status_code, 404)
            self.assertEqual(self.make(stack=str(self.stack.id)).status_code, 404)
            self.assertEqual(self.api.get(PLANS).json()["plans"], [])
            self.assertEqual(self.api.get(f"{PLANS}{plan.id}/files/").status_code, 404)
        self.assertEqual(self.make(host="nope").status_code, 404)


class StoreTests(Base):
    BODY = {"name": "Offsite", "s3_url": "https://203.0.113.9", "s3_bucket": "own",
            "s3_access_key": "AK2", "s3_secret": "hush"}

    def test_a_place_is_saved_and_never_shows_its_secret(self):
        with self.confirmed():
            answer = self.api.post(STORES, self.BODY, format="json")
        self.assertEqual(answer.status_code, 201, answer.content)
        listed = self.api.get(STORES)
        self.assertNotIn(b"hush", answer.content + listed.content)
        self.assertTrue(listed.json()["stores"][0]["s3_secret_set"])
        self.assertTrue(listed.json()["vigil_storage"])
        self.assertEqual(self.events[-1][0], "backup_store_changed")

    def test_what_a_place_may_not_be(self):
        self.place(name="Taken")
        with self.confirmed():
            for bad in ({"name": ""}, {"name": "Taken"}, {"s3_url": "http://127.0.0.1:9000"},
                        {"s3_url": "http://169.254.169.254"}, {"s3_url": "ftp://x"},
                        {"s3_url": ""}, {"s3_bucket": ""}):
                answer = self.api.post(STORES, {**self.BODY, **bad}, format="json")
                self.assertEqual(answer.status_code, 400, bad)

    def test_a_stored_secret_is_not_sent_to_another_address(self):
        store = self.place()
        with self.confirmed():
            moved = self.api.patch(f"{STORES}{store.id}/", {"s3_url": "https://203.0.113.66"},
                                   format="json")
        self.assertEqual(moved.status_code, 400)

    def test_one_that_is_not_shared_is_for_full_admins(self):
        store = self.place()
        with self.confirmed():
            self.assertIs(self.api.patch(f"{STORES}{store.id}/", {"shared": False},
                                         format="json").json()["shared"], False)
            url = f"{PLANS}{self.policy.id}/"
            with mock.patch.object(backup_views.scoping, "is_instance_admin", return_value=False):
                self.assertEqual(self.api.get(STORES).json()["stores"], [])
                refused = self.api.patch(url, {"store": str(store.id)}, format="json")
                self.assertEqual(refused.status_code, 400, refused.content)
                # A plan that already uses it can still be changed.
                VolumeBackupPolicy.objects.update(store=store)
                kept = self.api.patch(url, {"store": str(store.id), "retention": 3}, format="json")
                self.assertEqual(kept.status_code, 200, kept.content)

    def test_only_a_full_admin_sets_one_up_and_others_see_its_name(self):
        store = self.place()
        with mock.patch.object(backup_views.scoping, "is_instance_admin", return_value=False), \
                self.confirmed():
            self.assertEqual(self.api.post(STORES, self.BODY, format="json").status_code, 403)
            url = f"{STORES}{store.id}/"
            self.assertEqual(self.api.patch(url, {}, format="json").status_code, 403)
            self.assertEqual(self.api.delete(url).status_code, 403)
            self.assertEqual(self.api.get(STORES).json()["stores"],
                             [{"id": str(store.id), "name": "Offsite"}])
        with self.confirmed("no code"):
            self.assertEqual(self.api.post(STORES, self.BODY, format="json").status_code, 401)

    def test_one_that_is_used_stays(self):
        store = self.place()
        VolumeBackupPolicy.objects.update(store=store)
        with self.confirmed():
            self.assertEqual(self.api.delete(f"{STORES}{store.id}/").status_code, 400)
            VolumeBackupPolicy.objects.update(store=None)
            self.assertEqual(self.api.delete(f"{STORES}{store.id}/").status_code, 204)


class MigrationTests(TransactionTestCase):
    def test_storage_typed_into_a_plan_becomes_a_place(self):
        executor = MigrationExecutor(connection)
        self.addCleanup(lambda: MigrationExecutor(connection).migrate(
            MigrationExecutor(connection).loader.graph.leaf_nodes()))
        executor.migrate([("stacks", "0012_volume_backups")])
        hosts = next(node for node in executor.loader.graph.leaf_nodes() if node[0] == "hosts")
        old = executor.loader.project_state([("stacks", "0012_volume_backups"), hosts]).apps
        host = old.get_model("hosts", "Host").objects.create(
            hostname="h", agent_token="t", agent_pubkey="")
        stack = old.get_model("stacks", "ManagedStack").objects.create(
            host=host, name="web", compose_yaml=COMPOSE)
        plans = old.get_model("stacks", "VolumeBackupPolicy").objects
        plain = plans.create(stack=stack)
        own = plans.create(stack=stack, use_instance_target=False, s3_url="https://s3.x",
                           s3_bucket="b", s3_secret_encrypted=b"sealed")
        executor = MigrationExecutor(connection)
        executor.migrate([("stacks", "0013_folder_backups")])
        new = executor.loader.project_state([("stacks", "0013_folder_backups")]).apps
        plans = new.get_model("stacks", "VolumeBackupPolicy").objects
        self.assertEqual(plans.get(pk=plain.pk).host_id, host.pk)
        self.assertIsNone(plans.get(pk=plain.pk).store)
        store = plans.get(pk=own.pk).store
        self.assertEqual((store.s3_bucket, bytes(store.s3_secret_encrypted)), ("b", b"sealed"))


class RestoreTests(Base):
    def setUp(self):
        super().setUp()
        self.backup = self.good()
        self.restore_url = f"{FILES}{self.backup.id}/restore/"

    def ask(self, **body):
        with self.confirmed():
            return self.api.post(self.restore_url, body, format="json")

    def test_to_a_new_volume(self):
        answer = self.ask()
        self.assertEqual(answer.status_code, 201, answer.content)
        restore = VolumeRestore.objects.get()
        params = restore.task.params
        self.assertEqual(self.opened(params["key"]), decrypt_secret(bytes(self.backup.key_encrypted)))
        self.assertEqual((params["in_place"], params["sha256"]), (False, "b" * 64))
        self.assertRegex(params["target"], r"^web_data-restore-\d{8}-[0-9a-f]{8}$")
        source = self.agent("restores", restore, "source")
        self.assertEqual(source.json()["url"], f"https://s3.example/{self.backup.object_key}")
        self.agent("restores", restore, "finish", {"volume": params["target"]})
        restore.refresh_from_db()
        self.assertEqual((restore.state, restore.target), (State.SUCCESS, params["target"]))
        self.assertEqual(self.agent("restores", restore, "source").status_code, 409)
        self.assertEqual(self.events[-1][0], "volume_restore_started")

    def test_in_place_takes_the_stacks_name(self):
        for name in (None, "", "Web", "data"):
            self.assertEqual(self.ask(in_place=True, confirm_name=name).status_code, 400)
        self.assertFalse(VolumeRestore.objects.exists())
        self.assertEqual(self.ask(in_place=True, confirm_name="web").status_code, 201)
        self.assertIs(VolumeRestore.objects.get().task.params["in_place"], True)

    def test_a_failed_one_says_why(self):
        self.ask()
        restore = VolumeRestore.objects.get()
        self.agent("restores", restore, "finish", {"error": "damaged"})
        restore.refresh_from_db()
        self.assertEqual((restore.state, restore.error), (State.FAILED, "damaged"))

    def test_not_twice_at_once_and_not_without_the_hosts_leave(self):
        self.ask()
        self.assertEqual(self.ask().status_code, 400)
        VolumeRestore.objects.all().delete()
        Host.objects.update(agent_features=["volume_backup"])
        self.assertIn("allow_volume_restore", self.ask().json()["detail"])

    def test_only_a_good_backup(self):
        with self.confirmed():
            self.assertEqual(self.api.post(f"{FILES}{uuid.uuid4()}/restore/").status_code, 404)
        VolumeBackup.objects.update(state=State.FAILED)
        self.assertEqual(self.ask().status_code, 404)
        self.backup.refresh_from_db()
        with self.assertRaises(backups.BackupError):
            backups.start_restore(self.backup, self.admin, False)

    # -- downloads --

    def sealed(self, content):
        key = base64.b64decode(decrypt_secret(bytes(self.backup.key_encrypted)))
        header, out = b"VIGILVOL\x01" + os.urandom(8), b""
        for number, piece in enumerate(content):
            flag = b"\x01" if number == len(content) - 1 else b"\x00"
            data = AESGCM(key).encrypt(header[-8:] + struct.pack(">I", number), piece,
                                       header + flag)
            out += struct.pack(">I", len(data)) + data
        return header + out

    def download(self, stored, client=None, url=None):
        source = SimpleNamespace(raw=BytesIO(stored), close=mock.Mock())
        self.storage.open = lambda key: source
        if url is None:
            with self.confirmed():
                url = self.api.post(f"{FILES}{self.backup.id}/download/").json()["url"]
        return (client or self.api).get(url), source

    def test_a_download_is_the_decrypted_file(self):
        answer, source = self.download(self.sealed([b"one", b"two"]))
        self.assertEqual(b"".join(answer.streaming_content), b"onetwo")
        self.assertTrue(source.close.called)
        self.assertRegex(answer["Content-Disposition"], r'"web-data-[\d-]+\.tar\.gz"')
        self.assertEqual(self.events[-1][0], "volume_backup_downloaded")

    def test_a_damaged_file_breaks_the_download(self):
        good = self.sealed([b"one", b"two"])
        for bad in (good[:-1], good[:-23], good[:-1] + b"\0"):
            answer, source = self.download(bad)
            with self.assertRaises(sealing.SealError):
                b"".join(answer.streaming_content)
            self.assertTrue(source.close.called)

    def test_the_address_is_for_one_person_one_file_and_two_minutes(self):
        self.download(b"")
        with self.confirmed():
            url = self.api.post(f"{FILES}{self.backup.id}/download/").json()["url"]
        other = APIClient()
        other.force_authenticate(self.make_user("boss2", Role.ADMIN))
        self.assertEqual(self.download(b"", other, url)[0].status_code, 403)
        self.assertEqual(self.download(b"", None, url.split("?")[0])[0].status_code, 403)
        forged = signing.dumps([str(self.policy.id), self.admin.pk], salt="vigil.volume-backup-download")
        self.assertEqual(
            self.download(b"", None, f"{url.split('?')[0]}?ticket={forged}")[0].status_code, 403)
        with mock.patch.object(signing.time, "time", return_value=now().timestamp() + 121):
            self.assertEqual(self.download(b"", None, url)[0].status_code, 403)


class StorageTests(TestCase):
    """The S3 calls these features added."""

    def setUp(self):
        self.bucket = _real_bucket("https://s3.example", "main", "", "AK", "SK")

    def call(self, method, status=200, text="", headers=None):
        answer = mock.Mock(status_code=status, text=text, headers=headers or {})
        return mock.patch.object(offsite.requests, method, return_value=answer)

    def test_an_error_inside_a_200_is_an_error(self):
        with self.call("post", text="<Error><Code>InternalError</Code></Error>"), \
                self.assertRaisesRegex(offsite.OffsiteError, "InternalError"):
            self.bucket.complete_multipart("k", "u", [(1, "e")])

    def test_what_an_address_answers_is_not_repeated(self):
        with self.call("delete", 403, "root:x:0 <Code>AccessDenied</Code>"), \
                self.assertRaises(offsite.OffsiteError) as caught:
            self.bucket.delete("k")
        self.assertEqual(str(caught.exception), "delete refused: HTTP 403 AccessDenied")
        self.assertEqual(caught.exception.status, 403)

    def test_the_size_of_a_file(self):
        with self.call("head", headers={"Content-Length": "7"}):
            self.assertEqual(self.bucket.size("k"), 7)
        with self.call("head", 404):
            self.assertIsNone(self.bucket.size("k"))
        with self.call("head", 403), self.assertRaises(offsite.OffsiteError):
            self.bucket.size("k")

    def test_the_address_that_was_checked_is_the_one_connected_to(self):
        class Handler(BaseHTTPRequestHandler):
            def do_HEAD(handler):
                seen.append(handler.headers["Host"])
                handler.send_response(200)
                handler.send_header("Content-Length", "7")
                handler.end_headers()

            def log_message(self, *args):
                pass

        seen, checked = [], []
        server = HTTPServer(("127.0.0.1", 0), Handler)
        self.addCleanup(server.server_close)
        threading.Thread(target=server.handle_request, daemon=True).start()
        port = server.server_port
        # A name that does not exist: only the check knows where it is.
        bucket = _real_bucket(f"http://storage.invalid:{port}", "main", "", "AK", "SK",
                              check=lambda *where: checked.append(where) or "127.0.0.1")
        self.assertEqual(bucket.size("k"), 7)
        self.assertEqual((checked, seen),
                         ([("storage.invalid", port)], [f"storage.invalid:{port}"]))

    def test_the_certificate_is_checked_against_the_name(self):
        bucket = _real_bucket("https://storage.invalid", "main", "", "AK", "SK",
                              check=lambda *where: "203.0.113.9")
        request = requests.Request("GET", "https://storage.invalid/k").prepare()
        where, how = bucket.http.get_adapter(request.url).build_connection_pool_key_attributes(
            request, True)
        self.assertEqual((where["host"], how["server_hostname"], how["assert_hostname"],
                          how["cert_reqs"]),
                         ("203.0.113.9", "storage.invalid", "storage.invalid", "CERT_REQUIRED"))

    def test_a_redirect_is_not_followed(self):
        for method, what in (("post", lambda: self.bucket.create_multipart("k")),
                             ("head", lambda: self.bucket.size("k")),
                             ("get", lambda: self.bucket.open("k"))):
            with self.call(method, 307) as call, self.assertRaises(offsite.OffsiteError):
                what()
            self.assertIs(call.call_args.kwargs["allow_redirects"], False)
