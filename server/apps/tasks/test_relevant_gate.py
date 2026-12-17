"""relevant: on the server side of phase 04 — the feature gate and probe evidence.

An agent that cannot read a ``relevant:`` block would ignore it and run the
fix on every host it was sent to, so check-in refuses such a task for any
host that has not said (in its check-in ``features``) that it understands
the block. The probes the agent does run are stored as hunt evidence.
"""
import json
import secrets

from django.test import TestCase
from rest_framework.test import APIClient

from apps.hosts.models import Host
from apps.tasks.models import HuntMatch, Task

_CHECKIN = "/api/v1/checkin"

RELEVANT = {"op": "all", "items": [
    {"probe": {"id": "relevant-1", "type": "hunt_package",
               "params": {"name": "openssl", "version_lt": "3.0.13"}}, "risk": 0},
    {"op": "not", "items": [
        {"probe": {"id": "relevant-2", "type": "hunt_file",
                   "params": {"name": "skip-openssl"}}, "risk": 0},
    ]},
]}
STEPS = [{"id": "upd", "action": "check_service", "params": {"service_name": "cron"}}]


def _task(host, params, state=Task.State.PENDING):
    return Task.objects.create(
        host=host, action="_script", params=params, state=state,
        nonce=secrets.token_hex(32),
    )


class FeatureGateTests(TestCase):
    def setUp(self):
        self.client = APIClient()
        self.host = Host.objects.create(
            hostname="web-01", agent_token="tok-" + "r" * 32,
            status=Host.Status.ONLINE, mode=Host.Mode.MANAGED,
        )

    def _checkin(self, **extra):
        return self.client.post(
            _CHECKIN, {"hostname": self.host.hostname, **extra}, format="json",
            HTTP_AUTHORIZATION=f"Bearer {self.host.raw_agent_token}",
        )

    def test_old_agent_is_refused(self):
        task = _task(self.host, {"steps": STEPS, "relevant": RELEVANT})
        resp = self._checkin()  # an old agent sends no features at all
        self.assertEqual(resp.status_code, 200)
        self.assertEqual(resp.json()["tasks"], [])
        task.refresh_from_db()
        self.assertEqual(task.state, Task.State.FAILED)
        self.assertIn("does not understand relevant:", task.result_output)
        self.assertIsNotNone(task.completed_at)

    def test_new_agent_gets_it(self):
        # Features arrive in the same check-in that picks the task up.
        task = _task(self.host, {"steps": STEPS, "relevant": RELEVANT})
        resp = self._checkin(features=["relevant"])
        self.assertEqual([t["id"] for t in resp.json()["tasks"]], [str(task.id)])
        self.host.refresh_from_db()
        self.assertEqual(self.host.agent_features, ["relevant"])

    def test_tasks_without_relevant_unaffected(self):
        task = _task(self.host, {"steps": STEPS})
        resp = self._checkin()
        self.assertEqual([t["id"] for t in resp.json()["tasks"]], [str(task.id)])

    def test_garbage_features_grant_nothing(self):
        task = _task(self.host, {"steps": STEPS, "relevant": RELEVANT})
        self._checkin(features=["relevant", {"x": 1}])
        task.refresh_from_db()
        self.assertEqual(task.state, Task.State.FAILED)
        self.host.refresh_from_db()
        self.assertEqual(self.host.agent_features, [])


class ActionFeatureGateTests(TestCase):
    """The same gate for actions, not task-language blocks (issue #98):
    ``fetch_file`` runs only on an agent advertising ``file_transfer``,
    and phase 2's ``upload_file`` only on one advertising ``file_pull``."""

    FETCH_PARAMS = {"ticket_id": "6f1b2c3d-4e5f-4a6b-8c7d-9e0f1a2b3c4d",
                    "sha256": "a" * 64, "size": 2048, "dest": "/srv/note.bin"}
    UPLOAD_PARAMS = {"ticket_id": "6f1b2c3d-4e5f-4a6b-8c7d-9e0f1a2b3c4d",
                     "path": "/var/log/app.log"}

    def setUp(self):
        self.client = APIClient()
        self.host = Host.objects.create(
            hostname="web-03", agent_token="tok-" + "t" * 32,
            status=Host.Status.ONLINE, mode=Host.Mode.MANAGED,
        )

    def _fetch_task(self, action="fetch_file", params=None):
        return Task.objects.create(
            host=self.host, action=action,
            params=params or self.FETCH_PARAMS, state=Task.State.PENDING,
            nonce=secrets.token_hex(32),
        )

    def _checkin(self, **extra):
        return self.client.post(
            _CHECKIN, {"hostname": self.host.hostname, **extra}, format="json",
            HTTP_AUTHORIZATION=f"Bearer {self.host.raw_agent_token}",
        )

    def test_fetch_file_without_the_feature_is_refused(self):
        task = self._fetch_task()
        resp = self._checkin()  # an agent too old to know the action
        self.assertEqual(resp.status_code, 200)
        self.assertEqual(resp.json()["tasks"], [])
        task.refresh_from_db()
        self.assertEqual(task.state, Task.State.FAILED)
        self.assertIn("does not understand the file_transfer feature",
                      task.result_output)

    def test_fetch_file_with_the_feature_is_dispatched(self):
        task = self._fetch_task()
        resp = self._checkin(features=["file_transfer"])
        self.assertEqual([t["id"] for t in resp.json()["tasks"]], [str(task.id)])

    def test_fetch_file_inside_a_script_is_refused_too(self):
        task = self._fetch_task(
            action="_script",
            params={"steps": [{"id": "get", "action": "fetch_file",
                               "params": self.FETCH_PARAMS}]})
        self._checkin(features=["relevant"])  # a newer agent, still without #98
        task.refresh_from_db()
        self.assertEqual(task.state, Task.State.FAILED)
        self.assertIn("file_transfer", task.result_output)

    def test_upload_file_without_the_feature_is_refused(self):
        task = self._fetch_task(action="upload_file", params=self.UPLOAD_PARAMS)
        self._checkin(features=["file_transfer"])  # knows pushes, not pulls
        task.refresh_from_db()
        self.assertEqual(task.state, Task.State.FAILED)
        self.assertIn("does not understand the file_pull feature",
                      task.result_output)

    def test_upload_file_with_the_feature_is_dispatched(self):
        task = self._fetch_task(action="upload_file", params=self.UPLOAD_PARAMS)
        resp = self._checkin(features=["file_transfer", "file_pull"])
        self.assertEqual([t["id"] for t in resp.json()["tasks"]], [str(task.id)])


class ProbeEvidenceTests(TestCase):
    def setUp(self):
        self.client = APIClient()
        self.host = Host.objects.create(
            hostname="web-02", agent_token="tok-" + "s" * 32,
            status=Host.Status.ONLINE, mode=Host.Mode.MANAGED,
        )

    def test_probe_evidence_is_stored(self):
        task = _task(self.host, {"steps": STEPS, "relevant": RELEVANT},
                     state=Task.State.DISPATCHED)
        probe = {"id": "relevant-1", "status": "ok",
                 "result": {"matched": True, "count": 1, "truncated": False},
                 # A spoofed action in the report must not win.
                 "action": "hunt_file",
                 "hunt": {"matches": [{"evidence_type": "package", "name": "openssl",
                                       "version": "3.0.2"}],
                          "truncated": False, "duration": 0.1, "timed_out": False}}
        resp = self.client.post(
            "/api/v1/tasks/result/",
            data=json.dumps({"task_id": str(task.id), "state": "not_applicable",
                             "output": "[NOT APPLICABLE]", "steps": [probe]}),
            content_type="application/json",
            HTTP_AUTHORIZATION=f"Bearer {self.host.raw_agent_token}",
        )
        self.assertEqual(resp.status_code, 200, resp.content)
        row = HuntMatch.objects.get(task=task)
        self.assertEqual((row.step_id, row.action), ("relevant-1", "hunt_package"))
        self.assertEqual(row.data["version"], "3.0.2")
        task.refresh_from_db()
        self.assertEqual(task.state, Task.State.NOT_APPLICABLE)
