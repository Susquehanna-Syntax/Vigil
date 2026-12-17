"""Auto-restart (#101 phase 2): opt-in per requirement, three per hour per
host, every restart audited.

The evaluator builds an ordinary signed ``restart_service`` task — no agent
change and no approval step. The service reading is written directly, as in
``test_requirements``, so nothing here touches a real service manager; the
fake evaluator clock stands in for the minute-by-minute passes.
"""
import sys
import types
from datetime import timedelta
from unittest.mock import patch

from django.contrib.auth import get_user_model
from django.test import TestCase
from django.utils.timezone import now as real_now
from rest_framework.test import APIClient

from apps.accounts.models import Role, UserProfile
from apps.alerts.models import Alert
from apps.hosts.models import Host
from apps.metrics.models import MetricPoint
from apps.tasks.models import Task
from vigil.testsupport import requires_business

from .models import ServiceRequirement, ServiceWatchState

LIMIT_MESSAGE = "Service nginx is not running on web-1: restart limit reached; not restarting again this hour"


def _host(name="box", **kw):
    defaults = {"ip_address": f"10.9.{len(name) % 200}.7",
                "agent_token": f"tok-{name}" + "0" * 24,
                "mode": "managed", "status": Host.Status.ONLINE,
                "agent_features": ["service_watch"]}
    defaults.update(kw)
    return Host.objects.create(hostname=name, **defaults)


def _down(host, name, value=0.0, at=None):
    return MetricPoint.objects.create(
        host=host, time=at or real_now(), category="service", metric="running",
        value=value, labels={"name": name})


def _admin(name="root"):
    user = get_user_model().objects.create_user(name, password="pw")
    UserProfile.objects.create(user=user, role=Role.ADMIN)
    return user


def _fake_business(seen: list) -> dict:
    """Stand-ins for ``apps_business.audits.models``, the module core reaches
    for when the package is installed. The real audit rows are asserted in
    ``test_every_restart_is_audited``; this covers the call core makes — which
    is all of item 3 that the core gate run can see."""
    module = types.ModuleType("apps_business.audits.models")
    module.record = lambda action, **kwargs: seen.append((action, kwargs))
    return {"apps_business": types.ModuleType("apps_business"),
            "apps_business.audits": types.ModuleType("apps_business.audits"),
            "apps_business.audits.models": module}


class AutoRestartTests(TestCase):
    def setUp(self):
        from apps.alerts.tasks import evaluate_service_requirements
        self.evaluate = evaluate_service_requirements
        self.clock = real_now()
        self.host = _host("web-1", tags=["web"])
        self.req = ServiceRequirement.objects.create(
            name="nginx", target_tags=["web"], grace_seconds=60, auto_restart=True)

    # -- helpers ------------------------------------------------------------
    def _evaluate(self):
        with patch("apps.alerts.tasks.now", lambda: self.clock), \
             patch("apps.alerts.tasks.dispatch_alert_notification"):
            return self.evaluate()

    def _tick(self, minutes=0, seconds=0):
        """Time passes and the agent keeps answering "down"."""
        self.clock += timedelta(minutes=minutes, seconds=seconds)
        _down(self.host, "nginx", 0, at=self.clock)

    def _open_past_grace(self, host=None):
        host = host or self.host
        _down(host, "nginx", 0, at=self.clock)
        state, _ = ServiceWatchState.objects.get_or_create(
            requirement=self.req, host=host)
        if state.down_since is None:
            state.down_since = self.clock - timedelta(seconds=61)
            state.save(update_fields=["down_since"])

    def _tasks(self, host=None):
        return Task.objects.filter(host=host or self.host, action="_script",
                                   step_label="auto-restart: nginx")

    def _state(self, host=None):
        return ServiceWatchState.objects.get(requirement=self.req,
                                             host=host or self.host)

    def _episode(self, name):
        """This requirement now watches *name*, down for longer than its grace."""
        ServiceRequirement.objects.filter(pk=self.req.pk).update(name=name)
        self.req.refresh_from_db()
        _down(self.host, name, 0, at=self.clock)
        state, _ = ServiceWatchState.objects.get_or_create(
            requirement=self.req, host=self.host)
        state.down_since = self.clock - timedelta(seconds=61)
        state.save(update_fields=["down_since"])

    def _restart_tasks(self):
        return Task.objects.filter(host=self.host, action="_script")

    # -- the task -------------------------------------------------------------
    def test_a_stopped_service_gets_one_signed_restart_task(self):
        self._open_past_grace()
        self._evaluate()
        self.assertEqual(self._tasks().count(), 1)
        task = self._tasks().get()
        self.assertIsNone(task.requested_by_id)   # no operator asked for it
        self.assertEqual(task.state, Task.State.PENDING)
        steps = task.params["steps"]
        self.assertEqual([s["action"] for s in steps], ["restart_service"])
        self.assertEqual(steps[0]["params"], {"service_name": "nginx"})
        # Dispatch resolves nothing: only a running reading closes the alert.
        alert = Alert.objects.get(host=self.host, rule__isnull=True)
        self.assertEqual(alert.state, Alert.State.FIRING)
        state = self._state()
        self.assertEqual(state.restart_count, 1)
        self.assertIsNotNone(state.window_started_at)
        self.assertEqual(state.last_restart_at, self.clock)

    def test_the_next_passes_within_the_cooldown_dispatch_nothing(self):
        self._open_past_grace()
        self._evaluate()
        self._tick(seconds=60)
        self._evaluate()
        self._tick(seconds=30)
        self._evaluate()
        self.assertEqual(self._tasks().count(), 1)
        self._tick(minutes=20)                    # past the gap between tries
        self._evaluate()
        self.assertEqual(self._tasks().count(), 2)

    def test_three_restarts_then_the_limit_message(self):
        self._open_past_grace()
        self._evaluate()                          # restart 1
        self._tick(minutes=20)
        self._evaluate()                          # restart 2
        self._tick(minutes=20)
        self._evaluate()                          # restart 3
        self.assertEqual(self._tasks().count(), 3)

        self._tick(minutes=1)                     # 41 min into the window
        self._evaluate()
        self.assertEqual(self._tasks().count(), 3)
        alert = Alert.objects.get(host=self.host, rule__isnull=True)
        self.assertEqual(alert.state, Alert.State.FIRING)  # stays open
        self.assertEqual(alert.message, LIMIT_MESSAGE)

        self._tick(minutes=10)                    # 51 min: still no fourth
        self._evaluate()
        self.assertEqual(self._tasks().count(), 3)

    def test_the_window_resets_after_an_hour(self):
        self._open_past_grace()
        self._evaluate()
        for _ in range(2):
            self._tick(minutes=20)
            self._evaluate()
        self.assertEqual(self._tasks().count(), 3)
        self._tick(minutes=20)                    # an hour since the window opened
        self._evaluate()
        self.assertEqual(self._tasks().count(), 4)
        state = self._state()
        self.assertEqual(state.restart_count, 1)

    def test_a_service_that_keeps_crashing_gets_three_restarts_an_hour(self):
        for minute in range(60):              # up, then down again, all hour long
            self.clock += timedelta(minutes=1)
            _down(self.host, "nginx", 1 if minute % 4 == 0 else 0, at=self.clock)
            self._evaluate()
        self.assertGreaterEqual(self._tasks().count(), 2)
        self.assertLessEqual(self._tasks().count(), 3)

    def test_a_restart_the_host_never_fetched_lapses(self):
        self._open_past_grace()
        self._evaluate()
        self.assertEqual(self._tasks().get().expires_at, self.clock + timedelta(minutes=20))

    def test_recovery_closes_the_alert_and_keeps_the_limit(self):
        self._open_past_grace()
        self._evaluate()
        _down(self.host, "nginx", 1, at=self.clock)
        self._evaluate()
        state = self._state()
        self.assertEqual(state.restart_count, 1)
        self.assertIsNotNone(state.last_restart_at)
        alert = Alert.objects.get(host=self.host, rule__isnull=True)
        self.assertEqual(alert.state, Alert.State.RESOLVED)
        # Down again a minute later: the next try waits its twenty minutes.
        self._tick(seconds=61)
        self._open_past_grace()
        self._evaluate()
        self.assertEqual(self._tasks().count(), 1)
        self._tick(minutes=20)
        self._evaluate()
        self.assertEqual(self._tasks().count(), 2)

    # -- the names the labels cannot hold --------------------------------------
    def test_a_service_name_at_the_model_limit_still_restarts(self):
        name = "a" + "x" * 116 + "z"          # 119 chars: legal per SERVICE_NAME_RE
        self._episode(name)
        self._evaluate()
        self.assertEqual(self._restart_tasks().count(), 1)
        task = self._restart_tasks().get()
        self.assertEqual(task.params["steps"][0]["params"], {"service_name": name})
        self.assertLessEqual(len(task.step_label), 120)

    def test_a_windows_service_name_restarts_untouched(self):
        self._episode("MSSQL$SQLEXPRESS")     # $ and spaces are unit names too
        self._evaluate()
        self.assertEqual(self._restart_tasks().count(), 1)
        task = self._restart_tasks().get()
        self.assertEqual(task.params["steps"][0]["params"],
                         {"service_name": "MSSQL$SQLEXPRESS"})
        self.assertEqual(task.step_label, "auto-restart: MSSQL$SQLEXPRESS")

    def test_the_limit_line_comes_off_when_a_new_window_restarts(self):
        self._open_past_grace()
        self._evaluate()                      # restart 1
        self._tick(minutes=20)
        self._evaluate()                      # restart 2
        self._tick(minutes=20)
        self._evaluate()                      # restart 3
        self._tick(minutes=1)
        self._evaluate()
        alert = Alert.objects.get(host=self.host, rule__isnull=True)
        self.assertEqual(alert.message, LIMIT_MESSAGE)
        self._tick(minutes=19)                # the hour is up
        self._evaluate()
        self.assertEqual(self._tasks().count(), 4)
        from apps.alerts.tasks import _service_alert_message
        alert.refresh_from_db()
        self.assertEqual(alert.message, _service_alert_message(self.req, self.host))

    def test_the_restart_calls_the_audit_seam(self):
        seen: list = []
        with patch.dict(sys.modules, _fake_business(seen)):
            self._open_past_grace()
            self._evaluate()
        self.assertEqual(self._tasks().count(), 1)
        self.assertEqual(len(seen), 1)
        action, kwargs = seen[0]
        self.assertEqual(action, "service.auto_restart")
        self.assertEqual(kwargs["target"], f"nginx@{self.host.hostname}")
        self.assertEqual(kwargs["requirement_id"], str(self.req.id))
        self.assertEqual(kwargs["host_id"], str(self.host.id))
        self.assertEqual(kwargs["task_id"], str(self._tasks().get().id))
        self.assertEqual(kwargs["attempt"], 1)

    # -- who never gets one ----------------------------------------------------
    def test_a_monitor_mode_host_never_gets_a_restart_task(self):
        Host.objects.filter(pk=self.host.pk).update(mode=Host.Mode.MONITOR)
        self._open_past_grace()
        self._evaluate()
        self.assertEqual(self._tasks().count(), 0)
        # Watching still works; only acting is off-limits.
        self.assertTrue(Alert.objects.filter(
            host=self.host, state=Alert.State.FIRING).exists())

    def test_no_task_when_auto_restart_is_off(self):
        ServiceRequirement.objects.update(auto_restart=False)
        self._open_past_grace()
        self._evaluate()
        self.assertEqual(self._tasks().count(), 0)
        self.assertTrue(Alert.objects.filter(host=self.host).exists())
        self.assertEqual(self._state().restart_count, 0)

    def test_a_host_without_the_feature_gets_nothing(self):
        plain = _host("old-1", tags=["web"], agent_features=["task_run"])
        _down(plain, "nginx", 0, at=self.clock)
        ServiceWatchState.objects.create(
            requirement=self.req, host=plain,
            down_since=self.clock - timedelta(seconds=61))
        self._evaluate()
        self.assertEqual(self._tasks(host=plain).count(), 0)
        self.assertFalse(Alert.objects.filter(host=plain).exists())

    # -- the audit trail ---------------------------------------------------------
    @requires_business
    def test_every_restart_is_audited(self):
        self._open_past_grace()
        self._evaluate()
        self._tick(minutes=20)
        self._evaluate()
        from apps_business.audits.models import AuditEvent
        events = list(AuditEvent.objects.filter(action="service.auto_restart"))
        self.assertEqual(sorted(e.detail["attempt"] for e in events), [1, 2])
        self.assertEqual(
            sorted(e.detail["task_id"] for e in events),
            sorted(str(t) for t in self._tasks().values_list("id", flat=True)))
        for event in events:
            self.assertEqual(event.detail["requirement_id"], str(self.req.id))
            self.assertEqual(event.detail["host_id"], str(self.host.id))
            self.assertIsNone(event.user_id)      # a system action says so


class AutoRestartApiTests(TestCase):
    def setUp(self):
        self.admin = _admin()
        self.client = APIClient()
        self.client.force_authenticate(self.admin)

    def test_auto_restart_defaults_to_off(self):
        resp = self.client.post("/api/v1/services/",
                                {"name": "nginx", "target_tags": ["web"]},
                                content_type="application/json")
        self.assertEqual(resp.status_code, 201, resp.content)
        self.assertFalse(resp.json()["auto_restart"])

    def test_an_admin_turns_auto_restart_on_and_off(self):
        resp = self.client.post("/api/v1/services/",
                                {"name": "nginx", "target_tags": ["web"],
                                 "auto_restart": True},
                                content_type="application/json")
        self.assertEqual(resp.status_code, 201, resp.content)
        row = resp.json()
        self.assertTrue(row["auto_restart"])
        resp = self.client.put(f"/api/v1/services/{row['id']}/",
                               {"auto_restart": False}, content_type="application/json")
        self.assertEqual(resp.status_code, 200, resp.content)
        self.assertFalse(resp.json()["auto_restart"])
