"""upd.1: windowed container auto-update — window matching, parallelism,
alert resolution and the rollback alert."""

from datetime import datetime, timedelta, timezone

from django.contrib.auth import get_user_model
from django.test import TestCase
from rest_framework.test import APIClient

from apps.accounts.models import Role, UserProfile
from apps.alerts.models import Alert, AlertRule
from apps.alerts.tasks import _get_or_create_docker_rule
from apps.hosts.models import DockerContainer, Host
from apps.tasks.models import Task

from .container_updates import in_window, record_update_result, sweep
from .models import ContainerUpdatePolicy, ContainerUpdateRun

UTC = timezone.utc

OLD = "nginx@sha256:" + "a" * 64
NEW = "nginx@sha256:" + "b" * 64


def _dt(**kw) -> datetime:
    base = {"year": 2026, "month": 12, "day": 15, "hour": 3, "minute": 30, "tzinfo": UTC}
    base.update(kw)
    return datetime(**base)


class WindowTests(TestCase):
    def _policy(self, **kw):
        defaults = {"name": "p", "cron_minute": "0", "cron_hour": "2",
                    "cron_dow": "*", "window_hours": 4}
        defaults.update(kw)
        return ContainerUpdatePolicy.objects.create(**defaults)

    def test_inside_the_window(self):
        p = self._policy()
        self.assertTrue(in_window(p, _dt(hour=2, minute=5)))
        self.assertTrue(in_window(p, _dt(hour=5, minute=59)))
        self.assertFalse(in_window(p, _dt(hour=6, minute=30)))
        self.assertFalse(in_window(p, _dt(hour=1, minute=59)))

    def test_day_of_week_is_cron_numbered(self):
        # 2026-12-15 is a Tuesday: cron dow 2 matches, 3 does not.
        p = self._policy(cron_dow="2")
        self.assertTrue(in_window(p, _dt(hour=2, minute=30)))
        q = self._policy(name="q", cron_dow="3")
        self.assertFalse(in_window(q, _dt(hour=2, minute=30)))

    def test_step_cron_field(self):
        p = self._policy(cron_minute="0", cron_hour="*/6", window_hours=2)
        self.assertTrue(in_window(p, _dt(hour=13, minute=30)))   # opened at 12:00
        self.assertFalse(in_window(p, _dt(hour=3, minute=30)))   # last opened 00:00, closed 02:00

    def test_window_is_read_in_the_install_time_zone(self):
        from django.test import override_settings

        p = self._policy(cron_hour="2", window_hours=1)
        with override_settings(VIGIL_TIMEZONE="America/New_York"):
            # 07:30 UTC is 02:30 in New York in December.
            self.assertTrue(in_window(p, _dt(hour=7, minute=30)))
            self.assertFalse(in_window(p, _dt(hour=2, minute=30)))

    def test_list_cron_field(self):
        p = self._policy(cron_hour="2,18", cron_minute="0", window_hours=1)
        self.assertTrue(in_window(p, _dt(hour=18, minute=30)))
        self.assertFalse(in_window(p, _dt(hour=10, minute=30)))


class AutoUpdateFixture(TestCase):
    def setUp(self):
        self.host = Host.objects.create(
            hostname="docky", agent_token="docktok", status=Host.Status.ONLINE,
            agent_features=["container_update"])
        self.other = Host.objects.create(
            hostname="old-agent", agent_token="oldtok", status=Host.Status.ONLINE,
            agent_features=["signed_v2"])
        self.rule = _get_or_create_docker_rule()

    def container(self, host, name, **kw):
        return DockerContainer.objects.create(
            host=host, container_id=name[:12].ljust(12, "0"), name=name,
            image="nginx:latest", state="running", **kw)

    def outdated(self, host, name):
        return Alert.objects.create(
            host=host, rule=self.rule, state=Alert.State.FIRING,
            severity=AlertRule.Severity.WARNING,
            message=f"Docker: Container '{name}' is running an outdated image (nginx:latest)",
            metric_value=1.0, fix_context={"container_name": name, "image": "nginx:latest"})

    def policy(self, **kw):
        defaults = {"name": "nightly", "mode": "auto", "cron_minute": "0",
                    "cron_hour": "2", "cron_dow": "*", "window_hours": 4}
        defaults.update(kw)
        return ContainerUpdatePolicy.objects.create(**defaults)

    def run_task(self, run, state, result, output="log lines"):
        run.task.result_output = output
        run.task.result_data = {"steps": [{"id": "update", "status": "ok", "result": result}]}
        run.task.state = state
        run.task.save()


class SweepTests(AutoUpdateFixture):
    AT = _dt(hour=3, minute=30)  # window opened 02:00, 4h long

    def test_dispatches_only_inside_the_window(self):
        p = self.policy()
        self.container(self.host, "web")
        self.outdated(self.host, "web")
        self.assertEqual(sweep(_dt(hour=9, minute=30)), [])
        self.assertEqual(ContainerUpdateRun.objects.count(), 0)
        created = sweep(self.AT)
        self.assertEqual(len(created), 1)
        self.assertEqual(created[0].state, ContainerUpdateRun.State.RUNNING)

    def test_dispatch_is_a_signed_container_update_task(self):
        p = self.policy()
        self.container(self.host, "web")
        self.outdated(self.host, "web")
        run = sweep(self.AT)[0]
        task = run.task
        self.assertEqual(task.host_id, self.host.pk)
        self.assertEqual(task.action, "_script")
        step = task.params["steps"][0]
        self.assertEqual(step["action"], "container_update")
        self.assertEqual(step["params"], {"container_name": "web", "health_wait_seconds": 120})
        self.assertTrue(task.nonce)
        self.assertEqual(task.state, Task.State.PENDING)

    def test_outside_window_no_run_even_if_it_repeats(self):
        self.policy()
        self.container(self.host, "web")
        self.outdated(self.host, "web")
        self.assertEqual(sweep(_dt(hour=23, minute=0)), [])

    def test_max_parallel_respected(self):
        p = self.policy(max_parallel=1)
        for name in ("web-a", "web-b"):
            self.container(self.host, name)
            self.outdated(self.host, name)
        sweep(self.AT)
        states = list(ContainerUpdateRun.objects.order_by("container")
                      .values_list("state", flat=True))
        self.assertEqual(states, [ContainerUpdateRun.State.RUNNING,
                                  ContainerUpdateRun.State.QUEUED])

    def test_notify_mode_never_dispatches(self):
        self.policy(mode="notify")
        self.container(self.host, "web")
        self.outdated(self.host, "web")
        self.assertEqual(sweep(self.AT), [])

    def test_exclude_patterns(self):
        self.policy(exclude_patterns=["sidecar-*"])
        self.container(self.host, "sidecar-logs")
        self.outdated(self.host, "sidecar-logs")
        self.assertEqual(sweep(self.AT), [])

    def test_agent_without_the_feature_is_skipped(self):
        self.policy()  # a target-less policy spans every host
        self.container(self.other, "legacy")
        self.outdated(self.other, "legacy")
        created = sweep(self.AT)
        self.assertEqual(created, [])
        # ...and the UI can say why: a host that could be a target but whose
        # agent lacks the feature reports needs_agent on its container.
        from .container_updates import needs_new_agent
        self.assertTrue(needs_new_agent(self.other))

    def test_tag_target(self):
        p = self.policy(tag="prod")
        self.host.tags = ["prod", "docker"]
        self.host.save()
        self.container(self.host, "web")
        self.outdated(self.host, "web")
        self.container(self.other, "staging-thing")
        self.outdated(self.other, "staging-thing")
        created = sweep(self.AT)
        self.assertEqual([r.container for r in created], ["web"])
        self.assertTrue(p.enabled)

    def test_tag_target_matches_whole_tags_only(self):
        self.policy(tag="web")
        self.host.tags = ["webserver"]
        self.host.save()
        self.container(self.host, "api")
        self.outdated(self.host, "api")
        self.assertEqual(sweep(self.AT), [])

    def test_container_pattern_target_on_one_host(self):
        self.policy(host=self.host, container_pattern="web-*")
        self.container(self.host, "web-1")
        self.outdated(self.host, "web-1")
        self.container(self.host, "db-1")
        self.outdated(self.host, "db-1")
        created = sweep(self.AT)
        self.assertEqual([r.container for r in created], ["web-1"])

    def test_no_active_run_twice_for_the_same_container(self):
        self.policy(max_parallel=5)
        self.container(self.host, "web")
        self.outdated(self.host, "web")
        first = sweep(self.AT)
        self.assertEqual(len(first), 1)
        self.assertEqual(sweep(self.AT), [])  # already running; nothing new

    def test_closed_alert_is_not_a_candidate(self):
        self.policy(max_parallel=5)
        self.container(self.host, "web")
        alert = self.outdated(self.host, "web")
        alert.state = Alert.State.RESOLVED
        alert.save()
        self.assertEqual(sweep(self.AT), [])

    def test_stale_running_run_frees_its_slot(self):
        self.policy(max_parallel=1)
        for name in ("web-a", "web-b"):
            self.container(self.host, name)
            self.outdated(self.host, name)
        sweep(self.AT)
        running = ContainerUpdateRun.objects.get(state=ContainerUpdateRun.State.RUNNING)
        running.task.state = Task.State.EXPIRED
        running.task.save()
        ContainerUpdatePolicy.objects.filter(name="nightly").update(
            max_parallel=2)  # a slot must open once the dead task is closed
        created = sweep(self.AT)
        self.assertEqual(len(created), 1)
        running.refresh_from_db()
        self.assertEqual(running.state, ContainerUpdateRun.State.FAILED)


class ResultHookTests(AutoUpdateFixture):
    def setUp(self):
        super().setUp()
        self.policy = self.policy(max_parallel=1)
        self.container(self.host, "web-a")
        self.outdated(self.host, "web-a")
        self.container(self.host, "web-b")
        self.outdated(self.host, "web-b")
        sweep(_dt(hour=3, minute=30))
        self.running = ContainerUpdateRun.objects.get(state=ContainerUpdateRun.State.RUNNING)
        self.queued = ContainerUpdateRun.objects.get(state=ContainerUpdateRun.State.QUEUED)

    def test_success_resolves_the_outdated_alert(self):
        self.run_task(self.running, Task.State.COMPLETED,
                      {"updated": True, "healthy": True, "rolled_back": False,
                       "via": "recreate", "old_image_digest": OLD, "new_image_digest": NEW})
        record_update_result(self.running.task, at=_dt(hour=3, minute=45))
        self.running.refresh_from_db()
        self.queued.refresh_from_db()
        self.assertEqual(self.running.state, ContainerUpdateRun.State.SUCCEEDED)
        self.assertEqual(self.running.new_image_digest, NEW)
        self.assertIsNotNone(self.running.finished_at)
        alert = Alert.objects.get(message__contains="'web-a'")
        self.assertEqual(alert.state, Alert.State.RESOLVED)
        # the freed slot dispatches the next queued run
        self.assertEqual(self.queued.state, ContainerUpdateRun.State.RUNNING)

    def test_already_current_run_succeeds_and_resolves(self):
        self.run_task(self.running, Task.State.COMPLETED,
                      {"updated": False, "healthy": True, "rolled_back": False,
                       "via": "pull", "old_image_digest": "", "new_image_digest": ""})
        record_update_result(self.running.task, at=_dt(hour=3, minute=45))
        self.running.refresh_from_db()
        self.assertEqual(self.running.state, ContainerUpdateRun.State.SUCCEEDED)
        alert = Alert.objects.get(message__contains="'web-a'")
        self.assertEqual(alert.state, Alert.State.RESOLVED)

    def test_rollback_raises_the_rollback_alert_with_the_log(self):
        log = "waiting up to 120s...\nhealth: never became healthy\nrolling back"
        self.run_task(self.running, Task.State.COMPLETED,
                      {"updated": False, "healthy": False, "rolled_back": True,
                       "via": "recreate", "rollback_image": OLD,
                       "old_image_digest": OLD, "new_image_digest": NEW},
                      output=log)
        record_update_result(self.running.task, at=_dt(hour=3, minute=45))
        self.running.refresh_from_db()
        self.assertEqual(self.running.state, ContainerUpdateRun.State.ROLLED_BACK)
        self.assertIn("rolling back", self.running.log)
        rb = Alert.objects.get(message__contains="rolled back")
        self.assertNotEqual(rb.rule, self.rule)
        self.assertEqual(rb.state, Alert.State.FIRING)
        self.assertIn("health: never became healthy", rb.message)
        self.assertEqual(rb.fix_context["container_name"], "web-a")
        self.assertEqual(rb.fix_context["rollback_image"], OLD)
        # the outdated alert still stands — the container is on the old image
        stale = Alert.objects.get(message__contains="'web-a' is running an outdated")
        self.assertEqual(stale.state, Alert.State.FIRING)

    def test_failed_task_marks_failed_then_frees_the_slot(self):
        self.running.task.state = Task.State.FAILED
        self.running.task.result_output = "pull denied"
        self.running.task.save()
        record_update_result(self.running.task, at=_dt(hour=3, minute=45))
        self.running.refresh_from_db()
        self.queued.refresh_from_db()
        self.assertEqual(self.running.state, ContainerUpdateRun.State.FAILED)
        self.assertIn("pull denied", self.running.log)
        self.assertEqual(self.queued.state, ContainerUpdateRun.State.RUNNING)

    def test_unrelated_task_is_ignored(self):
        task = Task.objects.create(host=self.host, action="run_shell",
                                   params={"command": "true"}, nonce="x" * 64)
        record_update_result(task)  # must not raise


class PolicyApiTests(AutoUpdateFixture):
    def setUp(self):
        super().setUp()
        user = get_user_model().objects.create_user("boss", password="x")
        UserProfile.objects.create(user=user, role=Role.ADMIN)
        self.api = APIClient()
        self.api.force_authenticate(user)
        self.viewer = get_user_model().objects.create_user("watcher", password="x")
        UserProfile.objects.create(user=self.viewer, role=Role.VIEWER)

    def test_admin_creates_lists_updates_deletes(self):
        body = {"name": "nights", "mode": "auto", "host": str(self.host.pk),
                "container_pattern": "web*", "cron_hour": "2", "window_hours": 4,
                "max_parallel": 2, "exclude_patterns": ["srv-*"]}
        res = self.api.post("/api/v1/stacks/update-policies/", body, format="json")
        self.assertEqual(res.status_code, 201, res.data)
        pid = res.data["id"]
        res = self.api.get("/api/v1/stacks/update-policies/")
        self.assertEqual([p["id"] for p in res.data["policies"]], [pid])
        self.assertEqual(res.data["policies"][0]["exclude_patterns"], ["srv-*"])
        res = self.api.patch(f"/api/v1/stacks/update-policies/{pid}/",
                             {"mode": "notify"}, format="json")
        self.assertEqual(res.status_code, 200)
        self.assertEqual(ContainerUpdatePolicy.objects.get(pk=pid).mode, "notify")
        res = self.api.delete(f"/api/v1/stacks/update-policies/{pid}/")
        self.assertEqual(res.status_code, 204)
        self.assertEqual(ContainerUpdatePolicy.objects.count(), 0)

    def test_viewer_cannot_mutate(self):
        self.api.force_authenticate(self.viewer)
        res = self.api.post("/api/v1/stacks/update-policies/",
                            {"name": "sneaky", "tag": "prod"}, format="json")
        self.assertEqual(res.status_code, 403)
        res = self.api.get("/api/v1/stacks/update-policies/")
        self.assertEqual(res.status_code, 200)

    def test_a_site_admin_cannot_write_policies(self):
        """Policies reach every site's hosts, so only an install admin may
        create, change or delete one."""
        from unittest import mock

        with mock.patch("vigil.scoping.is_instance_admin", return_value=False):
            res = self.api.post("/api/v1/stacks/update-policies/",
                                {"name": "other-site", "tag": "prod"}, format="json")
        self.assertEqual(res.status_code, 403)
        self.assertEqual(ContainerUpdatePolicy.objects.count(), 0)

    def test_target_must_be_given(self):
        res = self.api.post("/api/v1/stacks/update-policies/", {"name": "orphan"},
                            format="json")
        self.assertEqual(res.status_code, 400)

    def test_history_endpoint(self):
        ContainerUpdateRun.objects.create(
            policy=self.policy(), host=self.host, container="web",
            old_image_digest=OLD, state=ContainerUpdateRun.State.SUCCEEDED)
        res = self.api.get(f"/api/v1/stacks/update-runs/?host={self.host.pk}")
        self.assertEqual(res.status_code, 200)
        self.assertEqual(res.data["runs"][0]["container"], "web")
        self.assertEqual(res.data["runs"][0]["old_image_digest"], OLD)
