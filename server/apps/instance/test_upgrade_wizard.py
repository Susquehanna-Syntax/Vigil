"""The mig.3 surface: the wizard page, the agent upgrade waves and the banner.

The wave runner is exercised through its own functions — ``start_wave`` and
``advance_runs`` take a clock, so batch timing, the 30-minute host timeout and
the pause threshold are tested at their real edges instead of waited for.
Celery is not involved: the beat task is one call into the same function. The
page, the wave API and the banner dismissal go through HTTP.

Everything the runner dispatches is the existing ``update_agent`` task built
exactly the way ``host_update_agent`` builds it; the agent upgrade protocol is
not touched here, so what is asserted about tasks is which hosts get one and
that nothing else was sent to them.
"""

from __future__ import annotations

from datetime import timedelta
from unittest import mock

from django.contrib.auth import get_user_model
from django.core.cache import cache
from django.test import Client, TestCase
from django.utils import timezone
from rest_framework.test import APIClient

from apps.accounts.models import Role, UserProfile
from apps.hosts.models import Host
from apps.instance import upgrade, wizard
from apps.instance.models import AgentUpgradeItem, AgentUpgradeRun
from apps.tasks.models import Task

PAGE_URL = "/settings/upgrade/"
RUNS_URL = "/api/v1/instance/upgrade/runs/"
DISMISS_URL = "/api/v1/instance/upgrade/banner/dismiss/"

SHA_MAP = {"linux-x86_64": "a" * 64}


def _admin(username="wiz-admin"):
    user = get_user_model().objects.create_user(username, password="pw")
    UserProfile.objects.create(user=user, role=Role.ADMIN)
    return user


def _viewer(username="wiz-viewer"):
    user = get_user_model().objects.create_user(username, password="pw")
    UserProfile.objects.create(user=user, role=Role.VIEWER)
    return user


def _host(name: str, *, agent_version: str = "2026.12.0", tags=None,
          mode: str = Host.Mode.MANAGED) -> Host:
    return Host.objects.create(
        hostname=name, agent_token=f"tok-{name}",
        status=Host.Status.ONLINE, mode=mode,
        agent_version=agent_version, tags=list(tags or []),
        last_checkin=timezone.now() - timedelta(hours=1))


def _check_item(check_id: str, area: str, status: str, **kw) -> upgrade.Check:
    return upgrade.Check(id=check_id, area=area, title="A check",
                         status=status, detail="d", **kw)


def _check_in(host: Host, *, new_version: str = "2027.1.0") -> None:
    """What a self-updated agent leaves behind: a newer version, a fresh
    check-in timestamp."""
    host.agent_version = new_version
    host.last_checkin = timezone.now()
    host.save(update_fields=["agent_version", "last_checkin"])


class GuideLinkTests(TestCase):
    def test_every_guide_vigil_links_to_is_in_the_repository(self):
        import re
        from pathlib import Path

        from django.conf import settings

        server = Path(settings.BASE_DIR)
        docs = server.parent / "docs"
        if not docs.is_dir():
            self.skipTest("the image carries no docs folder")
        linked = set()
        for folder, pattern in (("templates", "*.html"), ("static/js", "*.js")):
            for page in (server / folder).rglob(pattern):
                linked.update(re.findall(r"Vigil/blob/main/docs/([\w./-]+\.md)",
                                         page.read_text(encoding="utf-8")))
        self.assertIn("upgrading-to-2027.1.md", linked)
        self.assertEqual([name for name in sorted(linked) if not (docs / name).is_file()], [])


class WizardPageTests(TestCase):
    """``/settings/upgrade/`` exists as a real URL and is admin only."""

    def setUp(self):
        self.client = Client()

    def test_anonymous_is_sent_to_sign_in(self):
        response = self.client.get(PAGE_URL)
        self.assertEqual(response.status_code, 302)
        self.assertTrue(response["Location"].startswith("/login/"))

    def test_a_viewer_is_refused_the_page(self):
        self.client.force_login(_viewer())
        self.assertEqual(self.client.get(PAGE_URL).status_code, 403)

    def test_an_admin_gets_the_wizard_stepper(self):
        self.client.force_login(_admin())
        response = self.client.get(PAGE_URL)
        self.assertEqual(response.status_code, 200)
        body = response.content.decode()
        # The dashboard opens straight onto the wizard pane of Settings.
        self.assertIn('data-open-pane="upgrade"', body)
        self.assertIn('data-pane="upgrade"', body)
        # The four steps of the stepper are there before any JS runs.
        for step in ("server", "containers", "agents", "done"):
            self.assertIn(f'data-step="{step}"', body)


class WaveRunnerTests(TestCase):
    """start_wave + advance_runs: batches, waits, check-ins, failure edges."""

    def setUp(self):
        self.admin = _admin("wave-admin")
        self.sha = mock.patch.object(wizard, "_binary_sha256_map",
                                     return_value=dict(SHA_MAP))
        self.sha.start()
        self.addCleanup(self.sha.stop)

    def _start(self, hosts, **kw):
        kw.setdefault("batch_size", 2)
        kw.setdefault("wait_seconds", 300)
        kw.setdefault("max_failures", 2)
        return wizard.start_wave(user=self.admin, host_ids=[h.pk for h in hosts], **kw)

    def _dispatch_tasks(self):
        return Task.objects.filter(action="update_agent")

    def _fail(self, item: AgentUpgradeItem, output: str = "boom") -> Task:
        task = Task.objects.get(pk=item.task_id)
        task.state = Task.State.FAILED
        task.result_output = output
        task.save(update_fields=["state", "result_output"])
        return task

    def test_items_start_queued_with_a_version_baseline(self):
        h = _host("edge-01")
        run = self._start([h], batch_size=5)
        item = run.items.get(host_id=h.pk)
        self.assertEqual(item.state, AgentUpgradeItem.State.QUEUED)
        self.assertEqual(item.from_version, "2026.12.0")
        self.assertIsNone(item.sent_at)

    def test_canary_tag_hosts_are_queued_first(self):
        plain = [_host(f"plain-{n}") for n in range(3)]
        canary = [_host(f"canary-{n}", tags=["canary"]) for n in range(2)]
        run = self._start([*plain, *canary], canary_tag="canary")
        order = [i.host.hostname for i in run.items.order_by("id")]
        self.assertEqual(order[:2], ["canary-0", "canary-1"])
        self.assertEqual(order[2:], ["plain-0", "plain-1", "plain-2"])

    def test_sends_batch_by_batch_with_a_wait_between(self):
        hosts = [_host(f"host-{n}") for n in range(3)]
        run = self._start(hosts, batch_size=2, wait_seconds=60, max_failures=9)
        t0 = timezone.now()

        wizard.advance_runs(now=t0)
        self.assertEqual(self._dispatch_tasks().count(), 2)
        for item in run.items.filter(state=AgentUpgradeItem.State.SENT):
            self.assertEqual(item.sent_at, t0)

        # Batch one settles at t0+2 s: upgraded on check-in, done_at stamped.
        for item in list(run.items.filter(state=AgentUpgradeItem.State.SENT)):
            item.sent_at = t0
            item.save(update_fields=["sent_at"])
            _check_in(item.host)
        wizard.advance_runs(now=t0 + timedelta(seconds=2))
        for item in run.items.all():
            if item.sent_at is not None:
                self.assertEqual(item.state, AgentUpgradeItem.State.UPGRADED)
                self.assertIsNotNone(item.done_at)
        # The batch is done but the minute is not: nothing new goes out.
        self.assertEqual(self._dispatch_tasks().count(), 2)

        wizard.advance_runs(now=t0 + timedelta(seconds=63))
        self.assertEqual(self._dispatch_tasks().count(), 3)
        last = run.items.order_by("id").last()
        self.assertEqual(last.state, AgentUpgradeItem.State.SENT)

    def test_upgrade_is_marked_on_a_check_in_with_a_newer_version(self):
        h = _host("edge-01")
        run = self._start([h], batch_size=1)
        wizard.advance_runs()
        item = run.items.get()
        self.assertEqual(item.state, AgentUpgradeItem.State.SENT)
        _check_in(h)
        wizard.advance_runs()
        item.refresh_from_db()
        self.assertEqual(item.state, AgentUpgradeItem.State.UPGRADED)
        run.refresh_from_db()
        self.assertEqual(run.state, AgentUpgradeRun.State.DONE)

    def test_a_check_in_on_the_same_version_is_not_an_upgrade(self):
        h = _host("edge-01")
        run = self._start([h], batch_size=1)
        wizard.advance_runs()
        h.last_checkin = timezone.now()
        h.save(update_fields=["last_checkin"])
        wizard.advance_runs()
        item = run.items.get()
        self.assertEqual(item.state, AgentUpgradeItem.State.SENT)
        run.refresh_from_db()
        self.assertEqual(run.state, AgentUpgradeRun.State.RUNNING)

    def test_a_registered_key_counts_as_upgraded_once_66_lands(self):
        h = _host("bearer-01")
        with mock.patch.object(upgrade, "_agent_keys_present", return_value=True):
            run = self._start([h], batch_size=1)
        # Keys exist now and the host has none: the item remembers that.
        item = run.items.get()
        self.assertIs(item.had_key, False)
        wizard.advance_runs()

        # Same version on the next check-in and still no key: still sent.
        _check_in(h, new_version="2026.12.0")
        with mock.patch.object(wizard, "_host_has_registered_key",
                               return_value=False):
            wizard.advance_runs()
        item.refresh_from_db()
        self.assertEqual(item.state, AgentUpgradeItem.State.SENT)

        # With #66, the agent registering its key is the proof the upgrade
        # took, even when the reported version has not moved yet.
        with mock.patch.object(wizard, "_host_has_registered_key",
                               return_value=True):
            wizard.advance_runs()
        item.refresh_from_db()
        self.assertEqual(item.state, AgentUpgradeItem.State.UPGRADED)

    def test_a_dead_task_fails_the_item_with_the_error(self):
        h = _host("edge-01")
        run = self._start([h], batch_size=1, max_failures=9)
        wizard.advance_runs()
        item = run.items.get()
        self._fail(item, "agent binary did not match the signed digest")
        wizard.advance_runs()
        item.refresh_from_db()
        self.assertEqual(item.state, AgentUpgradeItem.State.FAILED)
        self.assertIn("did not match", item.error)
        self.assertIsNotNone(item.done_at)

    def test_pauses_when_failures_exceed_the_maximum(self):
        hosts = [_host(f"edge-{n}") for n in range(3)]
        run = self._start(hosts, batch_size=2, wait_seconds=0, max_failures=1)
        t0 = timezone.now()
        wizard.advance_runs(now=t0)

        first = list(run.items.filter(state=AgentUpgradeItem.State.SENT))
        self._fail(first[0])
        wizard.advance_runs(now=t0 + timedelta(seconds=1))
        # One failure is not "more than 1": still running, batch still open.
        run.refresh_from_db()
        self.assertEqual(run.state, AgentUpgradeRun.State.RUNNING)

        self._fail(first[1])
        wizard.advance_runs(now=t0 + timedelta(seconds=2))
        run.refresh_from_db()
        self.assertEqual(run.state, AgentUpgradeRun.State.PAUSED)
        # Paused means paused: the third host waits, no new tasks.
        self.assertEqual(self._dispatch_tasks().count(), 2)

        wizard.resume_run(run, now=t0 + timedelta(seconds=2))
        wizard.advance_runs(now=t0 + timedelta(seconds=3))
        self.assertEqual(self._dispatch_tasks().count(), 3)

    def test_stops_are_final(self):
        hosts = [_host(f"edge-{n}") for n in range(4)]
        run = self._start(hosts, batch_size=1, wait_seconds=0)
        t0 = timezone.now()
        wizard.advance_runs(now=t0)
        self.assertEqual(self._dispatch_tasks().count(), 1)

        wizard.stop_run(run)
        wizard.advance_runs(now=t0 + timedelta(hours=2))
        self.assertEqual(self._dispatch_tasks().count(), 1)
        with self.assertRaises(ValueError):
            wizard.resume_run(run)

        # A stopped run no longer holds its hosts: a fresh wave may start.
        again = self._start(hosts)
        self.assertNotEqual(again.pk, run.pk)

    def test_a_host_with_no_answer_times_out_after_thirty_minutes(self):
        h = _host("edge-01")
        run = self._start([h], batch_size=1, max_failures=9)
        wizard.advance_runs()
        item = run.items.get()
        item.sent_at = timezone.now() - timedelta(minutes=29)
        item.save(update_fields=["sent_at"])
        wizard.advance_runs()
        item.refresh_from_db()
        self.assertEqual(item.state, AgentUpgradeItem.State.SENT)

        item.sent_at = timezone.now() - timedelta(minutes=31)
        item.save(update_fields=["sent_at"])
        wizard.advance_runs()
        item.refresh_from_db()
        self.assertEqual(item.state, AgentUpgradeItem.State.FAILED)
        self.assertIn("30 minutes", item.error)

    def test_monitor_mode_hosts_fail_without_a_task(self):
        watch = _host("monitored-01", mode=Host.Mode.MONITOR)
        managed = _host("edge-01")
        run = self._start([watch, managed], batch_size=2, max_failures=9)
        wizard.advance_runs()
        watch_item = run.items.get(host_id=watch.pk)
        self.assertEqual(watch_item.state, AgentUpgradeItem.State.FAILED)
        self.assertIn("monitor mode", watch_item.error)
        self.assertFalse(Task.objects.filter(host=watch).exists())
        self.assertEqual(Task.objects.filter(host=managed).count(), 1)

    def test_a_host_already_in_a_live_wave_cannot_start_another(self):
        h = _host("edge-01")
        self._start([h], batch_size=1)
        with self.assertRaises(ValueError):
            self._start([h], batch_size=1)

    def test_a_run_without_binaries_is_refused_at_start(self):
        with mock.patch.object(wizard, "_binary_sha256_map", return_value={}), \
                self.assertRaises(ValueError):
            self._start([_host("edge-01")])

    def test_a_host_not_enrolled_cannot_join_a_wave(self):
        # A pending or rejected host never checks in, so its update could only
        # time out and count toward the wave's failure limit.
        for status in (Host.Status.PENDING, Host.Status.REJECTED):
            h = _host(f"edge-{status}")
            Host.objects.filter(pk=h.pk).update(status=status)
            with self.assertRaises(wizard.WaveRefused):
                self._start([h])
        self.assertFalse(AgentUpgradeRun.objects.exists())

    def test_advance_is_a_no_op_without_running_runs(self):
        self.assertEqual(wizard.advance_runs(), 0)


class BearerOnlyTaskTests(TestCase):
    """#66: a bearer-only agent may receive exactly this task, nothing else."""

    def test_only_the_self_update_task_ever_goes_to_a_bearer_host(self):
        admin = _admin("bearer-admin")
        hosts = [_host(f"bearer-{n}") for n in range(3)]
        with mock.patch.object(wizard, "_binary_sha256_map", return_value=dict(SHA_MAP)), \
                mock.patch.object(upgrade, "_agent_keys_present", return_value=True):
            run = wizard.start_wave(user=admin, host_ids=[h.pk for h in hosts],
                                    batch_size=3, wait_seconds=0, max_failures=9)
            wizard.advance_runs()

        tasks = Task.objects.filter(host__in=hosts)
        self.assertEqual(tasks.count(), 3)
        self.assertEqual({t.action for t in tasks}, {"update_agent"})
        for task in tasks:
            self.assertEqual(task.params["binary_sha256"], SHA_MAP)
        self.assertEqual(run.state, AgentUpgradeRun.State.RUNNING)


class WaveApiTests(TestCase):
    """The wave endpoints: gated, 2FA on start, live progress, controls."""

    def setUp(self):
        self.client = APIClient()
        self.admin = _admin("wave-api-admin")

    def _start_payload(self, hosts, **kw):
        body = {"host_ids": [str(h.pk) for h in hosts], "batch_size": 2,
                "wait_seconds": 300, "max_failures": 2, "canary_tag": ""}
        body.update(kw)
        return body

    def test_every_wave_endpoint_is_admin_only(self):
        self.assertIn(self.client.get(RUNS_URL).status_code, (401, 403))
        self.client.force_authenticate(_viewer("wave-viewer"))
        response = self.client.post(RUNS_URL, {"host_ids": []}, format="json")
        self.assertEqual(response.status_code, 403)

    def test_start_needs_confirmation_and_creates_nothing_without_it(self):
        h = _host("edge-01")
        self.client.force_authenticate(self.admin)
        with mock.patch("apps.accounts.totp.require_totp_confirmation",
                        return_value="code did not match"):
            response = self.client.post(RUNS_URL, self._start_payload([h]),
                                        format="json")
        self.assertEqual(response.status_code, 401)
        self.assertTrue(response.json()["needs_totp"])
        self.assertEqual(AgentUpgradeRun.objects.count(), 0)

    def test_bad_settings_are_refused_before_any_code_is_spent(self):
        self.client.force_authenticate(self.admin)
        h = _host("edge-01")
        with mock.patch("apps.accounts.totp.require_totp_confirmation") as totp:
            for payload in (self._start_payload([]),
                            self._start_payload([h], batch_size=0),
                            self._start_payload([h], wait_seconds=-1),
                            self._start_payload([h], max_failures=-2)):
                response = self.client.post(RUNS_URL, payload, format="json")
                self.assertEqual(response.status_code, 400, payload)
        totp.assert_not_called()

    def test_start_creates_the_run_and_reports_progress(self):
        hosts = [_host(f"edge-{n}") for n in range(3)]
        self.client.force_authenticate(self.admin)
        with mock.patch("apps.accounts.totp.require_totp_confirmation",
                        return_value=None), \
                mock.patch.object(wizard, "_binary_sha256_map",
                                  return_value=dict(SHA_MAP)):
            response = self.client.post(RUNS_URL, self._start_payload(hosts),
                                        format="json")
            self.assertEqual(response.status_code, 201, response.content)
            run_id = response.json()["run_id"]
            self.assertEqual(response.json()["items"], 3)
            wizard.advance_runs()

            detail = self.client.get(f"{RUNS_URL}{run_id}/")
        self.assertEqual(detail.status_code, 200)
        body = detail.json()
        self.assertEqual(body["state"], "running")
        self.assertEqual(len(body["items"]), 3)
        sent = [i for i in body["items"] if i["state"] == "sent"]
        self.assertEqual(len(sent), 2)
        for item in body["items"]:
            self.assertEqual({k for k in item},
                             {"host_id", "name", "state", "error", "sent_at", "done_at"})
        self.assertEqual(body["counts"]["sent"], 2)
        self.assertEqual(body["counts"]["queued"], 1)

    def test_an_unknown_or_unrunnable_start_is_a_4xx_5xx_as_fits(self):
        self.client.force_authenticate(self.admin)
        with mock.patch("apps.accounts.totp.require_totp_confirmation",
                        return_value=None):
            missing_host = self.client.post(RUNS_URL, {
                "host_ids": ["11111111-1111-1111-1111-111111111111"]},
                format="json")
            self.assertEqual(missing_host.status_code, 400)
            with mock.patch.object(wizard, "_binary_sha256_map", return_value={}):
                no_binaries = self.client.post(
                    RUNS_URL, self._start_payload([_host("edge-01")]), format="json")
            self.assertEqual(no_binaries.status_code, 503)

    def test_pause_resume_and_stop_over_http(self):
        h = _host("edge-01")
        self.client.force_authenticate(self.admin)
        with mock.patch("apps.accounts.totp.require_totp_confirmation",
                        return_value=None), \
                mock.patch.object(wizard, "_binary_sha256_map",
                                  return_value=dict(SHA_MAP)):
            run_id = self.client.post(RUNS_URL, self._start_payload([h]),
                                      format="json").json()["run_id"]
            # Nothing queued left to send is fine; state transitions are the test.
            paused = self.client.post(f"{RUNS_URL}{run_id}/pause/")
            self.assertEqual(paused.json()["state"], "paused")
            resumed = self.client.post(f"{RUNS_URL}{run_id}/resume/")
            self.assertEqual(resumed.json()["state"], "running")
            stopped = self.client.post(f"{RUNS_URL}{run_id}/stop/")
            self.assertEqual(stopped.json()["state"], "stopped")
            bad = self.client.post(f"{RUNS_URL}{run_id}/resume/")
            self.assertEqual(bad.status_code, 409)
            missing = self.client.get(f"{RUNS_URL}00000000-0000-0000-0000-000000000000/")
            self.assertEqual(missing.status_code, 404)

    def test_active_run_lets_the_page_reattach_to_a_live_wave(self):
        self.client.force_authenticate(self.admin)
        with mock.patch("apps.accounts.totp.require_totp_confirmation",
                        return_value=None), \
                mock.patch.object(wizard, "_binary_sha256_map",
                                  return_value=dict(SHA_MAP)):
            self.assertIsNone(self.client.get(f"{RUNS_URL}active/").json()["run_id"])
            run_id = self.client.post(
                RUNS_URL, self._start_payload([_host("edge-01")]),
                format="json").json()["run_id"]
            self.assertEqual(self.client.get(f"{RUNS_URL}active/").json()["run_id"],
                             run_id)


class BannerTests(TestCase):
    """The every-page admin banner, its 10-minute cache, and dismissal."""

    def setUp(self):
        cache.clear()
        self.admin = _admin("banner-admin")

    def _checks(self, *statuses: str):
        checks = [_check_item(f"c{n}", "server", status)
                  for n, status in enumerate(statuses)]
        return mock.patch.object(upgrade, "run_checks", return_value=checks)

    def test_a_report_that_needs_attention_shows_the_banner(self):
        with self._checks("ok", "action", "action", "n/a"):
            state = wizard.banner_state(self.admin)
        self.assertIsNotNone(state)
        self.assertEqual(state["count"], 2)
        self.assertEqual(state["url"], PAGE_URL)
        self.assertTrue(state["message"].startswith("2027.1 upgrade: "))
        self.assertIn("2 items need attention", state["message"])

    def test_one_item_is_said_as_one_item(self):
        with self._checks("blocker"):
            state = wizard.banner_state(self.admin)
        self.assertEqual(state["count"], 1)
        self.assertIn("1 item needs attention", state["message"])

    def test_a_clean_report_shows_nothing(self):
        with self._checks("ok", "n/a"):
            self.assertIsNone(wizard.banner_state(self.admin))

    def test_the_result_is_cached_for_ten_minutes(self):
        with self._checks("action") as run_checks:
            wizard.banner_state(self.admin)
            wizard.banner_state(self.admin)
        self.assertEqual(run_checks.call_count, 1)

    def test_dismissal_hides_the_banner_for_seven_days(self):
        with self._checks("action"):
            wizard.dismiss_banner(self.admin)
            self.assertIsNone(wizard.banner_state(self.admin))

            from apps.instance.models import InstanceSetting
            InstanceSetting.objects.filter(
                key=wizard.BANNER_DISMISS_PREFIX + str(self.admin.pk)
            ).update(updated_at=timezone.now() - timedelta(days=7, minutes=1))
            self.assertIsNotNone(wizard.banner_state(self.admin))

    def test_a_blocker_shows_the_banner_even_after_dismissal(self):
        with self._checks("blocker"):
            wizard.dismiss_banner(self.admin)
            state = wizard.banner_state(self.admin)
        self.assertIsNotNone(state)
        self.assertEqual(state["blockers"], 1)

    def test_a_viewer_gets_no_banner(self):
        with self._checks("action"):
            self.assertIsNone(wizard.banner_state(_viewer()))

    def test_a_failing_report_never_breaks_a_page(self):
        with mock.patch.object(upgrade, "run_checks",
                               side_effect=RuntimeError("db down")):
            self.assertIsNone(wizard.banner_state(self.admin))

    def test_the_context_processor_adds_the_banner_to_every_page(self):
        from django.test import RequestFactory

        from vigil.context_processors import upgrade_banner

        request = RequestFactory().get("/")
        request.user = self.admin
        with self._checks("action"):
            state = upgrade_banner(request)["upgrade_banner"]
        self.assertIsNotNone(state)
        self.assertEqual(state["count"], 1)

    def test_the_banner_renders_on_a_real_page_with_its_link(self):
        client = Client()
        client.force_login(self.admin)
        with self._checks("blocker"):
            body = client.get("/").content.decode()
        self.assertIn("upgrade-banner", body)
        self.assertIn(PAGE_URL, body)
        self.assertIn("1 item needs attention", body)
        self.assertIn("2027.1 upgrade:", body)

    def test_the_banner_is_absent_for_a_viewer_on_a_real_page(self):
        client = Client()
        client.force_login(_viewer("banner-viewer"))
        with self._checks("action"):
            body = client.get("/").content.decode()
        self.assertNotIn("upgrade-banner", body)

    def test_dismissal_goes_through_the_api_for_admins_only(self):
        api = APIClient()
        with self._checks("action"):
            api.force_authenticate(_viewer("dismiss-viewer"))
            self.assertEqual(api.post(DISMISS_URL, {}, format="json").status_code, 403)
            api.force_authenticate(self.admin)
            response = api.post(DISMISS_URL, {}, format="json")
            self.assertEqual(response.status_code, 200)
            self.assertTrue(response.json()["ok"])
            self.assertIsNone(wizard.banner_state(self.admin))
