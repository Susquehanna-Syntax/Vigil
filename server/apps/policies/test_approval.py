"""Approve mode: runs propose, people approve (and dispatch) or reject."""
from datetime import datetime, timedelta
from unittest import mock

from django.test import TestCase, override_settings
from django.utils.timezone import now

from apps.tasks.models import Task

from .compile import next_window, policy_tz, window_close
from .models import PolicyChange, UpdatePolicy
from .run import run_policy
from .test_drift import give, make_host
from .test_policy_api import admin_client
from .test_run import _TOTP, make_policy


class ApprovalTests(TestCase):
    def setUp(self):
        self.client, self.user = admin_client()
        self.stale = make_host("a-stale")
        give(self.stale, "curl", "8.4", "8.5")
        fine = make_host("b-fine")
        give(fine, "curl", "8.5", "8.5")
        self.policy = make_policy(approval_mode="approve")

    def test_a_run_queues_instead_of_dispatching(self):
        result = run_policy(self.policy, user=self.user)
        self.assertEqual((result["mode"], result["queued"]), ("approval", 1))
        self.assertFalse(Task.objects.exists())
        change = PolicyChange.objects.get()
        self.assertEqual(change.host, self.stale)
        self.assertEqual(change.changes[0]["action"], "upgrade")

    def test_a_second_run_refreshes_rather_than_duplicates(self):
        run_policy(self.policy, user=self.user)
        run_policy(self.policy, user=self.user)
        self.assertEqual(PolicyChange.objects.filter(state="pending").count(), 1)

    def test_approve_dispatches_to_those_hosts(self):
        run_policy(self.policy, user=self.user)
        change = PolicyChange.objects.get()
        listed = self.client.get("/api/v1/policies/changes/?state=pending").json()["results"]
        self.assertEqual([c["id"] for c in listed], [str(change.id)])
        with mock.patch(_TOTP, return_value=None):
            resp = self.client.post("/api/v1/policies/changes/approve/",
                                    {"ids": [str(change.id)], "totp": "1"}, format="json")
        self.assertEqual(resp.json(), {"approved": 1, "dispatched": 1})
        self.assertEqual(Task.objects.get().host, self.stale)
        change.refresh_from_db()
        self.assertEqual((change.state, change.decided_by), ("dispatched", self.user))
        # Approving again does nothing — the row is no longer pending.
        with mock.patch(_TOTP, return_value=None):
            again = self.client.post("/api/v1/policies/changes/approve/",
                                     {"ids": [str(change.id)], "totp": "1"}, format="json")
        self.assertEqual(again.json()["dispatched"], 0)
        self.assertEqual(Task.objects.count(), 1)

    def test_approve_needs_totp(self):
        run_policy(self.policy, user=self.user)
        change = PolicyChange.objects.get()
        with mock.patch(_TOTP, return_value="bad code"):
            resp = self.client.post("/api/v1/policies/changes/approve/",
                                    {"ids": [str(change.id)]}, format="json")
        self.assertEqual(resp.status_code, 401)
        self.assertFalse(Task.objects.exists())

    def test_reject(self):
        run_policy(self.policy, user=self.user)
        change = PolicyChange.objects.get()
        resp = self.client.post("/api/v1/policies/changes/reject/",
                                {"ids": [str(change.id)]}, format="json")
        self.assertEqual(resp.json(), {"rejected": 1})
        change.refresh_from_db()
        self.assertEqual(change.state, "rejected")
        self.assertFalse(Task.objects.exists())

    def test_bad_ids_are_refused(self):
        for body in ({}, {"ids": []}, {"ids": "x"}, {"ids": ["not-a-uuid"]}):
            with self.subTest(body=body):
                resp = self.client.post("/api/v1/policies/changes/reject/", body,
                                        format="json")
                self.assertEqual(resp.status_code, 400)


@override_settings(VIGIL_TIMEZONE="UTC")
class ApprovalWindowTests(TestCase):
    """An approved change goes out in the policy's maintenance window, not while
    the working day is up (issue #119), and lives long enough to get there."""

    def setUp(self):
        self.client, self.user = admin_client()
        self.policy = make_policy(name="nightly", approval_mode="approve",
                                  cron_hour="2", cron_minute="0", window_hours=4)

    def _approve_one(self):
        """Drift one host, propose the change, approve it. Returns its task."""
        host = make_host("srv-01")
        give(host, "curl", "8.4", "8.5")
        run_policy(self.policy, user=self.user)
        with mock.patch(_TOTP, return_value=None):
            resp = self.client.post("/api/v1/policies/changes/approve/",
                                    {"ids": [str(PolicyChange.objects.get().id)],
                                     "totp": "1"}, format="json")
        self.assertEqual(resp.status_code, 200, resp.content)
        return Task.objects.get()

    def test_approving_outside_the_window_waits_for_the_next_one(self):
        noon = now().replace(hour=12, minute=0, second=0, microsecond=0)
        with mock.patch("apps.policies.compile.now", return_value=noon):
            task = self._approve_one()
        self.assertEqual(task.expires_at, next_window(self.policy, noon)
                         + timedelta(hours=self.policy.window_hours))
        self.assertGreater(task.expires_at, noon + timedelta(hours=12))

    def test_an_approved_task_lives_until_its_window_closes(self):
        # Inside the window the expiry counts from now, so the clock is held still.
        during = now().replace(hour=3, minute=0, second=0, microsecond=0)
        with mock.patch("apps.policies.compile.now", return_value=during):
            task = self._approve_one()
            self.assertEqual(task.expires_at, window_close(self.policy))

    def test_a_policy_without_an_expressible_window_keeps_the_old_expiry(self):
        self.policy.cron_hour = "*/2"
        self.policy.save()
        before = now()
        task = self._approve_one()
        self.assertIsNone(window_close(self.policy))
        # No window to expire with: *started* (now, when there is none) plus the
        # policy's hours — how long an unattended run's tasks live.
        self.assertGreaterEqual(task.expires_at, before + timedelta(hours=4))
        self.assertLess(task.expires_at, now() + timedelta(hours=4))

    def test_a_run_now_still_expires_after_its_hours(self):
        # Beat fires a scheduled policy as its window opens and "run now" means
        # to start immediately: both keep the expiry they have always had. So the
        # approval has to be taken outside tonight's window for the wait to show.
        host = make_host("srv-02")
        give(host, "curl", "8.4", "8.5")
        policy = make_policy(name="direct", cron_hour="2", window_hours=3)
        before = now()
        run_policy(policy, user=self.user)
        task = Task.objects.get()
        self.assertGreaterEqual(task.expires_at, before + timedelta(hours=3))
        self.assertLessEqual(task.expires_at, now() + timedelta(hours=3))


class NextWindowTests(TestCase):
    """The window a policy run's tasks are handed out in, read in the instance's
    timezone — the same one the checkin gate compares against."""

    def setUp(self):
        self.tz = policy_tz()
        self.policy = UpdatePolicy(name="nightly", cron_minute="0", cron_hour="2",
                                   cron_dow="*", window_hours=4)

    def opening(self, month, day, hour, minute=0):
        """The opening of the window a run at that local moment belongs to."""
        moment = datetime(2026, month, day, hour, minute, tzinfo=self.tz)
        return next_window(self.policy, moment).astimezone(self.tz)

    def test_before_an_opening_the_tasks_wait_for_it(self):
        self.assertEqual(self.opening(12, 2, 1, 30),
                         datetime(2026, 12, 2, 2, tzinfo=self.tz))

    def test_inside_a_window_they_belong_to_it(self):
        # Beat fires a policy on its cron and "run now" starts when told: both
        # begin inside the window, where their tasks live it out.
        for hour, minute in ((2, 0), (3, 0), (5, 59)):
            with self.subTest(hour=hour, minute=minute):
                self.assertEqual(self.opening(12, 2, hour, minute),
                                 datetime(2026, 12, 2, 2, tzinfo=self.tz))

    def test_noon_belonged_to_tonight_a_day_ago(self):
        # The issue's case: a change approved at noon for this policy.
        self.assertEqual(self.opening(12, 2, 12),
                         datetime(2026, 12, 3, 2, tzinfo=self.tz))

    def test_a_weekday_policy_waits_for_that_weekday(self):
        self.policy.cron_dow = "1"     # Mondays, in cron's counting
        self.assertEqual(self.opening(12, 2, 12),       # a Wednesday
                         datetime(2026, 12, 7, 2, tzinfo=self.tz))

    def test_the_morning_after_an_evening_window_waits_for_tonight(self):
        # A policy at 22:00 with a four-hour window closes at 01:59 on the gate's
        # clock. Tasks in those early hours would be handed out there — ahead of
        # Beat's own run for tonight, and on a day this policy does not name when
        # its window only opens on certain weekdays — so they wait instead.
        self.policy.cron_hour, self.policy.window_hours = "22", 4
        self.assertEqual(self.opening(12, 3, 1), datetime(2026, 12, 3, 22,
                                                          tzinfo=self.tz))

    def test_an_evening_window_named_for_one_weekday_waits_the_week(self):
        self.policy.cron_hour, self.policy.window_hours = "22", 4
        self.policy.cron_dow = "1"     # Mondays only, in cron's counting
        self.assertEqual(self.opening(12, 3, 1),       # a Thursday at 01:00
                         datetime(2026, 12, 7, 22, tzinfo=self.tz))

    def test_a_cron_no_window_can_say_has_none(self):
        for fields in ({"cron_hour": "*/2"}, {"window_hours": 24},
                       {"cron_dow": "1-3"}):
            with self.subTest(**fields):
                policy = UpdatePolicy(name="x", cron_minute="0", **{"cron_hour": "2",
                                                                    "cron_dow": "*",
                                                                    "window_hours": 4,
                                                                    **fields})
                self.assertIsNone(next_window(policy, now()))
                self.assertIsNone(window_close(policy, now()))
