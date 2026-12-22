"""Backup jobs that report in (#102)."""

from datetime import timedelta
from unittest.mock import patch

from django.contrib.auth import get_user_model
from django.core.cache import cache
from django.test import TestCase, override_settings
from django.utils.timezone import now
from rest_framework.test import APIClient

from apps.accounts.models import Role, UserProfile
from apps.alerts.models import Alert, MaintenanceWindow
from apps.alerts.tasks import evaluate_backup_jobs
from apps.hosts.models import Host

from . import reports
from .models import BackupJob

JOBS = "/api/v1/backups/jobs/"


class _Base(TestCase):
    def setUp(self):
        cache.clear()
        self.addCleanup(cache.clear)
        self.host = Host.objects.create(hostname="nas-1", agent_token="a" * 64, status=Host.Status.ONLINE)
        self.token, token_hash = reports.new_token()
        self.job = BackupJob.objects.create(name="nightly", host=self.host, token_hash=token_hash)
        notices = patch("apps.alerts.tasks.dispatch_alert_notification")
        self.notices = notices.start()
        self.addCleanup(notices.stop)

    def report(self, status="success", token=None, job=None, **body):
        return APIClient().post(f"/api/v1/backups/{job or self.job.pk}/report", {"status": status, **body},
                                format="json", HTTP_AUTHORIZATION=f"Bearer {token or self.token}")

    def past(self, **fields):
        BackupJob.objects.filter(pk=self.job.pk).update(**{k: now() - v for k, v in fields.items()})


class ReportTests(_Base):
    def test_a_success_is_stored(self):
        self.assertEqual(self.report(message="42 files").json(), {"stored": True})
        self.job.refresh_from_db()
        self.assertEqual((self.job.last_status, self.job.last_message, self.job.state), ("success", "42 files", "ok"))
        self.assertIsNotNone(self.job.last_success_at)

    def test_wrong_token_and_unknown_job_look_the_same(self):
        other, other_hash = reports.new_token()
        BackupJob.objects.create(name="other", host=self.host, token_hash=other_hash)
        answers = [self.report(token=other), self.report(token="x"), self.report(token=self.job.token_hash),
                   self.report(job="00000000-0000-0000-0000-000000000000"),
                   APIClient().post(f"/api/v1/backups/{self.job.pk}/report", {"status": "success"}, format="json")]
        self.assertEqual({(a.status_code, a.content) for a in answers},
                         {(401, b'{"detail":"Unknown job or wrong token."}')})
        self.job.refresh_from_db()
        self.assertIsNone(self.job.last_report_at)

    def test_a_job_without_a_hash_accepts_nothing(self):
        BackupJob.objects.update(token_hash="")
        self.assertEqual(APIClient().post(f"/api/v1/backups/{self.job.pk}/report", {"status": "success"},
                                          format="json").status_code, 401)

    def test_a_form_post_works_too(self):
        answer = APIClient().post(f"/api/v1/backups/{self.job.pk}/report", "status=failure",
                                  content_type="application/x-www-form-urlencoded",
                                  HTTP_AUTHORIZATION=f"Bearer {self.token}")
        self.assertEqual(answer.status_code, 200)

    def test_a_long_or_odd_message_never_loses_a_failure(self):
        self.assertEqual(self.report("failure", message="a\x00\n\u202eb " + "x" * 9000).status_code, 200)
        self.job.refresh_from_db()
        self.assertTrue(self.job.last_message.startswith("a b xxx"))
        self.assertLessEqual(len(self.job.last_message), 500)
        for odd in ({"a": 1}, None, 7):
            self.assertEqual(self.report("failure", message=odd).status_code, 200)

    def test_an_unknown_status_is_refused(self):
        self.assertEqual(self.report("warning").status_code, 400)

    def test_an_older_run_does_not_replace_a_newer_one(self):
        self.report("failure")
        old = (now() - timedelta(hours=2)).isoformat()
        self.assertEqual(self.report(finished_at=old).json(), {"stored": False})
        self.job.refresh_from_db()
        self.assertEqual(self.job.last_status, "failure")

    def test_the_same_old_run_reported_again_does_not_count_as_new(self):
        self.past(waiting_since=timedelta(days=9))
        old = (now() - timedelta(days=5)).isoformat()
        for _ in range(2):
            self.assertEqual(self.report(finished_at=old).json(), {"stored": True})
        self.job.refresh_from_db()
        self.assertEqual(self.job.state, "late")

    def test_a_time_in_the_future_counts_as_now(self):
        self.report(finished_at=(now() + timedelta(days=900)).isoformat())
        self.job.refresh_from_db()
        self.assertLessEqual(self.job.last_success_at, now())

    def test_too_many_reports_are_turned_away(self):
        with patch("apps.backups.views._ReportThrottle.rate", "2/hour"):
            self.assertEqual([self.report().status_code for _ in range(3)], [200, 200, 429])

    def test_a_report_is_judged_at_once(self):
        with patch("apps.alerts.tasks.evaluate_backup_jobs.delay") as judge, \
                self.captureOnCommitCallbacks(execute=True):
            self.report("failure")
        judge.assert_called_once_with()


class AlertTests(_Base):
    def alerts(self):
        evaluate_backup_jobs()
        return [(a.severity, a.message) for a in Alert.objects.exclude(state=Alert.State.RESOLVED)]

    def test_a_failure_alerts_once_and_a_success_closes_it(self):
        self.report("failure", message="disk full")
        self.assertEqual(self.alerts(), [("critical", "Backup nightly failed on nas-1: disk full")])
        self.assertEqual(len(self.alerts()), 1)
        self.assertEqual(self.notices.call_count, 1)
        self.report()
        self.assertEqual(self.alerts(), [])
        self.assertEqual(self.notices.call_args.kwargs, {"event": "resolved"})

    def test_late_only_after_the_extra_time(self):
        self.report()
        self.past(last_success_at=timedelta(minutes=1499), waiting_since=timedelta(days=9))
        self.assertEqual(self.alerts(), [])
        self.past(last_success_at=timedelta(minutes=1501))
        self.assertIn("is late on nas-1: last succeeded", self.alerts()[0][1])

    def test_a_job_that_never_succeeded_is_late_too(self):
        self.assertEqual(self.alerts(), [])
        self.past(waiting_since=timedelta(minutes=1501))
        self.assertIn("never succeeded", self.alerts()[0][1])

    def test_a_host_that_is_down_is_not_late_but_can_have_failed(self):
        self.past(waiting_since=timedelta(days=9))
        Host.objects.update(status=Host.Status.OFFLINE)
        self.assertEqual(self.alerts(), [])
        self.report("failure")
        self.assertEqual(len(self.alerts()), 1)

    def test_maintenance_waits(self):
        window = MaintenanceWindow.objects.create(name="w", kind="once", starts_at=now() - timedelta(hours=1),
                                                  ends_at=now() + timedelta(hours=1))
        self.report("failure")
        self.assertEqual(self.alerts(), [])
        window.delete()
        Host.objects.update(maintenance_until=now() + timedelta(hours=1))
        self.assertEqual(self.alerts(), [])
        Host.objects.update(maintenance_until=None)
        self.assertEqual(len(self.alerts()), 1)

    def test_a_host_that_is_not_approved_raises_nothing(self):
        self.report("failure")
        Host.objects.update(status=Host.Status.PENDING)
        self.assertEqual(self.alerts(), [])

    def test_an_open_alert_stays_through_maintenance(self):
        self.report("failure")
        self.alerts()
        Host.objects.update(maintenance_until=now() + timedelta(hours=1))
        self.assertEqual(len(self.alerts()), 1)

    def test_turning_off_or_deleting_closes_the_alert(self):
        for end in (lambda: BackupJob.objects.update(enabled=False), lambda: BackupJob.objects.all().delete()):
            BackupJob.objects.update(enabled=True)
            self.report("failure")
            self.assertEqual(len(self.alerts()), 1)
            end()
            self.assertEqual(self.alerts(), [])


class JobTests(_Base):
    def client_as(self, role=Role.ADMIN):
        user = get_user_model().objects.create_user(f"u-{role}", password="pw")
        UserProfile.objects.update_or_create(user=user, defaults={"role": role})
        client = APIClient()
        client.force_authenticate(user)
        return client

    def body(self, **more):
        return {"name": "weekly", "host": str(self.host.pk), "kind": "borg", "expected_interval_minutes": 10080, **more}

    @override_settings(VIGIL_PUBLIC_URL="https://vigil.example/")
    def test_the_token_is_shown_once_and_kept_as_a_hash(self):
        client = self.client_as()
        made = client.post(JOBS, self.body(), format="json")
        self.assertEqual((made.status_code, made["Cache-Control"]), (201, "no-store"))
        token, job = made.json()["token"], BackupJob.objects.get(name="weekly")
        self.assertEqual(made.json()["report_url"], f"https://vigil.example/api/v1/backups/{job.pk}/report")
        self.assertNotIn(token, str(BackupJob.objects.filter(pk=job.pk).values()))
        listed = client.get(JOBS).content.decode()
        self.assertNotIn(token, listed)
        self.assertNotIn(job.token_hash, listed)
        self.assertEqual(self.report(token=token, job=job.pk).status_code, 200)

    def test_a_new_token_ends_the_old_one(self):
        fresh = self.client_as().post(f"{JOBS}{self.job.pk}/rotate/").json()["token"]
        self.assertEqual(self.report().status_code, 401)
        self.assertEqual(self.report(token=fresh).status_code, 200)

    def test_only_admins(self):
        for role in (Role.OPERATOR, Role.VIEWER):
            client, one = self.client_as(role), f"{JOBS}{self.job.pk}/"
            answers = [client.get(JOBS), client.post(JOBS, self.body(), format="json"),
                       client.patch(one, {"name": "x"}, format="json"), client.delete(one), client.post(f"{one}rotate/")]
            self.assertEqual({a.status_code for a in answers}, {403}, role)

    def test_an_admin_elsewhere_changes_nothing_here(self):
        client, one = self.client_as(), f"{JOBS}{self.job.pk}/"
        with patch("apps.accounts.permissions.is_admin_of", return_value=False):
            answers = [client.post(JOBS, self.body(), format="json"), client.patch(one, {"name": "x"}, format="json"),
                       client.post(f"{one}rotate/"), client.delete(one)]
        self.assertEqual({a.status_code for a in answers}, {403})
        with patch("apps.backups.views.is_admin_of", return_value=False):
            self.assertEqual(client.get(JOBS).json(), [])
        self.assertEqual(BackupJob.objects.get().token_hash, self.job.token_hash)

    def test_limits(self):
        client = self.client_as()
        for bad in ({"expected_interval_minutes": 4}, {"expected_interval_minutes": 43201}, {"grace_minutes": -1},
                    {"kind": "x"}, {"name": ""}, {"host": "00000000-0000-0000-0000-000000000000"}):
            self.assertEqual(client.post(JOBS, self.body(**bad), format="json").status_code, 400, bad)

    def test_a_job_stays_on_its_host_and_reports_cannot_be_written(self):
        other = Host.objects.create(hostname="b", agent_token="b" * 64, status=Host.Status.ONLINE)
        client, one = self.client_as(), f"{JOBS}{self.job.pk}/"
        self.assertEqual(client.patch(one, {"host": str(other.pk)}, format="json").status_code, 400)
        client.patch(one, {"last_status": "success", "token_hash": "x"}, format="json")
        self.assertEqual(BackupJob.objects.values_list("last_status", "token_hash").get(), ("", self.job.token_hash))

    def test_turned_on_again_it_gets_its_full_time(self):
        self.past(waiting_since=timedelta(days=9))
        client, one = self.client_as(), f"{JOBS}{self.job.pk}/"
        self.assertEqual(client.patch(one, {"enabled": True}, format="json").json()["state"], "late")
        client.patch(one, {"enabled": False}, format="json")
        self.assertEqual(client.patch(one, {"enabled": True}, format="json").json()["state"], "waiting")
