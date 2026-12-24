"""Scheduled AI log reviews (logs.6): when they run, which lines they read, when
they raise an alert and what it says, and who may touch them. The model is faked
at ``apps.logs.ai.provider_for``, as in test_ai."""
import json
from datetime import datetime, timedelta, timezone
from unittest import mock

from django.contrib.auth import get_user_model
from django.test import TestCase, override_settings
from django.utils.timezone import now
from rest_framework.test import APIClient

from apps.accounts.models import Role, UserProfile
from apps.aisuggest.models import AiProvider
from apps.aisuggest.providers import ProviderError
from apps.alerts.models import Alert
from apps.hosts.models import Host
from apps.logs import ai, reviews, tasks
from apps.logs.models import LogAnalysis, LogEntry, LogReview
from vigil import hooks
from vigil.testsupport import requires_business

URL = "/api/v1/logs/reviews/"


def finding(title="Disk full", severity="error", *lines):
    return {"title": title, "severity": severity, "explanation": "why", "evidence": list(lines)}


class Model:
    """A model that answers with the findings it is given, each citing the first
    line it was shown unless it names its own."""

    def __init__(self, *findings, error=None):
        self.findings, self.error, self.prompts = findings or (finding(),), error, []

    def complete(self, system, user):
        self.prompts.append(user)
        if self.error:
            raise self.error
        return "```json\n" + json.dumps({"summary": f"part {len(self.prompts)}", "findings": [
            {**f, "evidence": f["evidence"] or ["L1"]} for f in self.findings]}) + "\n```"


class ReviewCase(TestCase):
    def setUp(self):
        self.provider = AiProvider.objects.create(
            name="local", base_url="http://ai.example/v1", model="m")
        self.host = self.make_host("web-1")
        self.at = now()

    def make_host(self, name):
        return Host.objects.create(hostname=name, agent_token=f"tok-{name}",
                                   status=Host.Status.ONLINE)

    def line(self, message="no space left", arrived=timedelta(minutes=-5), **over):
        entry = LogEntry.objects.create(**{
            "host": self.host, "source": "journald", "stream": "app", "severity": 3,
            "message": message, "ts": self.at, **over})
        LogEntry.objects.filter(pk=entry.pk).update(received_at=self.at + arrived)
        return entry

    def review(self, **over):
        return LogReview.objects.create(**{"name": "nightly", "provider": self.provider, **over})

    def run_it(self, review, model=None, at=None):
        self.model = model or Model()
        with mock.patch("apps.logs.ai.provider_for", return_value=self.model):
            run = reviews.run_review(review.pk, at or self.at)
        review.refresh_from_db()
        return run


class ScheduleTests(ReviewCase):
    def test_the_next_time_is_in_the_servers_zone(self):
        review = LogReview(cron_minute="30", cron_hour="2")
        base = datetime(2026, 12, 17, 5, 0, tzinfo=timezone.utc)
        self.assertEqual(review.next_after(base), datetime(2026, 12, 18, 2, 30, tzinfo=timezone.utc))
        with override_settings(VIGIL_TIMEZONE="America/New_York"), \
                mock.patch.dict("os.environ", {"VIGIL_TIMEZONE": "America/New_York"}):
            self.assertEqual(review.next_after(base),
                             datetime(2026, 12, 17, 7, 30, tzinfo=timezone.utc))

    def test_each_due_review_is_claimed_once(self):
        due = self.review(next_run_at=self.at - timedelta(minutes=1))
        self.review(next_run_at=self.at + timedelta(hours=1))
        self.review(next_run_at=self.at - timedelta(minutes=1), enabled=False)
        self.review()
        self.assertEqual(reviews.claim_due(self.at), [due.pk])
        self.assertEqual(reviews.claim_due(self.at), [])
        due.refresh_from_db()
        self.assertGreater(due.next_run_at, self.at)

    def test_the_beat_hands_due_reviews_to_a_worker(self):
        due = self.review(next_run_at=self.at - timedelta(minutes=1))
        with mock.patch.object(tasks.run_log_review, "delay") as delay:
            tasks.run_due_log_reviews()
        delay.assert_called_once_with(str(due.pk))

    def test_a_review_never_runs_beside_itself(self):
        self.line()
        review = self.review(running_since=self.at - timedelta(minutes=5))
        self.assertIsNone(self.run_it(review))
        self.assertEqual(self.model.prompts, [])
        # A worker that died must not block it for good.
        LogReview.objects.update(running_since=self.at - timedelta(hours=3))
        self.assertIsNotNone(self.run_it(review))
        self.assertIsNone(review.running_since)


class LinesReadTests(ReviewCase):
    def test_a_line_that_comes_in_late_is_still_read_and_none_is_read_twice(self):
        review = self.review()
        self.line("early-line")
        self.run_it(review)
        self.line("late", arrived=timedelta(minutes=5), ts=self.at - timedelta(hours=3))
        self.line("from a fast clock", arrived=timedelta(minutes=6), ts=self.at + timedelta(days=1))
        self.run_it(review, at=self.at + timedelta(minutes=10))
        self.assertIn("late", self.model.prompts[0])
        self.assertIn("from a fast clock", self.model.prompts[0])
        self.assertNotIn("early-line", self.model.prompts[0])
        self.assertIsNone(self.run_it(review, at=self.at + timedelta(minutes=20)))

    def test_a_line_still_settling_waits_for_the_next_run(self):
        review = self.review()
        self.line("just now", arrived=timedelta(seconds=-5))
        self.assertIsNone(self.run_it(review))
        self.run_it(review, at=self.at + timedelta(minutes=5))
        self.assertIn("just now", self.model.prompts[0])

    def test_a_first_run_reads_a_day_not_the_whole_store(self):
        self.line("stale-line", arrived=timedelta(days=-2))
        self.line("new")
        run = self.run_it(self.review())
        self.assertNotIn("stale-line", self.model.prompts[0])
        self.assertEqual((run.result["lines_read"], run.result["skipped_lines"]), (1, 0))

    def test_the_newest_lines_win_and_the_rest_are_counted(self):
        for n in range(5):
            self.line(f"line-{n}", ts=self.at - timedelta(minutes=10 - n))
        run = self.run_it(self.review(max_lines=2))
        self.assertNotIn("line-2", self.model.prompts[0])
        self.assertEqual((run.result["lines_read"], run.result["skipped_lines"]), (2, 3))

    def test_more_than_one_prompt_holds_is_read_in_parts(self):
        ids = [str(self.line(f"line-{n} " + "x" * 80, ts=self.at - timedelta(minutes=10 - n)).pk)
               for n in range(6)]
        with mock.patch.object(ai, "MAX_CHARS", 300):
            run = self.run_it(self.review())
        self.assertEqual(len(self.model.prompts), 3)
        for n in range(6):
            self.assertEqual(sum(f"line-{n} " in p for p in self.model.prompts), 1)
        self.assertEqual((run.result["lines_read"], run.result["skipped_lines"]), (6, 0))
        self.assertEqual(run.result["analysis"]["summary"], "part 3\n\npart 2\n\npart 1")
        (one,) = run.result["analysis"]["findings"]
        self.assertEqual(set(one["evidence"]), {ids[0], ids[2], ids[4]})
        self.assertEqual(set(run.result["lines"]), set(one["evidence"]))

    def test_parts_stop_at_a_limit_and_say_what_was_left(self):
        for n in range(6):
            self.line("x" * 200, ts=self.at - timedelta(minutes=10 - n))
        with mock.patch.object(ai, "MAX_CHARS", 100), mock.patch.object(reviews, "MAX_PARTS", 2):
            run = self.run_it(self.review())
        self.assertEqual(len(self.model.prompts), 1)
        self.assertEqual((run.result["lines_read"], run.result["skipped_lines"]), (1, 5))

    def test_a_host_that_floods_its_log_does_not_crowd_out_another(self):
        quiet = self.make_host("quiet-1")
        self.line("the one that matters", host=quiet, ts=self.at - timedelta(hours=1),
                  arrived=timedelta(hours=-1))
        for n in range(30):
            self.line(f"noise-{n}", ts=self.at + timedelta(days=1))
        run = self.run_it(self.review(max_lines=5))
        self.assertIn("the one that matters", self.model.prompts[0])
        self.assertEqual((run.result["lines_read"], run.result["skipped_lines"]), (5, 26))

    def test_huge_lines_do_not_crowd_out_another_host_either(self):
        quiet = self.make_host("quiet-1")
        self.line("the one that matters", host=quiet, ts=self.at - timedelta(hours=1))
        for _n in range(160):   # just over half a prompt each, once indented
            self.line("a\n" * 5200, ts=self.at + timedelta(days=1))
        run = self.run_it(self.review())
        self.assertTrue(any("the one that matters" in p for p in self.model.prompts))
        self.assertLessEqual(len(self.model.prompts), reviews.MAX_PARTS)
        self.assertEqual(run.result["lines_read"] + run.result["skipped_lines"], 161)

    def test_the_scope_and_focus_are_used_and_vigils_own_log_never_is(self):
        other = self.make_host("db-1")
        self.line("mine")
        self.line("other host", host=other)
        LogEntry.objects.create(source="vigil", message="audit secret", ts=self.at)
        LogEntry.objects.update(received_at=self.at - timedelta(minutes=5))
        self.run_it(self.review(scope={"host": [str(self.host.pk)]}, focus="look for oom"))
        self.assertIn("mine", self.model.prompts[0])
        self.assertIn("look for oom", self.model.prompts[0])
        self.assertNotIn("other host", self.model.prompts[0])
        self.run_it(self.review())
        self.assertIn("other host", self.model.prompts[0])
        self.assertNotIn("audit secret", self.model.prompts[0])

    def test_old_runs_make_way(self):
        review = self.review()
        with mock.patch.object(reviews, "KEEP_RUNS", 2):
            for n in range(4):
                self.line(arrived=timedelta(minutes=n * 10 - 5))
                last = self.run_it(review, at=self.at + timedelta(minutes=n * 10))
        self.assertEqual(LogAnalysis.objects.count(), 2)
        self.assertTrue(LogAnalysis.objects.filter(pk=last.pk).exists())


class AlertTests(ReviewCase):
    def test_only_a_finding_at_the_bar_raises_an_alert(self):
        for bar, severity, raised in (("low", "info", 1), ("medium", "info", 0),
                                      ("medium", "warning", 1), ("high", "warning", 0),
                                      ("high", "error", 1), ("critical", "error", 0),
                                      ("critical", "critical", 1)):
            with self.subTest(bar=bar, severity=severity):
                Alert.objects.all().delete()
                self.line()
                run = self.run_it(self.review(min_finding_severity=bar),
                                  Model(finding("x", severity)))
                self.assertEqual(Alert.objects.count(), raised)
                self.assertEqual(bool(run.result["alert_id"]), bool(raised))

    def test_one_alert_a_run_about_the_worst_finding(self):
        db = self.make_host("db-1")
        a, b = self.line(), self.line(host=db)
        with mock.patch.object(reviews, "dispatch_alert_notification") as sent, \
                mock.patch.object(hooks, "emit") as emit:
            review = self.review()
            self.run_it(review, Model(finding("Slow", "warning", str(a.pk)),
                                      finding("Disk\n full", "critical", str(b.pk))))
        alert = Alert.objects.get()
        self.assertEqual((alert.host, alert.severity), (db, "critical"))
        self.assertIn("Disk full (and 1 more)", alert.message)
        sent.assert_called_once_with(alert, "firing")
        emit.assert_called_once_with("log_review_finding", alert=alert, review=review)

    def again(self, review, hours, *findings):
        self.line(arrived=timedelta(hours=hours, minutes=-5))
        at = self.at + timedelta(hours=hours)
        with mock.patch.object(reviews, "dispatch_alert_notification") as sent:
            run = self.run_it(review, Model(*findings), at=at)
        LogAnalysis.objects.filter(pk=run.pk).update(created_at=at)
        return sent.call_count

    def test_the_same_finding_pages_once_a_day(self):
        review = self.review()
        self.assertEqual(self.again(review, 0, finding()), 1)
        self.assertEqual(self.again(review, 2, finding("DISK  full")), 0)
        self.assertEqual(self.again(review, 3, finding(), finding("New", "warning")), 1)
        self.assertEqual(self.again(review, 4, finding("New", "warning"), finding()), 0)
        self.assertEqual(Alert.objects.count(), 2)
        self.assertIn("New", Alert.objects.order_by("-fired_at").first().message)
        self.assertEqual(self.again(review, 25, finding()), 1)

    def test_a_finding_that_got_worse_pages_again_and_one_that_eased_does_not(self):
        review = self.review()
        self.assertEqual(self.again(review, 0, finding("x", "warning")), 1)
        self.assertEqual(self.again(review, 1, finding("x", "critical")), 1)
        self.assertEqual(self.again(review, 2, finding("x", "warning")), 0)

    def test_a_repeat_links_to_its_alert_and_leaves_it_alone(self):
        review = self.review()
        self.again(review, 0, finding())
        Alert.objects.update(message="as it was")
        self.again(review, 1, finding())
        alert = Alert.objects.get()
        self.assertEqual(alert.message, "as it was")
        self.assertEqual({run.result["alert_id"] for run in review.runs.all()}, {str(alert.pk)})

    def test_a_resolved_alert_does_not_silence_the_next_one(self):
        review = self.review()
        self.again(review, 0, finding())
        Alert.objects.update(state="resolved")
        self.assertEqual(self.again(review, 2, finding()), 1)

    @requires_business
    def test_the_models_words_stay_out_of_an_alert_when_it_read_several_sites(self):
        from apps_business.sites.models import HostSiteAssignment, Site
        db = self.make_host("db-1")
        for host, name in ((self.host, "east"), (db, "west")):
            HostSiteAssignment.objects.create(
                host=host, site=Site.objects.create(name=name, slug=name))
        a, b = self.line(), self.line(host=db)
        for cited in ([a, b], [a]):   # citing one site's line proves nothing
            Alert.objects.all().delete()
            LogReview.objects.all().delete()
            self.run_it(self.review(), Model(
                finding("db-1 leaks", "error", *(str(e.pk) for e in cited)), finding("leaks too")))
            self.assertNotIn("leaks", Alert.objects.get().message)
        self.run_it(self.review(name="one", scope={"host": [str(self.host.pk)]}),
                    Model(finding("web leaks")))
        self.assertIn("web leaks", Alert.objects.get(message__contains='"one"').message)

    def test_three_failures_in_a_row_raise_one_alert_and_a_good_run_clears_it(self):
        self.line("kept for later")
        review = self.review()
        for n in range(1, 5):
            self.assertIsNone(self.run_it(review, Model(error=ProviderError("http://10.0.0.9 refused"))))
            self.assertEqual((review.consecutive_failures, review.read_to), (n, None))
            self.assertEqual(Alert.objects.count(), 1 if n >= 3 else 0)
        alert = Alert.objects.get()
        self.assertEqual(alert.severity, "info")
        self.assertNotIn("10.0.0.9", alert.message)
        self.assertIn("10.0.0.9", review.last_error)
        self.run_it(review, Model(finding(severity="info")))
        self.assertIn("kept for later", self.model.prompts[0])
        self.assertEqual((review.consecutive_failures, review.last_error), (0, ""))
        alert.refresh_from_db()
        self.assertEqual(alert.state, "resolved")

    def test_a_missing_model_or_a_scope_gone_bad_is_a_failure_too(self):
        self.line()
        AiProvider.objects.update(enabled=False)
        review = self.review()
        self.run_it(review)
        self.assertIn("switched off", review.last_error)
        AiProvider.objects.update(enabled=True)
        LogReview.objects.update(scope={"severity": "loud"})
        self.run_it(review)
        self.assertEqual(review.consecutive_failures, 2)


class ApiTests(ReviewCase):
    def as_(self, role, name="u"):
        user = get_user_model().objects.create_user(name, password="pw")
        UserProfile.objects.create(user=user, role=role)
        client = APIClient()
        client.force_authenticate(user)
        return client

    def body(self, **over):
        return {"name": "nightly", "provider_id": self.provider.pk, "cron_hour": "3", **over}

    def test_only_an_administrator_of_the_whole_install(self):
        review = self.review()
        clients = [(APIClient(), 401), (self.as_(Role.VIEWER, "v"), 403),
                   (self.as_(Role.OPERATOR, "o"), 403)]
        for client, code in clients:
            for method, url in (("get", URL), ("post", URL), ("patch", f"{URL}{review.pk}/"),
                                ("delete", f"{URL}{review.pk}/"), ("post", f"{URL}{review.pk}/run/")):
                self.assertEqual(getattr(client, method)(url).status_code, code, (method, url))

    @requires_business
    def test_a_sites_own_administrator_is_refused(self):
        from apps_business.sites.models import Site, UserSiteRole
        user = get_user_model().objects.create_user("east-admin", password="pw")
        UserSiteRole.objects.create(user=user, role=Role.ADMIN,
                                    site=Site.objects.create(name="east", slug="east"))
        client = APIClient()
        client.force_authenticate(user)
        self.assertEqual(client.get(URL).status_code, 403)

    def test_make_change_and_delete(self):
        admin = self.as_(Role.ADMIN)
        made = admin.post(URL, self.body(scope={"source": "journald", "severity": 4, "q": ""}),
                          format="json")
        self.assertEqual(made.status_code, 201, made.content)
        review = LogReview.objects.get()
        self.assertEqual(review.provider, self.provider)
        self.assertEqual(review.scope, {"source": ["journald"], "severity": "4"})
        self.assertGreater(review.next_run_at, now())
        # Back on after a month off: the next time, not at once.
        LogReview.objects.update(enabled=False, next_run_at=now() - timedelta(days=30))
        changed = admin.patch(f"{URL}{review.pk}/", {"enabled": True}, format="json")
        self.assertEqual(changed.status_code, 200, changed.content)
        self.assertEqual(reviews.claim_due(), [])
        self.assertEqual(admin.delete(f"{URL}{review.pk}/").status_code, 204)

    def test_what_is_refused(self):
        admin = self.as_(Role.ADMIN)
        for bad in ({"name": ""}, {"cron_minute": "99"}, {"cron_minute": "x"}, {"cron_hour": ""},
                    {"cron_dom": "30", "cron_month": "2"}, {"provider_id": 999},
                    {"provider_id": None}, {"max_lines": 0}, {"max_lines": 10001},
                    {"focus": "x" * 1001}, {"min_finding_severity": "dire"}, {"scope": []},
                    {"scope": {"since": "2026-01-01"}}, {"scope": {"severity": "9"}},
                    {"scope": {"source": ["vigil"]}}, {"scope": {"host": ["nope"]}}):
            with self.subTest(bad=bad):
                self.assertEqual(admin.post(URL, self.body(**bad), format="json").status_code, 400)
        self.assertEqual(LogReview.objects.count(), 0)

    def test_the_list_carries_the_runs_and_the_models(self):
        self.line()
        review = self.review()
        run = self.run_it(review)
        data = self.as_(Role.ADMIN).get(URL).json()
        self.assertEqual([p["id"] for p in data["providers"]], [self.provider.pk])
        self.assertEqual(data["reviews"][0]["provider_name"], "local")
        self.assertIs(data["reviews"][0]["running"], False)
        self.assertEqual((data["runs"][0]["id"], data["runs"][0]["review_name"]),
                         (str(run.pk), "nightly"))
        self.assertEqual(data["runs"][0]["result"]["analysis"]["summary"], "part 1")

    def test_a_run_is_nobodys_own_analysis(self):
        self.line()
        self.run_it(self.review())
        self.assertEqual(self.as_(Role.ADMIN).get("/api/v1/logs/analyses/").json()["analyses"], [])

    def test_run_now_goes_to_a_worker(self):
        admin, review = self.as_(Role.ADMIN), self.review()
        url = f"{URL}{review.pk}/run/"
        with mock.patch.object(tasks.run_log_review, "delay") as delay:
            self.assertEqual(admin.post(url).status_code, 202)
            LogReview.objects.update(running_since=now())
            self.assertEqual(admin.post(url).status_code, 409)
        delay.assert_called_once_with(str(review.pk))


class EventTests(TestCase):
    def test_automations_can_react(self):
        from apps.automations.apps import EVENTS
        from apps.automations.views import EVENT_LABELS
        self.assertIn("log_review_finding", hooks.KNOWN_EVENTS)
        self.assertIn("log_review_finding", EVENTS)
        self.assertEqual(set(EVENTS), set(EVENT_LABELS))
