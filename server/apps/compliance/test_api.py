"""The compliance API, and the ingest hook that feeds it.

Reads are scoped per host; "Scan now" is authorized as a task deploy and asks
for a TOTP code like one; and a `cis_scan` task result becomes stored rows via
the same agent-result path every other agent-local report uses — where a failure
must be attached to the task, never allowed to escape into the endpoint.
"""
import json
import secrets
from datetime import timedelta
from unittest.mock import patch

from django.contrib.auth import get_user_model
from django.test import TestCase
from django.utils.timezone import now as utcnow
from rest_framework.response import Response

from apps.accounts.models import Role, UserProfile
from apps.compliance.models import ComplianceScan
from apps.hosts.models import Host
from apps.tasks.models import Task

USER = get_user_model()

SCAN_BODY = json.dumps({
    "kind": "cis_scan",
    "profile": "xccdf_org.ssgproject.content_profile_cis_level1_server",
    "benchmark_id": "RHEL-9",
    "datastream": "ssg-rhel9-ds.xml",
    "counts": {},
    "truncated": False,
    "assessed": 3,
    "omitted": 0,
    "rules": [
        {"rule_id": "xccdf_rule_root_login", "title": "SSH root login is disabled",
         "severity": "high", "result": "fail"},
        {"rule_id": "xccdf_rule_crypto_policy", "title": "A system-wide crypto policy is set",
         "severity": "medium", "result": "pass"},
        {"rule_id": "xccdf_rule_updates", "title": "Updates are installed",
         "severity": "low", "result": "notchecked"},
    ],
})


def _host(name="api-01", **over):
    return Host.objects.create(
        hostname=name, os=over.pop("os", "Linux 6.9.0"), agent_token=f"tok-{name}",
        status=Host.Status.ONLINE, mode=Host.Mode.MANAGED,
        agent_features=list(over.pop("features", ["cis_linux"])),
        agent_allowlist=list(over.pop("allowlist", ["cis_scan"])), **over)


def _admin(username="boss"):
    user = USER.objects.create_user(username=username, password="pw")
    UserProfile.objects.create(user=user, role=Role.ADMIN)
    return user


class ScanNowEndpointTests(TestCase):
    def setUp(self):
        self.user = _admin()
        self.client.force_login(self.user)
        self.host = _host()

    def _post(self, host=None, totp=True):
        body = {"totp": "123456"} if totp else {}
        with patch("apps.accounts.totp.require_totp_confirmation",
                   return_value=None if totp else "TOTP code required"):
            return self.client.post(
                f"/api/v1/compliance/hosts/{(host or self.host).id}/scan/",
                body, content_type="application/json")

    def test_scan_now_dispatches_a_cis_scan_task(self):
        resp = self._post()
        self.assertEqual(resp.status_code, 201, resp.content)
        task = Task.objects.get(pk=resp.json()["task_id"])
        self.assertEqual(task.action, "cis_scan")
        self.assertEqual(task.host_id, self.host.pk)
        self.assertEqual(task.requested_by_id, self.user.pk)

    def test_a_scan_needs_confirmation_like_a_deploy(self):
        resp = self._post(totp=False)
        self.assertEqual(resp.status_code, 401)
        self.assertFalse(Task.objects.filter(action="cis_scan").exists())

    def test_an_unscannable_host_answers_with_the_reason_rather_than_a_dead_task(self):
        old = _host("old-01", features=[])
        resp = self._post(old)
        self.assertEqual(resp.status_code, 400)
        self.assertIn("cis_linux", resp.json()["error"])

    def test_an_operator_may_scan_a_host_they_may_run_tasks_on(self):
        operator = USER.objects.create_user("op", password="pw")
        UserProfile.objects.create(user=operator, role=Role.OPERATOR)
        self.client.force_login(operator)
        with patch("apps.accounts.totp.require_totp_confirmation", return_value=None):
            resp = self.client.post(f"/api/v1/compliance/hosts/{self.host.id}/scan/",
                                    {"totp": "123456"}, content_type="application/json")
        self.assertEqual(resp.status_code, 201, resp.content)

    def test_a_viewer_may_not_start_a_scan(self):
        viewer = USER.objects.create_user("watcher", password="pw")
        UserProfile.objects.create(user=viewer, role=Role.VIEWER)
        self.client.force_login(viewer)
        resp = self._post()
        self.assertIn(resp.status_code, (403, 404))
        self.assertFalse(Task.objects.filter(action="cis_scan").exists())

    def test_a_host_in_another_site_is_not_there(self):
        # Patched where the view reaches it: ``host_or_404`` narrows by site
        # through ``visible_host``, and overriding only the outer helper would let
        # a superuser's own scope find the real row again. None-for-both is exactly
        # what a West-only operator's lookup returns for an East host — existence
        # in another site is not something a scoped caller may learn.
        with patch("apps.compliance.views.scoping.host_or_404",
                   return_value=(None, Response({"error": "Not found"}, status=404))):
            resp = self._post()
        self.assertEqual(resp.status_code, 404)
        self.assertFalse(Task.objects.filter(action="cis_scan").exists())


class ScanManyTests(TestCase):
    def setUp(self):
        self.client.force_login(_admin())
        self.one, self.two = _host("one"), _host("two")
        self.old = _host("old", features=[])

    def _post(self, hosts, confirmed=True):
        with patch("apps.accounts.totp.require_totp_confirmation",
                   return_value=None if confirmed else "TOTP code required"):
            return self.client.post("/api/v1/compliance/scan/", {"hosts": hosts, "totp": "123456"},
                                    content_type="application/json")

    def test_one_code_starts_them_all_and_names_the_ones_that_cannot(self):
        body = self._post([str(self.one.pk), str(self.two.pk), str(self.old.pk)]).json()
        self.assertEqual((body["started"], [s["hostname"] for s in body["skipped"]]), (2, ["old"]))
        self.assertEqual(Task.objects.filter(action="cis_scan").count(), 2)

    def test_nothing_starts_without_a_code_or_with_a_host_that_is_not_there(self):
        self.assertEqual(self._post([str(self.one.pk)], confirmed=False).status_code, 401)
        self.assertEqual(self._post([str(self.one.pk), "11111111-1111-1111-1111-111111111111"]).status_code, 404)
        for wrong in ([], ["x"], "x", [str(self.one.pk)] * 1001):
            self.assertEqual(self._post(wrong).status_code, 400)
        self.assertFalse(Task.objects.filter(action="cis_scan").exists())


class ReadEndpointTests(TestCase):
    def setUp(self):
        from apps.compliance.ingest import ingest_report

        self.client.force_login(_admin("reader"))
        self.host = _host("read-01", tags=["prod"])
        self.scan = ingest_report(self.host, SCAN_BODY)

    def test_the_scan_list_is_readable_and_filterable_by_host(self):
        resp = self.client.get("/api/v1/compliance/")
        self.assertEqual(resp.status_code, 200)
        self.assertEqual(len(resp.json()["scans"]), 1)
        other = _host("read-02")
        resp = self.client.get(f"/api/v1/compliance/?host={other.id}")
        self.assertEqual(resp.json()["scans"], [])

    def test_a_malformed_host_id_is_refused_rather_than_crashing_the_orm(self):
        resp = self.client.get("/api/v1/compliance/?host=not-a-uuid")
        self.assertEqual(resp.status_code, 400)

    def test_the_fleet_view_reports_the_average_and_every_host(self):
        resp = self.client.get("/api/v1/compliance/fleet/")
        body = resp.json()
        self.assertEqual(resp.status_code, 200)
        self.assertEqual(body["scanned_hosts"], 1)
        self.assertEqual(body["average_score"], 0.5)  # 1 pass / (1 pass + 1 fail)
        self.assertEqual([h["hostname"] for h in body["hosts"]], ["read-01"])

    def test_an_unscanned_host_lowers_nothing_and_says_why(self):
        _host("never-scanned", features=[])
        body = self.client.get("/api/v1/compliance/fleet/").json()
        self.assertEqual(body["average_score"], 0.5)  # not dragged to 0 by absence
        self.assertEqual(body["host_count"], 2)

    def test_the_host_detail_lists_failed_rules_worst_severity_first(self):
        from apps.compliance.ingest import ingest_report

        extra = json.loads(SCAN_BODY)
        # "aaa" sorts first alphabetically but is only low severity: the list is
        # ordered by a rank, not by the id, or `low` would come before `high`.
        extra["rules"][0] = {"rule_id": "aaa_low", "title": "Something minor",
                             "severity": "low", "result": "fail"}
        extra["rules"].append({"rule_id": "zzz_high", "title": "Root login allowed",
                               "severity": "high", "result": "fail"})
        ingest_report(self.host, json.dumps(extra))
        body = self.client.get(f"/api/v1/compliance/hosts/{self.host.id}/").json()
        self.assertEqual([r["rule_id"] for r in body["rules"]], ["zzz_high", "aaa_low"])
        self.assertNotIn("notchecked", [r["result"] for r in body["rules"]])

    def test_every_rule_that_was_applied_can_be_read(self):
        host = f"/api/v1/compliance/hosts/{self.host.id}/"
        applied = self.client.get(host + "?all=1").json()["rules"]
        self.assertEqual({r["rule_id"] for r in applied}, {r["rule_id"] for r in json.loads(SCAN_BODY)["rules"]})
        self.assertGreater(len(applied), len(self.client.get(host).json()["rules"]))
        rows = {r["rule_id"]: r for r in self.client.get("/api/v1/compliance/rules/?all=1").json()["rules"]}
        self.assertEqual(set(rows), {r["rule_id"] for r in applied})
        for rule in applied:
            row = rows[rule["rule_id"]]
            place = {"pass": "passed", "fail": "failed"}.get(rule["result"], "unchecked")
            self.assertEqual({name: row[name] for name in ("passed", "failed", "unchecked", "excepted")},
                             {"passed": 0, "failed": 0, "unchecked": 0, "excepted": 0, place: 1})
            url = f"/api/v1/compliance/rules/hosts/?rule={rule['rule_id']}"
            [found] = self.client.get(url + "&all=1").json()["hosts"]
            self.assertEqual((found["hostname"], found["result"]), ("read-01", rule["result"]))
            self.assertEqual(len(self.client.get(url).json()["hosts"]), int(rule["result"] == "fail"))

    def test_the_host_detail_carries_the_refusal_and_the_features(self):
        old = _host("stale-01", features=[])
        body = self.client.get(f"/api/v1/compliance/hosts/{old.id}/").json()
        self.assertIn("cis_linux", body["refusal"])
        self.assertEqual(body["features"], [])
        self.assertIsNone(body["scan"])

    def test_the_profiles_are_readable(self):
        resp = self.client.get("/api/v1/compliance/profiles/")
        self.assertEqual(resp.status_code, 200)
        self.assertEqual({p["os"] for p in resp.json()["profiles"]},
                         {"linux", "windows", "macos"})


class IngestHookTests(TestCase):
    """A completed `cis_scan` task stores rows through the agent-result endpoint."""

    def setUp(self):
        self.host = _host("agent-01")

    def _report(self, state="completed", output=SCAN_BODY, action="cis_scan"):
        task = Task.objects.create(
            host=self.host, action=action, params={}, nonce=secrets.token_hex(32),
            state=Task.State.DISPATCHED)
        return self.client.post(
            "/api/v1/tasks/result/",
            data=json.dumps({"task_id": str(task.id), "state": state, "output": output}),
            content_type="application/json",
            HTTP_AUTHORIZATION=f"Bearer {self.host.raw_agent_token}")

    def test_a_completed_scan_is_stored_and_the_task_says_so(self):
        resp = self._report()
        self.assertEqual(resp.status_code, 200, resp.content)
        scan = ComplianceScan.objects.get(host=self.host)
        self.assertEqual(scan.results.count(), 3)
        self.assertEqual(scan.score, 0.5)
        # The outcome rides on the task's own output: a run detail that says
        # nothing looks exactly like a scan that found nothing.
        self.assertIn("[COMPLIANCE] stored 3 rules, score 50.0%",
                      Task.objects.get(action="cis_scan").result_output)

    def test_an_unparseable_report_is_recorded_on_the_task_not_raised(self):
        resp = self._report(output="oscap crashed")
        # The endpoint still accepts the result — a bad payload must not 500 the
        # path every agent uses to report every task.
        self.assertEqual(resp.status_code, 200)
        note = Task.objects.filter(action="cis_scan").first().result_output
        self.assertIn("[COMPLIANCE INGEST FAILED]", note)
        self.assertEqual(ComplianceScan.objects.count(), 0)

    def test_a_multistep_task_is_detected_from_its_steps(self):
        body = f"[OK] preflight: ready\n[OK] bench: {SCAN_BODY}"
        task = Task.objects.create(
            host=self.host, action="_script", nonce=secrets.token_hex(32),
            state=Task.State.DISPATCHED,
            params={"steps": [{"id": "bench", "action": "cis_scan", "params": {}}]})
        resp = self.client.post(
            "/api/v1/tasks/result/",
            data=json.dumps({"task_id": str(task.id), "state": "completed", "output": body}),
            content_type="application/json",
            HTTP_AUTHORIZATION=f"Bearer {self.host.raw_agent_token}")
        self.assertEqual(resp.status_code, 200)
        self.assertEqual(ComplianceScan.objects.get().results.count(), 3)

    def test_another_action_with_json_output_stores_nothing(self):
        self._report(action="run_trivy_scan", output=SCAN_BODY)
        self.assertEqual(ComplianceScan.objects.count(), 0)


class ScoreRecomputationTests(TestCase):
    def test_a_later_exception_does_not_rewrite_the_earlier_scan(self):
        from apps.compliance.ingest import ingest_report

        host = _host("hist-01")
        first = ingest_report(host, SCAN_BODY)
        self.assertEqual(first.score, 0.5)
        # An exception granted after the fact changes the *next* scan's headline;
        # a stored compliance score someone can edit backwards is not evidence.
        from apps.compliance.models import ComplianceException

        exc = ComplianceException(rule_id="xccdf_rule_root_login", host=host,
                                  reason="documented", expires_at=utcnow() + timedelta(days=30))
        exc.save()
        first.refresh_from_db()
        self.assertEqual(first.score, 0.5)
        second = ingest_report(host, SCAN_BODY)
        self.assertEqual(second.score, 1.0)
