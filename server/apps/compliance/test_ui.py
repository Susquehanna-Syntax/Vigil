"""The Compliance page and its two exports (cis.2d item 4).

Three shapes of one report — the on-screen page, ``export.csv``,
``report.html`` — so what is pinned here is the part a reviewer cannot check by
eye: that a Viewer may read all of them and grant none, that the CSV carries the
score the scan stored rather than one the export divided for itself, and that
the printable summary groups hosts by site instead of flattening a fleet into a
single number.

The sites tests live beside these rather than inside them: the Business sites
app is present in this checkout but optional in a source one, so
:class:`PrintableSummaryTests` asserts the fallback — one honest heading over
one group — which is all a build without sites can be asked.
"""
import json
import re
from datetime import timedelta

from django.contrib.auth import get_user_model
from django.db import connection
from django.test import TestCase
from django.test.utils import CaptureQueriesContext
from django.utils.timezone import now

from apps.accounts.models import Role, UserProfile
from apps.compliance.export import COLUMNS
from apps.compliance.ingest import ingest_report
from apps.compliance.models import BenchmarkProfile, ComplianceException, host_os
from apps.hosts.models import Host
from apps.instance import config

USER = get_user_model()

REPORT_URLS = ("/api/v1/compliance/export.csv", "/api/v1/compliance/export.json",
               "/api/v1/compliance/exceptions.csv", "/api/v1/compliance/benchmarks.html")


def _host(name="web-01", os="Linux 6.9.0", **over):
    return Host.objects.create(
        hostname=name, os=os, agent_token=f"tok-{name}",
        status=Host.Status.ONLINE, mode=Host.Mode.MANAGED,
        agent_features=list(over.pop("features", ["cis_linux"])), **over)


def _user(username, role=Role.VIEWER):
    user = USER.objects.create_user(username=username, password="pw")
    UserProfile.objects.create(user=user, role=role)
    return user


def _rules(*pairs, benchmark="RHEL-9"):
    """The JSON a ``cis_scan`` task reports, from ``(rule_id, result[, sev])``.

    A string rather than a dict because that is what the agent's task output is
    by the time :func:`apps.compliance.ingest.ingest_report` sees it.
    """
    rules = []
    for entry in pairs:
        rule_id, result = entry[0], entry[1]
        severity = entry[2] if len(entry) > 2 else "high"
        rules.append({"rule_id": rule_id, "title": f"{rule_id} title",
                      "severity": severity, "result": result})
    out = {"kind": "cis_scan", "profile": "xccdf_cis_l1_server",
           "benchmark_id": benchmark, "counts": {}, "truncated": False,
           "assessed": len(rules), "omitted": 0, "rules": rules}
    return json.dumps(out)


class CompliancePageViewTests(TestCase):
    """Compliance is a page of the app, and its old address still leads there."""

    def setUp(self):
        self.host = _host()
        self.client.force_login(_user("watcher"))

    def test_a_viewer_gets_the_page_and_its_mount_points(self):
        html = self.client.get("/").content.decode()
        self.assertIn('data-page="compliance"', html)
        self.assertIn("js/vigil-compliance.js", html)
        for element_id in ("page-compliance", "compl-average", "compl-machines", "compl-rules",
                           "compl-exceptions", "compl-one"):
            self.assertIn(f'id="{element_id}"', html)

    def test_the_old_address_opens_the_page(self):
        self.assertRedirects(self.client.get("/compliance/"), "/#open/page/compliance",
                             fetch_redirect_response=False)

    def test_anonymous_is_sent_to_sign_in(self):
        self.client.logout()
        resp = self.client.get("/compliance/")
        self.assertEqual(resp.status_code, 302)
        self.assertIn("/login/", resp["Location"])


class FleetEndpointTests(TestCase):
    def setUp(self):
        self.good = _host("good-01")
        self.bad = _host("bad-01", os="Windows Server 2022")
        ingest_report(self.good, _rules(("r_pass", "pass"), ("r_pass2", "pass"),
                                        ("r_fail", "fail", "low")))
        ingest_report(self.bad, _rules(("w_fail", "fail", "high"),
                                       ("w_pass", "pass", "medium")))
        self.client.force_login(_user("boss", Role.ADMIN))

    def test_the_average_and_every_host_are_both_reported(self):
        data = self.client.get("/api/v1/compliance/fleet/").json()
        # good: 2 of 3, bad: 1 of 2 — the average is over hosts, not over rules.
        self.assertAlmostEqual(data["average_score"], (0.6667 + 0.5) / 2, places=3)
        self.assertEqual([(h["hostname"], h["failed"]) for h in data["hosts"]], [("bad-01", 1), ("good-01", 1)])

    def test_an_unscanned_host_is_counted_but_never_scores(self):
        _host("new-01")
        data = self.client.get("/api/v1/compliance/fleet/").json()
        self.assertEqual(data["host_count"], 3)
        self.assertEqual(data["scanned_hosts"], 2)
        new = next(h for h in data["hosts"] if h["hostname"] == "new-01")
        self.assertEqual((new["score"], new["scanned_at"], new["refusal"]), (None, None, None))

    def test_many_hosts_take_no_more_queries_than_one(self):
        def queries():
            # The settings are read again every few seconds. Start each count with
            # that read, so a slow machine does not add it to only one of them.
            config.invalidate()
            with CaptureQueriesContext(connection) as seen:
                self.client.get("/api/v1/compliance/fleet/")
            return len(seen)

        few = queries()
        for n in range(8):
            _host(f"more-{n}")
        self.assertEqual(queries(), few)

    def test_a_rule_counts_the_hosts_it_fails_on_now(self):
        ingest_report(self.good, _rules(("w_fail", "fail", "high"), ("r_fail", "pass")))   # a newer scan
        rules = {r["rule_id"]: r for r in self.client.get("/api/v1/compliance/rules/").json()["rules"]}
        self.assertEqual({k: r["failed"] for k, r in rules.items()}, {"w_fail": 2})
        ComplianceException.objects.create(rule_id="w_fail", host=self.bad, reason="ok", expires_at=now() + timedelta(days=9))
        rule = self.client.get("/api/v1/compliance/rules/").json()["rules"][0]
        self.assertEqual((rule["failed"], rule["excepted"]), (1, 1))
        hosts = self.client.get("/api/v1/compliance/rules/hosts/?rule=w_fail").json()["hosts"]
        self.assertEqual([(h["hostname"], h["excepted"]) for h in hosts], [("bad-01", True), ("good-01", False)])
        self.assertEqual(self.client.get("/api/v1/compliance/rules/hosts/").status_code, 400)

    def test_a_tag_exception_covers_the_hosts_with_the_tag(self):
        self.bad.tags = ["build"]
        self.bad.save()
        ComplianceException.objects.create(rule_id="w_fail", tags=["build"], reason="ok", expires_at=now() + timedelta(days=9))
        rules = {r["rule_id"]: r for r in self.client.get("/api/v1/compliance/rules/").json()["rules"]}
        self.assertEqual((rules["w_fail"]["failed"], rules["w_fail"]["excepted"]), (0, 1))


class HostDetailTests(TestCase):
    def setUp(self):
        self.host = _host()
        ingest_report(self.host, _rules(
            ("rule_low", "fail", "low"),
            ("rule_high", "fail", "high"),
            ("rule_medium", "fail", "medium"),
            ("rule_ok", "pass"),
        ))
        self.client.force_login(_user("watcher"))

    def test_a_viewer_may_read_the_failed_rules(self):
        resp = self.client.get(f"/api/v1/compliance/hosts/{self.host.id}/")
        self.assertEqual(resp.status_code, 200)

    def test_failed_rules_are_listed_worst_severity_first(self):
        data = self.client.get(f"/api/v1/compliance/hosts/{self.host.id}/").json()
        self.assertEqual([r["rule_id"] for r in data["rules"]],
                         ["rule_high", "rule_medium", "rule_low"])
        self.assertEqual(data["scan"]["counts"]["fail"], 3)

    def test_an_exception_says_so_on_the_rule_it_covers(self):
        ComplianceException.objects.create(
            rule_id="rule_high", host=self.host, reason="Compensated at the jump host",
            expires_at=now() + timedelta(days=30))
        data = self.client.get(f"/api/v1/compliance/hosts/{self.host.id}/").json()
        covered = {r["rule_id"]: r for r in data["rules"]}
        self.assertTrue(covered["rule_high"]["excepted"])
        self.assertFalse(covered["rule_low"]["excepted"])
        self.assertEqual(len(data["exceptions"]), 1)

    def test_an_expired_exception_is_reported_as_no_longer_covering(self):
        ComplianceException.objects.create(
            rule_id="rule_high", host=self.host, reason="Was covered, ran out",
            expires_at=now() - timedelta(days=1))
        data = self.client.get(f"/api/v1/compliance/hosts/{self.host.id}/").json()
        covered = {r["rule_id"]: r for r in data["rules"]}
        self.assertFalse(covered["rule_high"]["excepted"])

    def test_a_viewer_may_read_but_not_grant(self):
        resp = self.client.post("/api/v1/compliance/exceptions/", {
            "rule_id": "rule_high", "hosts": [str(self.host.id)],
            "reason": "because", "expires_at": (now() + timedelta(days=7)).isoformat(),
        }, content_type="application/json")
        self.assertEqual(resp.status_code, 403)


class CsvExportTests(TestCase):
    def setUp(self):
        self.host = _host("csv-01", os="Windows Server 2022", features=["cis_windows"])
        ingest_report(self.host, _rules(
            ("w_high", "fail", "high"), ("w_low", "fail", "low"), ("w_pass", "pass")))
        ComplianceException.objects.create(
            rule_id="w_low", host=self.host, reason="Accepted by SEC-14",
            expires_at=now() + timedelta(days=60))
        _host("csv-unscanned")
        self.client.force_login(_user("boss", Role.ADMIN))

    def _csv(self):
        resp = self.client.get("/api/v1/compliance/export.csv")
        self.assertEqual(resp.status_code, 200)
        self.assertEqual(resp["Content-Type"], "text/csv")
        self.assertIn('filename="compliance-', resp["Content-Disposition"])
        return resp.content.decode().strip().splitlines()

    def test_one_row_per_scanned_host_with_the_stored_score(self):
        lines = self._csv()
        self.assertEqual(lines[0], ",".join(COLUMNS))
        self.assertEqual(len(lines), 2, "an unscanned host must not get a row")
        row = dict(zip(COLUMNS, lines[1].split(",")))
        self.assertEqual(row["host"], "csv-01")
        self.assertEqual(row["os"], host_os(self.host))
        self.assertEqual(row["score_percent"], "33.3")
        self.assertEqual(row["failed"], "2")
        self.assertEqual(row["notapplicable"], "0")
        # The exception does not hide the finding from the export — it is listed
        # with its expiry in exceptions.csv — and the score is the stored one,
        # not a number this file divided for itself.
        self.assertEqual(row["top_failed_rule"], "w_high")

    def test_the_exceptions_csv_names_the_host_reason_and_expiry(self):
        resp = self.client.get("/api/v1/compliance/exceptions.csv")
        self.assertEqual(resp.status_code, 200)
        lines = resp.content.decode().strip().splitlines()
        self.assertEqual(lines[0], "rule_id,os,host,tags,reason,expires_at,granted_by")
        self.assertIn("w_low", lines[1])
        self.assertIn("SEC-14", lines[1])
        self.assertIn((now() + timedelta(days=60)).strftime("%Y-%m-%d"), lines[1])

    def test_a_viewer_may_export(self):
        self.client.force_login(_user("watcher"))
        self.assertEqual(len(self._csv()), 2)
        self.assertEqual(self.client.get("/api/v1/compliance/export.json").status_code,
                         200)

    def test_the_json_envelope_carries_the_in_force_exceptions(self):
        data = self.client.get("/api/v1/compliance/export.json").json()
        exc = data["exceptions"][0]
        self.assertEqual(exc["rule_id"], "w_low")
        self.assertEqual(exc["expires"],
                         (now() + timedelta(days=60)).strftime("%Y-%m-%d"))
        self.assertEqual(exc["site"], "Global",
                         "a host exception prints under its host's site")
        # One benchmarked host at 1 pass of 3: the average is over hosts, and it
        # is the score ingest stored rather than one this envelope divided again.
        self.assertEqual(data["average_score"], 0.3333)
        self.assertEqual(data["percent"], "33.3")
        self.assertEqual(data["host_count"], 2)
        self.assertEqual(data["scanned_hosts"], 1)

    def test_an_expired_exception_is_not_offered_as_current_cover(self):
        ComplianceException.objects.update(expires_at=now() - timedelta(days=1))
        data = self.client.get("/api/v1/compliance/export.json").json()
        self.assertEqual(data["exceptions"], [])


class PrintableSummaryTests(TestCase):
    def setUp(self):
        self.host = _host("print-01")
        ingest_report(self.host, _rules(("p_high", "fail", "high"), ("p_pass", "pass")))
        ComplianceException.objects.create(
            rule_id="p_high", host=self.host, reason="<b>not</b> markup",
            expires_at=now() + timedelta(days=30))
        self.client.force_login(_user("boss", Role.ADMIN))

    def _html(self):
        resp = self.client.get("/api/v1/compliance/benchmarks.html")
        self.assertEqual(resp.status_code, 200)
        self.assertEqual(resp["Content-Type"], "text/html; charset=utf-8")
        return resp.content.decode()

    def test_the_summary_is_a_standalone_printable_document(self):
        html = self._html()
        self.assertIn("<!doctype html>", html.lower())
        # Score, the failed rules that matter, and the exception with its expiry.
        self.assertIn("print-01", html)
        self.assertIn("p_high", html)
        self.assertIn((now() + timedelta(days=30)).strftime("%Y-%m-%d"), html)
        self.assertIn("50%", html)

    def test_reported_text_is_escaped(self):
        # Rule ids, titles and exception reasons all arrive from an agent.
        html = self._html()
        self.assertNotIn("<b>not</b> markup", html)
        self.assertIn("&lt;b&gt;not&lt;/b&gt;", html)

    def test_the_summary_has_no_inline_handler_or_remote_asset(self):
        html = self._html()
        self.assertIsNone(re.search(r"\son(click|change|submit)=", html))
        self.assertNotIn("<script", html)

    def test_hosts_are_grouped_under_one_honest_site_heading(self):
        # One group with a heading over it — here the Global site's own name,
        # which is what a single-site install prints. An empty heading or hosts
        # printed bare is the failure this pins.
        html = self._html()
        groups = re.findall(r"<h2>([^<]+)</h2>", html)
        self.assertEqual([g for g in groups if g != "Exceptions"], ["Global"])

    def test_a_host_with_nothing_failing_is_still_listed(self):
        ComplianceException.objects.all().delete()
        clean = _host("clean-01")
        ingest_report(clean, _rules(("c_pass", "pass")))
        html = self._html()
        self.assertIn("clean-01", html)
        # The rules table holds print-01's failure, so a site with nothing to
        # report never prints its empty-state row alongside real ones.
        self.assertNotIn("No failing rules", html)

    def test_anonymous_cannot_read_any_export(self):
        self.client.logout()
        for url in REPORT_URLS:
            resp = self.client.get(url)
            self.assertIn(resp.status_code, (301, 302, 401, 403), url)


class BenchmarkProfileRowsTests(TestCase):
    """The page shows which benchmark a host was checked against."""

    def test_profile_rows_exist_for_the_three_platforms(self):
        found = set(BenchmarkProfile.objects.values_list("os", flat=True))
        self.assertEqual(found, {"linux", "windows", "macos"})
