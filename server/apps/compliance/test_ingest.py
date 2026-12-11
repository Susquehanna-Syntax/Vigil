"""Storing a `cis_scan` report, and what its score means.

Linux, Windows and macOS reports are one shape — the agent's built-in content
imitates OpenSCAP's output exactly so the server has one ingest path — so the
platforms differ here only in which profile row the scan is filed under.

The score is passed / (passed + failed) over the rules an active exception does
not cover, and a report that assessed nothing scores None rather than 100: a
scan that checked no rules has not earned a clean bill of health.
"""
import json
from datetime import timedelta

from django.db.utils import IntegrityError
from django.test import TestCase
from django.utils.timezone import now as utcnow

from apps.compliance.ingest import ScanReportError, extract_report, ingest_report
from apps.compliance.models import (
    BenchmarkProfile,
    ComplianceException,
    ComplianceScan,
    host_os,
)
from apps.hosts.models import Host


def report(rules, *, profile="ssg_profile", benchmark="RHEL-9", datastream="ssg-rhel9-ds.xml",
           omitted=0, **over):
    body = {
        "kind": "cis_scan",
        "profile": profile,
        "benchmark_id": benchmark,
        "datastream": datastream,
        "counts": {},
        "truncated": bool(omitted),
        "assessed": len(rules),
        "omitted": omitted,
        "rules": rules,
    }
    body.update(over)
    return json.dumps(body)


def rule(rule_id, result, severity="medium", title=None):
    return {"rule_id": rule_id, "title": title or f"Rule {rule_id}",
            "severity": severity, "result": result}


WINDOWS = [rule("vigil_win_l1_minimum_password_length", "fail", "medium"),
           rule("vigil_win_l1_smbv1_absent", "pass", "high")]
MACOS = [rule("vigil_mac_l1_gatekeeper_enabled", "fail", "high"),
         rule("vigil_mac_l1_filevault_on", "pass", "high")]
LINUX = [rule("xccdf_org.ssgproject.content_rule_no_empty_passwords", "pass", "high"),
         rule("xccdf_org.ssgproject.content_rule_configure_service_crond_sysconfig",
              "fail", "medium"),
         rule("xccdf_org.ssgproject.content_rule_unused_filesystems", "notapplicable", "low"),
         rule("xccdf_org.ssgproject.content_rule_fedramp_disaudit_tools", "error", "low")]


class IngestTests(TestCase):
    def setUp(self):
        self.host = Host.objects.create(
            hostname="web-01", os="Linux 6.9.0-15-generic", agent_token="tok-ingest",
            status=Host.Status.ONLINE, mode=Host.Mode.MANAGED)

    def _scan(self, body, **over):
        return ingest_report(self.host, body, **over)

    def test_a_linux_report_becomes_a_scan_with_its_rules(self):
        scan = self._scan(report(LINUX))
        self.assertEqual(scan.results.count(), 4)
        # 1 pass / (1 pass + 1 fail): notapplicable and error say nothing about
        # the host and must not move the score in either direction.
        self.assertEqual(scan.score, 0.5)
        self.assertEqual(scan.counts["pass"], 1)
        self.assertEqual(scan.counts["fail"], 1)
        self.assertEqual(scan.counts["notapplicable"], 1)
        self.assertEqual(scan.counts["error"], 1)
        self.assertEqual(scan.omitted_rules, 0)
        self.assertEqual(scan.profile_ref, "RHEL-9")

    def test_a_windows_report_is_stored_by_the_same_path(self):
        self.host.os = "Windows 11 Pro"
        self.host.save(update_fields=["os"])
        scan = self._scan(report(WINDOWS, profile="cis_windows_l1",
                                 benchmark="WINDOWS_L1", datastream="windows_l1.json"))
        self.assertEqual(scan.results.count(), 2)
        self.assertEqual(scan.score, 0.5)
        self.assertEqual(host_os(self.host), "windows")

    def test_a_macos_report_is_stored_by_the_same_path(self):
        self.host.os = "Darwin 23.6.0"
        self.host.save(update_fields=["os"])
        scan = self._scan(report(MACOS, profile="cis_macos_l1",
                                 benchmark="MACOS_L1", datastream="macos_l1.json"))
        self.assertEqual(scan.results.count(), 2)
        self.assertEqual({r.rule_id for r in scan.results.all()},
                         {"vigil_mac_l1_gatekeeper_enabled", "vigil_mac_l1_filevault_on"})

    def test_the_multi_step_transcript_shape_is_found_not_assumed(self):
        # A `_script` run's output is the runtime transcript, not bare JSON —
        # the failure (#18) that made every multi-step Trivy scan uningestible.
        body = report(LINUX)
        scan = self._scan(f'[OK] preflight: ready\n[OK] scan: {body}\n[OK] done: ok')
        self.assertEqual(scan.results.count(), 4)

    def test_a_report_with_no_rules_is_refused_rather_than_stored_as_clean(self):
        with self.assertRaises(ScanReportError):
            self._scan(report([]))
        self.assertEqual(ComplianceScan.objects.count(), 0)

    def test_output_that_is_not_a_scan_is_refused(self):
        with self.assertRaises(ScanReportError):
            self._scan("oscap: no such file or directory")

    def test_unusable_rules_are_dropped_before_they_could_double_count(self):
        entries = [rule("good_one", "pass"), rule("", "fail"),
                   rule("unknown_status", "unknown"), rule("good_one", "fail"),
                   {"result": "pass"}]
        scan = self._scan(report(entries))
        self.assertEqual([r.rule_id for r in scan.results.all()], ["good_one"])
        self.assertEqual(scan.score, 1.0)

    def test_a_report_where_nothing_is_assessable_scores_nothing(self):
        scan = self._scan(report([rule("a", "notchecked"), rule("b", "error")]))
        self.assertIsNone(scan.score)
        self.assertEqual(scan.counts["notchecked"], 1)

    def test_rules_past_the_cap_are_not_stored(self):
        many = [rule(f"rule_{i}", "pass") for i in range(2100)]
        scan = self._scan(report(many))
        self.assertLessEqual(scan.results.count(), 2000)

    def test_severity_and_title_are_bounded(self):
        scan = self._scan(report([{
            "rule_id": "x" * 400, "title": "T" * 900, "severity": "catastrophic",
            "result": "fail"}]))
        stored = scan.results.first()
        self.assertEqual(len(stored.rule_id), 255)
        self.assertEqual(len(stored.title), 255)
        self.assertEqual(stored.severity, "unknown")

    def test_omitted_rules_travel_with_the_scan(self):
        scan = self._scan(report(LINUX, omitted=137))
        self.assertEqual(scan.omitted_rules, 137)

    def test_a_clock_that_went_backwards_cannot_store_a_negative_duration(self):
        started = utcnow()
        scan = self._scan(report(LINUX, started_at=(started + timedelta(hours=1)).isoformat(),
                                 finished_at=started.isoformat()), started_at=started)
        self.assertGreaterEqual(scan.finished_at, scan.started_at)

    def test_the_agent_timestamps_are_used_when_present(self):
        started = utcnow() - timedelta(minutes=9)
        scan = self._scan(report(LINUX, started_at=started.isoformat(),
                                 finished_at=utcnow().isoformat()))
        self.assertEqual(scan.started_at.replace(microsecond=0),
                         started.replace(microsecond=0))


class ProfileFilingTests(TestCase):
    def setUp(self):
        # These rows are seeded by a data migration, so the cases below read the
        # ones every real install has rather than stand-ins: a test that created
        # its own and deleted them would leave the seeded three missing.
        self.linux = BenchmarkProfile.objects.get(os="linux")
        self.windows = BenchmarkProfile.objects.get(os="windows")
        self.host = Host.objects.create(hostname="h", os="Linux 6.9", agent_token="t-pf",
                                        status=Host.Status.ONLINE, mode=Host.Mode.MANAGED)

    def test_the_host_os_files_the_scan(self):
        scan = ingest_report(self.host, report(LINUX))
        self.assertEqual(scan.profile_id, self.linux.pk)

    def test_a_windows_report_on_a_blank_os_row_is_filed_by_what_it_scanned(self):
        self.host.os = ""
        self.host.save(update_fields=["os"])
        scan = ingest_report(self.host, report(WINDOWS, profile="cis_windows_l1",
                                               benchmark="WINDOWS_L1",
                                               datastream="windows_l1.json"))
        self.assertEqual(scan.profile_id, self.windows.pk)

    def test_an_unmatched_report_is_stored_without_a_profile(self):
        # A host whose OS is unknown and a benchmark that matches no profile's
        # `match` string: the rules are still worth storing, cis.2d shows them
        # under "no profile".
        self.host.os = ""
        self.host.save(update_fields=["os"])
        scan = ingest_report(self.host, report(LINUX, benchmark="SOMETHING_ELSE",
                                               datastream="", profile=""))
        self.assertIsNone(scan.profile_id)
        self.assertEqual(scan.results.count(), 4)

    def test_the_seeded_profiles_are_the_three_level_one_benchmarks(self):
        """What the data migration wrote, read back as an upgrade leaves it.

        The feature strings are what dispatch is gated on, and the Linux idref is
        what the agent runs; either one silently missing from 0002 would show up
        first as a scan that could not be dispatched.
        """
        from importlib import import_module

        # Imported by name: a module starting with a digit is not an identifier.
        seed_migration = import_module("apps.compliance.migrations.0002_seed_profiles")
        rows = {p.os: p for p in BenchmarkProfile.objects.all()}
        self.assertEqual(set(rows), {"linux", "windows", "macos"})
        self.assertEqual({p.name for p in BenchmarkProfile.objects.all()},
                         {spec["name"] for spec in seed_migration.PROFILES})
        self.assertEqual({p.feature for p in BenchmarkProfile.objects.all()},
                         {"cis_linux", "cis_windows", "cis_macos"})
        # The Linux row carries the agent's default profile verbatim; the other
        # two send nothing, because the shipped content takes no parameters.
        self.assertEqual(rows["linux"].profile_id, seed_migration.LINUX_PROFILE_ID)
        self.assertEqual([rows["windows"].profile_id, rows["macos"].profile_id], ["", ""])


class ExceptionQueryTests(TestCase):
    """The exception-matching half on its own, with no ingest in the way.

    Split out because a scoring failure is ambiguous: it can be the query that
    picked the wrong row or the score that miscounted, and only the first is a
    subtle one — an exception covering hosts it never named would quietly raise
    scores across a fleet.
    """

    def setUp(self):
        self.host = Host.objects.create(hostname="q1", os="Linux 6.9",
                                        agent_token="t-q1", tags=["prod"],
                                        status=Host.Status.ONLINE,
                                        mode=Host.Mode.MANAGED)
        self.rule_id = "xccdf_org.ssgproject.content_rule_sshd_disable_root"

    def _grant(self, *, days=30, host=None, tags=(), rule_id=None, os="any"):
        exc = ComplianceException(
            rule_id=rule_id or self.rule_id, os=os, host=host,
            reason="Documented in runbook SEC-12",
            expires_at=utcnow() + timedelta(days=days))
        exc.tags = list(tags)
        exc.save()
        return exc

    def test_only_a_row_naming_the_host_or_one_of_its_tags_matches(self):
        from apps.compliance.models import active_exceptions

        self._grant(host=None, tags=["staging"])
        self.assertEqual(active_exceptions(self.host), {})

        covering = self._grant(host=self.host)
        self.assertEqual(list(active_exceptions(self.host)), [self.rule_id])

        tagged = self._grant(host=None, tags=["prod"], rule_id="another_rule")
        self.assertEqual(sorted(active_exceptions(self.host)),
                         sorted([self.rule_id, "another_rule"]))
        # Both rows are still there; the query simply did not choose them.
        self.assertEqual(ComplianceException.objects.count(), 3)
        self.assertTrue(covering.is_active and tagged.is_active)

    def test_a_host_in_another_site_is_not_covered_by_this_hosts_tag(self):
        from apps.compliance.models import active_exceptions

        other = Host.objects.create(hostname="q2", os="Linux 6.9", agent_token="t-q2",
                                    tags=["staging"], status=Host.Status.ONLINE,
                                    mode=Host.Mode.MANAGED)
        self._grant(host=None, tags=["prod"])
        self.assertEqual(list(active_exceptions(self.host)), [self.rule_id])
        self.assertEqual(active_exceptions(other), {})

    def test_an_expired_row_stops_matching_without_anything_being_deleted(self):
        from apps.compliance.models import active_exceptions

        exc = self._grant(host=self.host, days=30)
        self.assertEqual(list(active_exceptions(self.host)), [self.rule_id])
        exc.expires_at = utcnow() - timedelta(seconds=1)
        exc.save(update_fields=["expires_at"])
        self.assertEqual(active_exceptions(self.host), {})
        self.assertTrue(ComplianceException.objects.exists())


class ExceptionScoringTests(TestCase):
    def setUp(self):
        self.host = Host.objects.create(hostname="h2", os="Linux 6.9", agent_token="t-ex",
                                        tags=["prod"], status=Host.Status.ONLINE,
                                        mode=Host.Mode.MANAGED)
        self.rule_id = "xccdf_org.ssgproject.content_rule_sshd_disable_root"

    def _exc(self, *, days=30, host=None, tags=None, rule_id=None):
        """Grant an exception: scoped to a host, or to the named tags.

        The host's own auto-tags (`linux`, derived from its OS) are deliberately
        *not* copied onto a tag-scoped row — an exception for "prod" covers the
        hosts someone tagged prod, not every Linux machine in the install. The
        test host is saved with ``tags=["prod"]`` only… and since Host.save()
        merges the derived `linux` in, that is exactly the list a real host wears.
        """
        exc = ComplianceException(
            rule_id=rule_id or self.rule_id, os="any",
            host=host if host is not None else self.host,
            reason="Jump-host access is the documented exception",
            expires_at=utcnow() + timedelta(days=days))
        exc.tags = list(tags or []) if host is None else []
        exc.save()
        return exc

    def test_an_active_exception_removes_the_rule_from_the_score(self):
        before = ingest_report(self.host, report([rule(self.rule_id, "fail", "high"),
                                                  rule("other", "pass")]))
        self.assertEqual(before.score, 0.5)
        self._exc()
        after = ingest_report(self.host, report([rule(self.rule_id, "fail", "high"),
                                                 rule("other", "pass")]))
        self.assertEqual(after.score, 1.0)
        self.assertEqual(after.excepted_count, 1)
        # Still stored: an exception is a reporting line, not a delete button.
        self.assertTrue(after.results.filter(rule_id=self.rule_id).exists())

    def test_an_expired_exception_counts_again(self):
        self._exc(days=-1)
        scan = ingest_report(self.host, report([rule(self.rule_id, "fail", "high"),
                                                rule("other", "pass")]))
        self.assertEqual(scan.score, 0.5)
        self.assertEqual(scan.excepted_count, 0)

    def test_a_tag_scoped_exception_covers_the_hosts_wearing_the_tag(self):
        self._exc(host=None, tags=["prod"])
        scan = ingest_report(self.host, report([rule(self.rule_id, "fail"),
                                                rule("other", "pass")]))
        self.assertEqual(scan.score, 1.0)

    def test_a_tag_scoped_exception_for_another_tag_leaves_the_rule_counting(self):
        # The pairing that matters: an exception for a tag this host does not
        # wear must raise no score anywhere. (ExceptionQueryTests checks the same
        # rule at the query, where a wrong row is invisible in a score alone.)
        self._exc(host=None, tags=["staging"])
        other = Host.objects.create(hostname="h3", os="Linux 6.9", agent_token="t-h3",
                                    tags=["prod"], status=Host.Status.ONLINE,
                                    mode=Host.Mode.MANAGED)
        scan = ingest_report(other, report([rule(self.rule_id, "fail"),
                                            rule("other", "pass")]))
        self.assertEqual(scan.score, 0.5)
        self.assertEqual(scan.excepted_count, 0)

    def test_a_passing_rule_is_not_counted_as_excepted(self):
        self._exc(rule_id="other")
        scan = ingest_report(self.host, report([rule("other", "pass"),
                                                rule(self.rule_id, "fail")]))
        self.assertEqual(scan.excepted_count, 0)
        self.assertEqual(scan.score, 0.5)

    def test_two_host_rows_for_one_rule_are_refused_rather_than_stored_twice(self):
        # The constraint that keeps a rule from being excused twice on one host,
        # where only the later expiry would ever be read.
        self._exc(days=90)
        with self.assertRaises(IntegrityError):
            self._exc(days=3)

    def test_the_latest_expiry_is_the_one_that_counts(self):
        # Same decision written twice — re-granted from the tag scope, for longer.
        self._exc(days=3, host=None, tags=["prod"])
        scan = ingest_report(self.host, report([rule(self.rule_id, "fail")]))
        self.assertEqual(scan.score, None)  # nothing left to assess
        self.assertEqual(scan.excepted_count, 1)
        # …and once it lapses, the rule counts again with nothing else to edit.
        ComplianceException.objects.update(expires_at=utcnow() - timedelta(days=1))
        later = ingest_report(self.host, report([rule(self.rule_id, "fail")]))
        self.assertEqual(later.score, 0.0)
        self.assertEqual(later.excepted_count, 0)

    def test_an_exception_needs_a_reason_and_a_scope(self):
        from django.core.exceptions import ValidationError

        exc = ComplianceException(rule_id="r", reason="", expires_at=utcnow() + timedelta(days=1))
        with self.assertRaises(ValidationError):
            exc.full_clean()
        scoped = ComplianceException(rule_id="r", reason="because",
                                     expires_at=utcnow() + timedelta(days=1))
        with self.assertRaises(ValidationError) as ctx:
            scoped.full_clean()
        self.assertIn("host", ctx.exception.message_dict)

    def test_an_exception_cannot_be_permanent(self):
        from django.core.exceptions import ValidationError

        exc = ComplianceException(rule_id="r", host=self.host, reason="because",
                                 expires_at=utcnow() + timedelta(days=ComplianceException.MAX_DAYS + 30))
        with self.assertRaises(ValidationError):
            exc.full_clean()


class ExtractReportTests(TestCase):
    def test_the_object_is_found_among_other_text(self):
        body = report(LINUX)
        found = extract_report(f"noise {json.dumps({'kind': 'other'})} {body}")
        self.assertEqual(found["benchmark_id"], "RHEL-9")

    def test_an_output_with_no_report_raises_rather_than_returning_nothing(self):
        with self.assertRaises(ScanReportError):
            extract_report("")
        with self.assertRaises(ScanReportError):
            extract_report("{not json at all")
