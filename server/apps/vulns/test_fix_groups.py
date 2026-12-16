"""M9 fix groups: the score counts what fixes things, not how many CVEs."""
import importlib
from datetime import timedelta

from django.apps import apps as django_apps
from django.test import SimpleTestCase, TestCase
from django.utils.timezone import localdate

from apps.hosts.models import Host

from .fixgroups import fix_key_for
from .models import VulnException, VulnFinding, VulnSummary
from .scoring import recompute_summary


def _f(host, plugin, cve="", sev="critical", pkg="", fixed="", scanner="trivy", path="", due=None):
    f = VulnFinding.objects.create(host=host, scanner=scanner, plugin_id_or_oid=plugin, cve_id=cve,
                                   severity=sev, package_name=pkg, fixed_version=fixed,
                                   affected_path=path)
    if due is not None:
        VulnFinding.objects.filter(pk=f.pk).update(due_date=due)
    return f


def _reductions_in_both_orders(host):
    """The host's groups reduced twice: members as the DB returns them, then
    reversed. That order used to pick which member's exception stood for the
    group, so a verdict may not depend on it."""
    from .fixgroups import group
    from .scoring import reduce_group

    groups = group(VulnFinding.objects.filter(host=host, state=VulnFinding.State.OPEN))
    return [reduce_group(list(m)) for m in groups] \
        + [reduce_group(list(reversed(m))) for m in groups]


class FixKeyTests(SimpleTestCase):
    def test_keys(self):
        self.assertEqual(fix_key_for("OpenSSL", "3.0.13", "trivy", "x"), "openssl@3.0.13")
        self.assertEqual(fix_key_for("openssl", "", "vigil", "x"), "openssl@nofix")
        self.assertEqual(fix_key_for("log4j-core", "2.17.1", "trivy", "x", "opt/a.jar"),
                         "log4j-core@2.17.1|opt/a.jar")
        self.assertEqual(fix_key_for("", "", "nessus", "19506"), "nessus:19506")


class FixGroupScoringTests(TestCase):
    def setUp(self):
        self.host = Host.objects.create(hostname="h", agent_token="k" * 32, status=Host.Status.ONLINE)

    def test_one_package_with_a_hundred_cves_is_one_critical(self):
        for n in range(100):
            _f(self.host, f"openssl:CVE-{n}", cve=f"CVE-2024-{n:04d}", pkg="openssl", fixed="3.0.13",
               sev="critical" if n == 0 else "medium")
        summary = recompute_summary(self.host)
        self.assertEqual((summary.critical, summary.medium), (1, 0))

    def test_different_fixes_are_different_groups(self):
        _f(self.host, "a", cve="CVE-1", pkg="openssl", fixed="3.0.13")
        _f(self.host, "b", cve="CVE-2", pkg="openssl", fixed="3.0.14", sev="high")
        _f(self.host, "c", cve="CVE-3", pkg="curl", fixed="8.5", sev="high")
        summary = recompute_summary(self.host)
        self.assertEqual((summary.critical, summary.high), (1, 2))

    def test_same_cve_from_two_scanners_still_counts_once(self):
        _f(self.host, "19506", cve="CVE-2024-9", scanner="nessus", sev="high")
        _f(self.host, "openssl:CVE-2024-9", cve="CVE-2024-9", pkg="openssl", fixed="3.0.13")
        summary = recompute_summary(self.host)
        self.assertEqual((summary.critical, summary.high), (1, 0))

    def test_group_is_due_at_its_earliest_cve(self):
        soon = localdate() - timedelta(days=3)
        _f(self.host, "a", cve="CVE-1", pkg="openssl", fixed="3.0.13", sev="critical",
           due=localdate() + timedelta(days=30))
        _f(self.host, "b", cve="CVE-2", pkg="openssl", fixed="3.0.13", sev="low", due=soon)
        summary = recompute_summary(self.host)
        self.assertEqual((summary.critical, summary.low, summary.overdue_count), (1, 0, 1))

    def test_fix_key_follows_the_finding(self):
        f = _f(self.host, "a", pkg="curl", fixed="8.5")
        self.assertEqual(f.fix_key, "curl@8.5")
        f.fixed_version = "8.6"
        f.save(update_fields=["fixed_version"])
        f.refresh_from_db()
        self.assertEqual(f.fix_key, "curl@8.6")

    def test_group_excepted_only_when_every_member_is(self):
        """One accepted CVE cannot cover a second one that shares its fix.

        A group is scored as one row, and whose exception rode along was decided
        by which member came first — same severity here, so either could be the
        worst-severity pick, and the deduction was 10 x 0.1 on one order and
        nothing at all on the other (an un-excepted row then carried an
        exception it did not have). The overdue count skipped the group in both.
        """
        accepted = _f(self.host, "openssl:CVE-1", cve="CVE-1", pkg="openssl",
                      fixed="3.0.13", sev="critical", due=localdate() - timedelta(days=45))
        VulnException.objects.create(
            finding=accepted, kind=VulnException.Kind.ACCEPTED,
            reason="Compensating control in place.",
            expires_on=localdate() + timedelta(days=30),
        )
        _f(self.host, "openssl:CVE-2", cve="CVE-2", pkg="openssl", fixed="3.0.13",
           sev="critical", due=localdate() - timedelta(days=40))

        summary = recompute_summary(self.host)

        # Counted overdue, and charged the overdue weight for the group's
        # earliest deadline: 10 x 4.0.
        self.assertEqual((summary.critical, summary.overdue_count), (1, 1))
        self.assertEqual(summary.due_soon_count, 0)
        self.assertEqual(summary.score, 60)

    def test_the_group_verdict_is_not_whichever_row_came_first(self):
        """The pair above reduced from either end of the group: not excepted
        whichever row wins the worst-severity pick."""
        accepted = _f(self.host, "openssl:CVE-1", cve="CVE-1", pkg="openssl",
                      fixed="3.0.13", sev="critical", due=localdate() - timedelta(days=45))
        VulnException.objects.create(
            finding=accepted, kind=VulnException.Kind.ACCEPTED,
            reason="Compensating control in place.",
            expires_on=localdate() + timedelta(days=30),
        )
        _f(self.host, "openssl:CVE-2", cve="CVE-2", pkg="openssl", fixed="3.0.13",
           sev="critical", due=localdate() - timedelta(days=40))

        self.assertEqual(
            [reduced.excepted_group for reduced in _reductions_in_both_orders(self.host)],
            [False, False])

    def test_group_excepted_when_every_member_is(self):
        """A group nobody has to fix any more stays out of the score and the
        overdue count."""
        for n in (1, 2):
            f = _f(self.host, f"openssl:CVE-{n}", cve=f"CVE-{n}", pkg="openssl",
                   fixed="3.0.13", sev="critical", due=localdate() - timedelta(days=60))
            VulnException.objects.create(
                finding=f, kind=VulnException.Kind.ACCEPTED,
                reason="Compensating control in place.",
                expires_on=localdate() + timedelta(days=30),
            )

        summary = recompute_summary(self.host)

        self.assertEqual((summary.critical, summary.overdue_count), (1, 0))
        # Excepted findings score at the runway weight whatever their date:
        # 100 - round(10 x 0.1).
        self.assertEqual(summary.score, 99)

    def test_migration_shares_the_group_verdict(self):
        """The rescore migration reads a group's verdict from its members and
        passes it to the deduction: frozen models have neither an
        ``is_excepted`` property nor a real exception row to look at."""
        overdue = _f(self.host, "openssl:CVE-1", cve="CVE-1", pkg="openssl",
                     fixed="3.0.13", sev="critical")
        VulnFinding.objects.filter(pk=overdue.pk).update(
            due_date=localdate() - timedelta(days=60))
        # Two findings on one fix, as the migration finds them: no ``fix_key``
        # (a frozen model gets no save() to compute one — that is what its own
        # keying pass rewrites), so they group by their shared CVE and reduce
        # to a single row. Whose exception represents that row is the question.
        sibling = _f(self.host, "openssl:CVE-2", cve="CVE-2", pkg="openssl",
                     fixed="3.0.13", sev="critical")
        VulnFinding.objects.filter(pk__in=[overdue.pk, sibling.pk]).update(fix_key="")
        VulnFinding.objects.filter(pk=sibling.pk).update(
            due_date=localdate() - timedelta(days=45))
        VulnException.objects.create(
            finding=overdue, kind=VulnException.Kind.ACCEPTED,
            reason="Compensating control in place.",
            expires_on=localdate() + timedelta(days=30),
        )
        # A pre-M9 install: the summary exists with stale numbers; it is what
        # the migration walks.
        VulnSummary.objects.create(host=self.host, critical=5, score=50)

        migration = importlib.import_module("apps.vulns.migrations.0016_fix_groups_rescore")
        migration._forward(django_apps, None)

        rescored = VulnSummary.objects.get(host=self.host)
        # The sibling has no exception, so the group keeps its place in the
        # overdue count and pays its full weight at the group's earliest date:
        # 10 x 4.0. A verdict read off the representative row alone — which is
        # what ``f.id in excepted`` gave — would have made it free.
        self.assertEqual((rescored.critical, rescored.overdue_count), (1, 1))
        self.assertEqual(rescored.score, 60)

    def test_migration_rescores_existing_installs(self):
        for n in range(5):
            _f(self.host, f"p{n}", cve=f"CVE-{n}", pkg="openssl", fixed="3.0.13")
        for n in range(3):
            _f(self.host, f"c{n}", cve=f"OTHER-{n}", pkg="curl", fixed="8.6", sev="high")
        VulnSummary.objects.create(host=self.host, critical=5, score=50)

        migration = importlib.import_module("apps.vulns.migrations.0016_fix_groups_rescore")
        migration._forward(django_apps, None)

        summary = VulnSummary.objects.get(host=self.host)
        self.assertEqual(summary.critical, 1)
        self.assertEqual(summary.high, 1)
        self.assertEqual(set(VulnFinding.objects.values_list("fix_key", flat=True)),
                         {"openssl@3.0.13", "curl@8.6"})

