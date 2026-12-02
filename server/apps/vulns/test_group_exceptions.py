"""Fix-group exception verdicts: whose exception stands for a group.

A fix group is scored as one row, so the exception on that row decides both the
deduction and whether the group is counted overdue. It cannot be whichever
member's row happened to come first."""

import itertools
from datetime import timedelta

from django.test import TestCase
from django.utils.timezone import localdate

from apps.hosts.models import Host

from .fixgroups import group
from .models import VulnException, VulnFinding
from .scoring import recompute_summary, reduce_group

_host_counter = itertools.count()


def _host(name):
    n = next(_host_counter)
    token = f"tok-{name}-{n}".ljust(32, "x")[:32]
    return Host.objects.create(hostname=f"grp-{name}", ip_address="10.0.0.9",
                               agent_token=token)


def _finding(host, cve_id, severity, days, pkg="openssl", fixed="3.0.13"):
    """One open finding on ``pkg@fixed``, due ``days`` from today."""
    return VulnFinding.objects.create(
        host=host, scanner="trivy", plugin_id_or_oid=f"{pkg}:{cve_id}",
        cve_id=cve_id, severity=severity, state=VulnFinding.State.OPEN,
        package_name=pkg, fixed_version=fixed,
        due_date=localdate() + timedelta(days=days),
    )


def _accept(finding):
    """Accept the risk, and hand back the row with its exception attached."""
    VulnException.objects.create(
        finding=finding, kind=VulnException.Kind.ACCEPTED,
        reason="Compensating control in place.",
        expires_on=localdate() + timedelta(days=30),
    )
    finding.refresh_from_db()
    return finding


class GroupExceptionVerdictTests(TestCase):
    """A reduced row keeps its own ``exception`` — that is what the findings API
    shows — and carries the group's verdict alongside it."""

    def setUp(self):
        self.host = _host("v")

    def test_group_of_one_excepted_finding_is_excepted(self):
        _accept(_finding(self.host, "CVE-2026-1", "critical", -45))

        # 10 at the runway multiplier, not at the overdue one.
        self.assertEqual(recompute_summary(self.host).score, 99)

    def test_group_of_one_unexcepted_finding_pays_the_overdue_weight(self):
        _finding(self.host, "CVE-2026-1", "critical", -45)

        summary = recompute_summary(self.host)
        self.assertEqual(summary.score, 60)
        self.assertEqual(summary.overdue_count, 1)

    def test_unaccepted_sibling_keeps_the_group_on_the_clock(self):
        """One accepted CVE cannot cover a second CVE that shares its fix.

        Both rows are critical and both are past due, so the group is one row at
        its worst severity (either one of them) at its earliest deadline, 45 days
        back. Which row stood for it used to decide the verdict: 10 x 0.1 on one
        order and nothing at all on the other — an unaccepted row reading another
        row's exception — and the overdue count skipped the group both ways. Now
        the group is charged the overdue weight: 10 x 4.0.
        """
        _accept(_finding(self.host, "CVE-2026-1", "critical", -45))
        _finding(self.host, "CVE-2026-2", "critical", -30)

        summary = recompute_summary(self.host)
        self.assertEqual((summary.critical, summary.overdue_count), (1, 1))
        self.assertEqual(summary.due_soon_count, 0)
        self.assertEqual(summary.score, 60)

    def test_an_accepted_worst_member_does_not_cover_a_lower_sibling(self):
        """The accepted critical always stands for the group (worst severity), so
        this case does not depend on row order: its exception used to excuse the
        unaccepted low CVE too, scoring 10 x 0.1 and skipping the overdue count."""
        _accept(_finding(self.host, "CVE-2026-1", "critical", -45))
        _finding(self.host, "CVE-2026-2", "low", -30)

        summary = recompute_summary(self.host)
        self.assertEqual((summary.critical, summary.overdue_count), (1, 1))
        self.assertEqual(summary.score, 60)

    def test_group_excepted_only_when_every_member_is(self):
        """A group nobody has to fix any more — both its CVEs accepted, not one —
        is out of the overdue count and scores at the runway weight: 10 x 0.1."""
        for cve, days in (("CVE-2026-1", -45), ("CVE-2026-2", -40)):
            _accept(_finding(self.host, cve, "critical", days))

        summary = recompute_summary(self.host)
        self.assertEqual((summary.critical, summary.overdue_count), (1, 0))
        self.assertEqual(summary.score, 99)

    def test_row_order_does_not_pick_which_exception_counts(self):
        """The group above minus one exception, reduced from both ends: the same
        verdict either way, because it is read off every member rather than off
        whichever row happens to stand for the group."""
        _accept(_finding(self.host, "CVE-2026-1", "critical", -45))
        _finding(self.host, "CVE-2026-2", "critical", -30)

        self.assertEqual(
            [self._reduced(forward=forward).excepted_group for forward in (True, False)],
            [False, False])

    def test_representative_keeps_its_own_exception_and_the_groups_verdict(self):
        """Two reads on one row: its own exception, which the findings API shows,
        and the group's verdict, which is what the score and the overdue count
        use. An accepted critical standing for a group with an unaccepted sibling
        keeps the first and fails the second."""
        accepted = _accept(_finding(self.host, "CVE-2026-1", "critical", -45))
        _finding(self.host, "CVE-2026-2", "low", -30)

        for forward in (True, False):
            with self.subTest(forward=forward):
                reduced = self._reduced(forward=forward)
                self.assertEqual(reduced.pk, accepted.pk)
                self.assertIsNotNone(reduced.exception)
                self.assertTrue(reduced.is_excepted)
                self.assertFalse(reduced.excepted_group)

    def _reduced(self, forward: bool):
        """The host's single group, reduced from its members in one order or the
        other — which row arrives first cannot pick the exception that stands for
        the group."""
        groups = group(VulnFinding.objects.filter(host=self.host))
        self.assertEqual(len(groups), 1)
        return reduce_group(list(groups[0]) if forward else list(reversed(groups[0])))
