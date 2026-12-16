"""GitHub #123: a per-host failure must not overwrite the combined summary.

When Nessus's per-host results are unavailable — no ``host_id`` in the scan
detail, or the results call failing — ``sync`` used to write the scan's own
per-host counts straight onto ``VulnSummary``. Those are raw per-CVE tallies:
not fix-grouped, not escalated against a due date, and blind to every other
scanner, so one hiccup replaced the roll-up the other scanners had fed with
Nessus-only numbers scored on a formula nothing else uses, and they jumped back
on the next good sync.

A failure now leaves the counts and the score alone. The scan is still stamped
on the summary — that stamp is what stops an old scan being applied over a newer
one — but a host whose summary does not describe the scan neither fires an alert
nor is counted as synced.
"""
from datetime import UTC, datetime, timedelta
from unittest.mock import patch

from django.test import TestCase, override_settings
from django.utils.timezone import localdate

from apps.hosts.models import Host
from apps.instance import config

from .models import VulnFinding, VulnScan, VulnSummary
from .scanners.nessus import NessusScanner

BASE = "https://nessus.test:8834"
HOST_IP = "10.20.30.41"

T = int(datetime(2026, 3, 1, tzinfo=UTC).timestamp())

# What the scan's own per-host tally claims, in Nessus's raw per-CVE terms —
# numbers no finding here supports, so any of them landing on the summary means
# the fallback write still happened.
SCAN_COUNTS = {"critical": 30, "high": 40, "medium": 50, "low": 60, "info": 7}


def _scan_detail(host_id):
    info = {"scan_end": T, "status": "completed", **SCAN_COUNTS}
    hosts = [{"hostname": HOST_IP}]
    if host_id is not None:
        hosts[0]["host_id"] = host_id
    return {"info": info, "hosts": hosts}


class _FakeResponse:
    def __init__(self, payload):
        self._payload = payload

    def raise_for_status(self):
        return None

    def json(self):
        return self._payload


@override_settings(NESSUS_URL="", NESSUS_ACCESS_KEY="", NESSUS_SECRET_KEY="")
class NessusHostFailureSummaryTests(TestCase):
    """A per-host failure leaves the roll-up the other scanners fed alone."""

    def setUp(self):
        self.host = Host.objects.create(
            hostname="nessus-target", agent_token="t" * 32,
            status=Host.Status.ONLINE, ip_address=HOST_IP,
        )
        self.scanner = NessusScanner()
        config.invalidate()
        self.addCleanup(config.invalidate)
        config.write("NESSUS_URL", BASE)
        config.write("NESSUS_ACCESS_KEY", "a")
        config.write("NESSUS_SECRET_KEY", "s")

    def _sync(self, host_id=10, results_ok=True):
        routes = {
            "/scans": {"scans": [{"id": 1, "status": "completed"}]},
            "/scans/1": _scan_detail(host_id),
        }
        if results_ok:
            routes["/scans/1/hosts/10"] = {"vulnerabilities": []}

        def fake_get(url, **kwargs):
            path = url[len(BASE):]
            if path not in routes:  # pragma: no cover - guards a typo'd route
                raise AssertionError(f"unexpected Nessus URL: {url}")
            return _FakeResponse(routes[path])

        with (
            patch("apps.vulns.scanners.nessus.requests.get", side_effect=fake_get),
            patch.object(NessusScanner, "_launch_pending_scans", return_value=None),
            patch.object(NessusScanner, "_poll_active_scans", return_value=None),
        ):
            return self.scanner.sync()

    def _rollup(self):
        summary = VulnSummary.objects.get(host=self.host)
        return (summary.critical, summary.high, summary.medium, summary.low,
                summary.info, summary.score)

    def test_failed_host_results_keep_the_stored_rollup(self):
        """The issue's repro: the per-host call fails on a host whose summary
        is the escalated roll-up of a Trivy finding, while the scan's own tally
        claims counts no finding here supports."""
        VulnFinding.objects.create(
            host=self.host, scanner=VulnScan.Scanner.TRIVY,
            plugin_id_or_oid="openssl:CVE-2024-0001", cve_id="CVE-2024-0001",
            severity=VulnFinding.Severity.CRITICAL, package_name="openssl",
            fixed_version="3.0.13", state=VulnFinding.State.OPEN,
            due_date=localdate() - timedelta(days=45),
        )
        # 1 Trivy critical, 45 days overdue: base weight 10 at the x4.0 band,
        # so a score of 60. The scan's own per-host tally claims SCAN_COUNTS
        # for this host, which no finding here supports.
        VulnSummary.objects.create(
            host=self.host, critical=1, score=60, overdue_count=1,
        )

        # The scan reports nothing usable for this host: it carries no host_id,
        # so there are no per-host results to read and only that tally is left.
        self._sync(host_id=None)

        # The roll-up that other scanners fed stands — 1 critical from Trivy,
        # its escalated score from the overdue curve — instead of being replaced
        # by Nessus's tally and jumping back on the next good sync.
        self.assertEqual(self._rollup(), (1, 0, 0, 0, 0, 60))
        summary = VulnSummary.objects.get(host=self.host)
        self.assertEqual(summary.overdue_count, 1)
        for field in SCAN_COUNTS:
            self.assertNotEqual(
                getattr(summary, field), SCAN_COUNTS.get(field),
            )

    def test_summary_without_findings_is_not_zeroed_by_a_failure(self):
        """A summary with no findings behind it is not flattened either: the
        counts stand until a sync that can read this scan's results."""
        VulnSummary.objects.create(
            host=self.host, critical=2, high=3, medium=4, low=5, info=6, score=42,
        )

        self._sync(results_ok=False)

        self.assertEqual(self._rollup(), (2, 3, 4, 5, 6, 42))

    def test_failure_still_stamps_the_scan_it_could_not_read(self):
        """Recency is not a count: the stamp is what keeps an old scan from
        being re-applied — over the counts its own results never filled in —
        once the per-host endpoint works again."""
        VulnSummary.objects.create(host=self.host, critical=2, score=42)

        self._sync(results_ok=False)

        summary = VulnSummary.objects.get(host=self.host)
        self.assertEqual(summary.scanner_scan_id, 1)
        self.assertEqual(summary.last_scan_at, datetime.fromtimestamp(T, tz=UTC))

    def test_host_without_a_host_id_keeps_the_rollup(self):
        """The same rule when the scan detail carries no ``host_id`` at all."""
        VulnSummary.objects.create(
            host=self.host, critical=2, high=3, medium=4, low=5, info=6, score=42,
        )

        self._sync(host_id=None)

        self.assertEqual(self._rollup(), (2, 3, 4, 5, 6, 42))

    def test_a_host_whose_results_failed_neither_counts_nor_alerts(self):
        """Its summary describes another scan than the one being read, so its
        unchanged counts are not a change to alert on and not a sync either."""
        with patch("apps.vulns.scanners.nessus._handle_vuln_alert") as alert:
            result = self._sync(results_ok=False)

        self.assertIn("synced 0 host summaries", result)
        self.assertEqual(alert.call_count, 0)

    def test_working_per_host_results_still_rewrite_the_summary(self):
        """The other branch is untouched: the scan's findings are reconciled
        and the roll-up recomputed from them, counts included."""
        VulnSummary.objects.create(
            host=self.host, critical=2, high=3, medium=4, low=5, info=6, score=42,
        )

        result = self._sync()

        self.assertIn("synced 1 host summaries", result)
        summary = VulnSummary.objects.get(host=self.host)
        # The scan reported no vulnerabilities at all, so the roll-up is empty.
        self.assertEqual(self._rollup(), (0, 0, 0, 0, 0, 100))
        self.assertEqual(summary.scanner_scan_id, 1)
