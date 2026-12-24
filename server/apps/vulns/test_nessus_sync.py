"""Nessus sync must apply each completed scan once, oldest scan first.

GitHub #111. Vigil creates a new Nessus scan per request, so a host ends up
covered by several completed scans at once. ``sync()`` reconciled every host
inside its walk over an unordered list of completed scans, which let the
*last-processed* scan win regardless of age: an older scan marked the newer
one's findings FIXED and vuln alerts flip-flopped on every cycle.

The issue's repro is two completed scans of one host listed newest-first — the
newer scan finds plugin 222, the older finds plugin 111 — and the result used
to be ``{'111': 'open', '222': 'fixed'}``.
"""
from datetime import UTC, datetime
from unittest import mock

from django.test import TestCase
from django.utils.timezone import now

from apps.hosts.models import Host

from .models import VulnFinding, VulnScan, VulnSummary
from .scanners.nessus import NessusScanner
from .scoring import recompute_summary

BASE = "https://nessus.test:8834"
IP = "10.20.30.40"
NESSUS_HOST_ID = 7

OLDER_SCAN_ID = 101
NEWER_SCAN_ID = 202
UNDATED_SCAN_ID = 303
OLDER_TS = int(datetime(2026, 11, 1, 9, 0, tzinfo=UTC).timestamp())
NEWER_TS = int(datetime(2026, 11, 20, 9, 0, tzinfo=UTC).timestamp())


def _scan_entry(scan_id, scan_end=None):
    entry = {"id": scan_id, "status": "completed"}
    if scan_end is not None:
        entry["scan_end"] = scan_end
    return entry


def _scan_detail(scan_id, scan_end=None):
    """The scan's own record: one host, with its Nessus-side host id."""
    info = {"status": "completed"}
    if scan_end is not None:
        info["scan_end"] = scan_end
    return {
        "info": info,
        "hosts": [{"host_id": NESSUS_HOST_ID, "hostname": IP,
                   "critical": 0, "high": 1, "medium": 0, "low": 0, "info": 0}],
    }


def _findings(*plugins):
    return {
        "vulnerabilities": [
            {"plugin_id": plugin, "severity": 3, "plugin_name": f"plugin {plugin}"}
            for plugin in plugins
        ]
    }


def _scan_url(scan_id):
    return f"{BASE}/scans/{scan_id}"


def _per_host(scan_id):
    return f"{_scan_url(scan_id)}/hosts/{NESSUS_HOST_ID}"


class _Resp:
    def __init__(self, payload):
        self._payload = payload

    def raise_for_status(self):
        return None

    def json(self):
        return self._payload


class NessusSyncTests(TestCase):
    """``sync()`` driven against a stubbed Nessus REST API."""

    def setUp(self):
        self.host = Host.objects.create(
            hostname="nessus-target", agent_token="n" * 32,
            status=Host.Status.ONLINE, ip_address=IP,
        )
        self.requests = []

    def sync(self, scans, scan_details, host_findings):
        """One sync cycle. A scan missing from ``host_findings`` fails that
        call, standing in for a hiccup on the per-host endpoint."""

        def fake_get(url, headers=None, verify=None, timeout=None):
            self.requests.append(url)
            if url == f"{BASE}/scans":
                return _Resp({"scans": scans})
            if url in scan_details:
                return _Resp(scan_details[url])
            if url in host_findings:
                return _Resp(host_findings[url])
            raise AssertionError(f"unexpected Nessus URL: {url}")

        settings = {
            "NESSUS_URL": BASE,
            "NESSUS_ACCESS_KEY": "a",
            "NESSUS_SECRET_KEY": "b",
            "NESSUS_VERIFY_SSL": False,
        }
        for target, replacement in (
            ("requests.get", fake_get),
            ("setting", settings.get),
        ):
            patch = mock.patch(f"apps.vulns.scanners.nessus.{target}", replacement)
            patch.start()
            self.addCleanup(patch.stop)

        # The sync creates sentinel alert rules on first use; those side
        # effects are not what these tests are about.
        alerts = mock.patch("apps.vulns.scanners.nessus._handle_vuln_alert")
        alerts.start()
        self.addCleanup(alerts.stop)

        return NessusScanner().sync()

    def tracked_scan(self, scan_id):
        """A scan this Vigil created and already saw through to completion."""
        return VulnScan.objects.create(
            host=self.host, scanner=VulnScan.Scanner.NESSUS,
            state=VulnScan.State.COMPLETED, external_scan_id=str(scan_id),
            target=IP,
        )

    def states(self):
        return {
            finding.plugin_id_or_oid: finding.state
            for finding in VulnFinding.objects.filter(
                host=self.host, scanner=VulnScan.Scanner.NESSUS,
            )
        }

    def stamp_as_scanned_by_trivy(self):
        """What a Trivy ingest leaves behind: the summary stamped as scanned.

        :meth:`TrivyScanner.ingest_report` writes ``last_scan_at`` and nothing
        on the scan records — reproducing that here keeps the test about which
        column Nessus is allowed to consult.
        """
        summary, _ = VulnSummary.objects.get_or_create(host=self.host)
        recompute_summary(self.host)
        summary.last_scan_at = now()
        summary.save(update_fields=["last_scan_at"])


class TwoCompletedScansTests(NessusSyncTests):
    """Two completed scans of one host, listed newest-first by Nessus."""

    def setUp(self):
        super().setUp()
        self.tracked_scan(NEWER_SCAN_ID)
        self.tracked_scan(OLDER_SCAN_ID)

    def _sync_both_scans(self):
        # Listed newest-first: the order that made the old code apply the
        # older scan last.
        return self.sync(
            scans=[_scan_entry(NEWER_SCAN_ID, NEWER_TS),
                   _scan_entry(OLDER_SCAN_ID, OLDER_TS)],
            scan_details={_scan_url(NEWER_SCAN_ID): _scan_detail(NEWER_SCAN_ID, NEWER_TS),
                          _scan_url(OLDER_SCAN_ID): _scan_detail(OLDER_SCAN_ID, OLDER_TS)},
            host_findings={_per_host(NEWER_SCAN_ID): _findings(222),
                           _per_host(OLDER_SCAN_ID): _findings(111)},
        )

    def test_the_newer_scan_of_a_host_decides_open_and_fixed(self):
        self._sync_both_scans()
        self.assertEqual(
            self.states(),
            {"222": VulnFinding.State.OPEN, "111": VulnFinding.State.FIXED},
        )

    def test_the_newest_scan_is_applied_last(self):
        self._sync_both_scans()
        applied = [url for url in self.requests if "/hosts/" in url]
        self.assertEqual(
            applied, [_per_host(OLDER_SCAN_ID), _per_host(NEWER_SCAN_ID)],
        )

    def test_the_newest_scan_owns_the_summary_stamp(self):
        self._sync_both_scans()
        summary = self.host.vuln_summary
        self.assertEqual(summary.scanner_scan_id, NEWER_SCAN_ID)
        self.assertEqual(summary.high, 1)


class AlreadyAppliedTests(TwoCompletedScansTests):
    """A scan whose findings are already in is not applied a second time."""

    def test_a_second_sync_changes_nothing(self):
        self._sync_both_scans()
        first_states = self.states()
        summary = self.host.vuln_summary
        stamp = (summary.last_scan_at, summary.scanner_scan_id)

        self._sync_both_scans()

        self.assertEqual(self.states(), first_states)
        summary.refresh_from_db()
        self.assertEqual(
            (summary.last_scan_at, summary.scanner_scan_id), stamp,
        )

    def test_an_applied_scan_is_never_reapplied(self):
        """Not even the older one, on the cycle where it lost: running it
        again would reopen the finding the newer scan fixed."""
        self._sync_both_scans()
        first_sync = list(self.requests)

        self._sync_both_scans()

        self.assertEqual(
            [url for url in self.requests[len(first_sync):] if "/hosts/" in url],
            [],
        )


class NewerScanAfterOlderTests(TwoCompletedScansTests):
    """The ordinary case: each scan request adds one more completed scan."""

    def test_a_newer_nessus_scan_applies_after_an_older_one_was_applied(self):
        older = self.tracked_scan(OLDER_SCAN_ID)
        self.sync(
            scans=[_scan_entry(OLDER_SCAN_ID, OLDER_TS)],
            scan_details={_scan_url(OLDER_SCAN_ID): _scan_detail(OLDER_SCAN_ID, OLDER_TS)},
            host_findings={_per_host(OLDER_SCAN_ID): _findings(111)},
        )
        older.refresh_from_db()
        self.assertIsNotNone(older.ingested_at)

        self._sync_both_scans()
        self.assertEqual(
            self.states(),
            {"222": VulnFinding.State.OPEN, "111": VulnFinding.State.FIXED},
        )


class OtherEngineTests(TwoCompletedScansTests):
    """A Trivy scan must not silence the Nessus scans that follow it.

    Trivy stamps ``VulnSummary.last_scan_at`` on every ingest, so a sync that
    skipped scans older than that column would never again apply any Nessus
    scan of a host anyone has run Trivy against.
    """

    def test_a_trivy_stamp_does_not_stop_a_nessus_scan_applying(self):
        self.stamp_as_scanned_by_trivy()
        self.sync(
            scans=[_scan_entry(NEWER_SCAN_ID, NEWER_TS)],
            scan_details={_scan_url(NEWER_SCAN_ID): _scan_detail(NEWER_SCAN_ID, NEWER_TS)},
            host_findings={_per_host(NEWER_SCAN_ID): _findings(222)},
        )
        self.assertEqual(self.states(), {"222": VulnFinding.State.OPEN})

    def test_a_newer_nessus_scan_applies_after_both_engines_have_scanned(self):
        older = self.tracked_scan(OLDER_SCAN_ID)
        self.sync(
            scans=[_scan_entry(OLDER_SCAN_ID, OLDER_TS)],
            scan_details={_scan_url(OLDER_SCAN_ID): _scan_detail(OLDER_SCAN_ID, OLDER_TS)},
            host_findings={_per_host(OLDER_SCAN_ID): _findings(111)},
        )
        older.refresh_from_db()
        self.assertIsNotNone(older.ingested_at)

        # Trivy runs on the host, stamping the summary with today — much newer
        # than either Nessus scan's end time.
        self.stamp_as_scanned_by_trivy()

        self._sync_both_scans()
        self.assertEqual(
            self.states(),
            {"222": VulnFinding.State.OPEN, "111": VulnFinding.State.FIXED},
        )


class UndatedScanTests(NessusSyncTests):
    """What the order does with a scan whose end time Nessus did not report."""

    def test_a_scan_without_an_end_time_is_applied_before_dated_scans(self):
        undated = self.tracked_scan(UNDATED_SCAN_ID)
        self.tracked_scan(NEWER_SCAN_ID)
        self.sync(
            # Listed so the undated scan would be applied last if the order
            # came from the API.
            scans=[_scan_entry(NEWER_SCAN_ID, NEWER_TS), _scan_entry(UNDATED_SCAN_ID)],
            scan_details={_scan_url(NEWER_SCAN_ID): _scan_detail(NEWER_SCAN_ID, NEWER_TS),
                          _scan_url(UNDATED_SCAN_ID): _scan_detail(UNDATED_SCAN_ID)},
            host_findings={_per_host(NEWER_SCAN_ID): _findings(222),
                           _per_host(UNDATED_SCAN_ID): _findings(111)},
        )
        undated.refresh_from_db()
        self.assertIsNotNone(undated.ingested_at)
        self.assertEqual(
            self.states(),
            {"222": VulnFinding.State.OPEN, "111": VulnFinding.State.FIXED},
        )


class UnappliedScanTests(NessusSyncTests):
    """A scan whose findings never landed must stay applyable."""

    def test_failed_findings_ingest_leaves_the_scan_unapplied(self):
        tracked = self.tracked_scan(NEWER_SCAN_ID)
        # No per-host entry: that call fails, so no findings are written and
        # the summary falls back to the scan's own counts. The pair must stay
        # unrecorded — a stamp would tell the next cycle this host is done and
        # leave it pinned at a partial scan.
        self.sync(
            scans=[_scan_entry(NEWER_SCAN_ID, NEWER_TS)],
            scan_details={_scan_url(NEWER_SCAN_ID): _scan_detail(NEWER_SCAN_ID, NEWER_TS)},
            host_findings={},
        )
        tracked.refresh_from_db()
        self.assertIsNone(tracked.ingested_at)

    def test_a_scan_with_no_local_row_is_still_reconciled(self):
        """A scan started outside Vigil has no VulnScan row here, so there is
        nothing to record it against. Applying it is still what the host
        needs."""
        self.sync(
            scans=[_scan_entry(NEWER_SCAN_ID, NEWER_TS)],
            scan_details={_scan_url(NEWER_SCAN_ID): _scan_detail(NEWER_SCAN_ID, NEWER_TS)},
            host_findings={_per_host(NEWER_SCAN_ID): _findings(222)},
        )
        self.assertEqual(self.states(), {"222": VulnFinding.State.OPEN})


class UntrackedOlderScanTests(NessusSyncTests):
    """An older scan started inside Nessus has no row here, so it is applied
    again every cycle. The newer, tracked scan must then be applied after it
    again too, or the older one reopens what the newer one fixed."""

    def test_an_untracked_older_scan_does_not_win_on_the_next_cycle(self):
        self.tracked_scan(NEWER_SCAN_ID)
        for _ in range(2):
            self.sync(
                scans=[_scan_entry(NEWER_SCAN_ID, NEWER_TS),
                       _scan_entry(OLDER_SCAN_ID, OLDER_TS)],
                scan_details={_scan_url(NEWER_SCAN_ID): _scan_detail(NEWER_SCAN_ID, NEWER_TS),
                              _scan_url(OLDER_SCAN_ID): _scan_detail(OLDER_SCAN_ID, OLDER_TS)},
                host_findings={_per_host(NEWER_SCAN_ID): _findings(222),
                               _per_host(OLDER_SCAN_ID): _findings(111)},
            )
            self.assertEqual(
                self.states(),
                {"222": VulnFinding.State.OPEN, "111": VulnFinding.State.FIXED},
            )
