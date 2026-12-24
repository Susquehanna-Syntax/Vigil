"""Monitor empty state (GitHub #81 phase 2): with several hosts the page lists
up to 8 of them — pinned for this user first, then most recently seen — each
one a button that opens that host. With exactly one host, the page carries a
data-autoselect-host id so vigil-monitor.js opens it directly. With none, the
original text stands unchanged."""

import re
from datetime import timedelta

from django.contrib.auth import get_user_model
from django.test import TestCase
from django.utils import timezone

from apps.hosts.models import Host, HostPin


def _host(hostname, **kwargs):
    kwargs.setdefault("os", "linux")
    kwargs.setdefault("status", Host.Status.ONLINE)
    kwargs.setdefault("mode", Host.Mode.MONITOR)
    return Host.objects.create(
        hostname=hostname, agent_token=f"tok-{hostname}" + "a" * 28, **kwargs)


class MonitorEmptyStateTests(TestCase):
    def setUp(self):
        self.user = get_user_model().objects.create_user("mon-empty", password="x")
        self.client.force_login(self.user)

    def _page(self):
        resp = self.client.get("/")
        self.assertEqual(resp.status_code, 200)
        return resp.content.decode()

    def _empty_block(self, html):
        start = html.index('id="monitor-empty"')
        return html[start:html.index('id="monitor-content"', start)]

    def _listed_ids(self, block):
        return re.findall(r'class="monitor-empty-host"[^>]*data-host-id="([^"]+)"', block)

    def test_empty_state_lists_hosts(self):
        hosts = [_host("alpha-one"), _host("bravo-two"), _host("charlie-three")]
        block = self._empty_block(self._page())
        self.assertIn('class="monitor-empty-hosts"', block)
        for h in hosts:
            self.assertIn(f'data-host-id="{h.id}"', block)
            self.assertIn(f">{h.hostname}</", block)

    def test_pinned_hosts_come_first(self):
        now = timezone.now()
        recent = _host("recent-host", last_checkin=now)
        middle = _host("middle-host", last_checkin=now - timedelta(minutes=5))
        oldest = _host("pinned-old", last_checkin=now - timedelta(hours=1))
        HostPin.objects.create(user=self.user, host=oldest)
        block = self._empty_block(self._page())
        self.assertEqual(self._listed_ids(block),
                         [str(oldest.id), str(recent.id), str(middle.id)])

    def test_single_host_autoselects(self):
        host = _host("only-host")
        html = self._page()
        match = re.search(r'<section id="page-monitor"[^>]*data-autoselect-host="([^"]+)"', html)
        self.assertIsNotNone(match)
        self.assertEqual(match.group(1), str(host.id))
        # Two hosts is no longer "the only host".
        _host("second-host")
        self.assertNotIn("data-autoselect-host", self._page())

    def test_more_than_eight_shows_overflow_note(self):
        for i in range(10):
            _host(f"many-host-{i:02d}")
        block = self._empty_block(self._page())
        self.assertEqual(len(self._listed_ids(block)), 8)
        self.assertIn("and 2 more", block)
        self.assertIn("use Select Host", block)

    def test_no_hosts_keeps_original_text(self):
        html = self._page()
        block = self._empty_block(html)
        self.assertIn("Select a host to monitor", block)
        self.assertIn("Pick a host from the bar above, or pin your favorites for quick access.", block)
        self.assertNotIn("monitor-empty-host", block)
        self.assertNotIn("data-autoselect-host", html)

    def test_a_host_waiting_for_approval_is_not_offered(self):
        approved = _host("approved-one")
        _host("waiting", status=Host.Status.PENDING)
        html = self._page()
        self.assertEqual(self._listed_ids(self._empty_block(html)), [str(approved.id)])
        self.assertIn(f'data-autoselect-host="{approved.id}"', html)

    def test_hostname_is_escaped(self):
        _host("<b>x</b>")
        block = self._empty_block(self._page())
        self.assertIn("&lt;b&gt;x&lt;/b&gt;", block)
        self.assertNotIn("<b>x</b>", block)
