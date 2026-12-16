"""Every per-host endpoint must respect site scope, not just authentication.

The host *list* has always been narrowed by site. The per-host reads and writes
behind it were not, so an operator confined to one site could read another
site's metrics, containers and inventory — and approve, reboot, re-tag or
re-firewall its machines — simply by knowing an id. Sites is the feature whose
entire value is that this does not happen.

Out of scope answers 404 rather than 403 throughout: a 403 confirms the host
exists somewhere the caller cannot see.
"""

import re
from pathlib import Path

from django.conf import settings
from django.contrib.auth import get_user_model
from django.test import TestCase
from django.utils.timezone import now
from unittest.mock import patch

from apps.hosts.models import Host

#: Modules holding endpoints that take a host id.
PER_HOST_VIEW_MODULES = (
    "apps/hosts/views",  # a package: every module in it
    "apps/metrics/views.py",
    "apps/vulns/views.py",
    "apps/aisuggest/views.py",
    "apps/statuspage/views.py",
)


class PerHostLookupsAreScopedTests(TestCase):
    def test_no_per_host_view_looks_a_host_up_unscoped(self):
        """A direct Host.objects.get(pk=host_id) skips the scope check."""
        offenders = []
        for rel in PER_HOST_VIEW_MODULES:
            base = Path(settings.BASE_DIR) / rel
            paths = sorted(base.glob("*.py")) if base.is_dir() else [base]
            lines = [(path, n, line) for path in paths
                     for n, line in enumerate(path.read_text().splitlines(), 1)]
            for path, n, line in lines:
                if re.search(r"Host\.objects\.get\(\s*(pk|id)\s*=\s*host_id", line) or \
                   re.search(r"get_object_or_404\(\s*Host\s*,\s*(pk|id)\s*=\s*host_id", line):
                    offenders.append(f"{path.relative_to(settings.BASE_DIR)}:{n}: {line.strip()}")
        self.assertEqual(
            offenders, [],
            "look the host up with scoping.visible_host(request.user, host_id) "
            "so a scoped operator cannot reach it by id:\n  " + "\n  ".join(offenders))

    def test_the_helper_treats_missing_and_invisible_alike(self):
        from vigil import scoping

        user = get_user_model().objects.create_user("scoped", password="pw")
        host = Host.objects.create(hostname="h", ip_address="10.99.0.2",
                                   agent_token="t", status=Host.Status.ONLINE)
        self.assertIsNotNone(scoping.visible_host(user, host.id))
        with patch("vigil.scoping.host_in_scope", return_value=False):
            self.assertIsNone(scoping.visible_host(user, host.id))
        self.assertIsNone(scoping.visible_host(user, "00000000-0000-0000-0000-000000000000"))


class OutOfScopeHostIsInvisibleTests(TestCase):
    """Drive the real endpoints with scope denied and assert none leaks."""

    def setUp(self):
        self.user = get_user_model().objects.create_user(
            "op", password="pw", is_staff=True, is_superuser=True)
        self.client.force_login(self.user)
        self.host = Host.objects.create(
            hostname="secret", ip_address="10.99.0.3", agent_token="tok",
            status=Host.Status.ONLINE, mode="managed")

    def _urls(self):
        h = self.host.id
        return [
            ("GET", f"/api/v1/hosts/{h}/"),
            ("GET", f"/api/v1/hosts/{h}/inventory/"),
            ("GET", f"/api/v1/hosts/{h}/containers/"),
            ("GET", f"/api/v1/hosts/{h}/firewall/"),
            ("GET", f"/api/v1/metrics/{h}/cpu/usage_percent/"),
            ("GET", f"/api/v1/vulns/history/{h}/"),
            ("GET", f"/api/v1/status-pages/uptime/{h}/"),
            ("POST", f"/api/v1/hosts/{h}/approve/"),
            ("POST", f"/api/v1/hosts/{h}/reject/"),
            ("POST", f"/api/v1/hosts/{h}/poll/"),
        ]

    def test_every_per_host_endpoint_hides_a_host_out_of_scope(self):
        leaked = []
        with patch("vigil.scoping.host_in_scope", return_value=False):
            for method, url in self._urls():
                resp = (self.client.get(url) if method == "GET"
                        else self.client.post(url, {}, content_type="application/json"))
                # 404 is the required answer; 402/403 from a licence or role gate
                # that runs first is acceptable — it leaks nothing either.
                if resp.status_code not in (401, 402, 403, 404):
                    leaked.append(f"{method} {url} -> {resp.status_code}")
        self.assertEqual(leaked, [], "reachable despite being out of scope:\n  "
                         + "\n  ".join(leaked))

    def test_the_same_endpoints_work_when_the_host_is_in_scope(self):
        """The guard above would also pass if everything were simply broken."""
        ok = 0
        for method, url in self._urls():
            if method != "GET":
                continue
            resp = self.client.get(url)
            if resp.status_code == 200:
                ok += 1
        self.assertGreater(ok, 3, "in-scope reads are not working; the scoping "
                                  "test above proves nothing")


class PerHostRoleMatrixTests(TestCase):
    """What each role may do to a host, stated once, in a table.

    Five of these endpoints had no role check at all, and two were gated by
    TOTP alone — which proves who is asking, never that they may. A viewer with
    2FA enrolled could replace an agent's binary.
    """

    #: (method, path suffix, admin, operator, viewer). A tuple of statuses means
    #: any of them is an acceptable "allowed" answer — several of these fail
    #: later for reasons that are not about authorization (no TOTP supplied, no
    #: agent binaries built) and that is fine: the test is about who gets past
    #: the gate, not what happens after.
    ALLOWED = (200, 201, 202, 204, 400, 401, 404, 409, 503)
    DENIED = (403,)

    MATRIX = (
        ("GET",   "",                   "allow", "allow", "allow"),
        ("GET",   "inventory/",         "allow", "allow", "allow"),
        ("GET",   "containers/",        "allow", "allow", "allow"),
        ("GET",   "firewall/",          "allow", "allow", "allow"),
        ("PATCH", "tags/",              "allow", "allow", "deny"),
        ("POST",  "update-agent/",      "allow", "deny",  "deny"),
        ("POST",  "firewall/apply/",    "allow", "deny",  "deny"),
        # Deliberately open: neither changes anything durable, and a viewer
        # asking "refresh and look again" is a support workflow, not a risk.
        ("POST",  "poll/",              "allow", "allow", "allow"),
        # Queues a read task. It changes nothing on the host, but queuing a
        # task at all needs tasks:run, which a viewer never holds — the same
        # check the deploy endpoints make (apps/tasks/authz.py).
        ("POST",  "firewall/refresh/",  "allow", "allow", "deny"),
    )

    def setUp(self):
        from apps.accounts.models import Role, UserProfile

        self.host = Host.objects.create(
            hostname="matrix", ip_address="10.98.0.2", agent_token="tk",
            status=Host.Status.ONLINE, mode="managed")
        self.users = {}
        for label, role in (("admin", Role.ADMIN), ("operator", Role.OPERATOR),
                            ("viewer", Role.VIEWER)):
            user = get_user_model().objects.create_user(label, password="pw")
            UserProfile.objects.create(user=user, role=role)
            self.users[label] = user

    def _call(self, user, method, suffix):
        self.client.force_login(user)
        url = f"/api/v1/hosts/{self.host.id}/{suffix}"
        if method == "GET":
            return self.client.get(url)
        if method == "PATCH":
            return self.client.patch(url, {"tags": ["x"]},
                                     content_type="application/json")
        return self.client.post(url, {}, content_type="application/json")

    def test_each_role_gets_what_the_matrix_says(self):
        wrong = []
        for method, suffix, *expected in self.MATRIX:
            for label, want in zip(("admin", "operator", "viewer"), expected):
                code = self._call(self.users[label], method, suffix).status_code
                ok = code in (self.ALLOWED if want == "allow" else self.DENIED)
                if not ok:
                    wrong.append(f"{label:8} {method:5} {suffix or '<detail>':18} "
                                 f"-> {code} (wanted {want})")
        self.assertEqual(wrong, [], "authorization does not match the matrix:\n  "
                         + "\n  ".join(wrong))

    def test_a_viewer_cannot_retag_a_host(self):
        """Tags decide wave membership and playbook targeting, so retagging is
        a way to get work run on a machine."""
        before = list(self.host.tags or [])
        self._call(self.users["viewer"], "PATCH", "tags/")
        self.host.refresh_from_db()
        self.assertEqual(self.host.tags, before)

    def test_a_viewer_cannot_replace_an_agent_binary_even_with_a_totp_code(self):
        from apps.accounts.models import UserProfile
        from apps.accounts.totp import generate_secret

        profile = UserProfile.objects.get(user=self.users["viewer"])
        profile.totp_secret = generate_secret()
        profile.totp_confirmed_at = now()
        profile.save()
        resp = self._call(self.users["viewer"], "POST", "update-agent/")
        self.assertEqual(resp.status_code, 403)

    def test_a_viewer_queues_nothing_on_a_host(self):
        from apps.tasks.models import Task

        self._call(self.users["viewer"], "POST", "firewall/refresh/")
        self.assertFalse(Task.objects.filter(host=self.host).exists())
