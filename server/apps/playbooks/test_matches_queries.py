"""Matching a playbook against the fleet must not query per host (#124).

``Playbook.matches()`` read the playbook's target rows and the host's tag rows
from the database on every call, ignoring the ``tag_rows`` prefetch in
``_candidate_hosts()``, which cost 2N+3 queries per playbook.
"""

from django.contrib.auth import get_user_model
from django.db import connection
from django.test import TestCase
from django.test.utils import CaptureQueriesContext

from apps.baselines.apply import _due, set_auto_enroll
from apps.baselines.models import Baseline
from apps.hosts.models import Host
from apps.playbooks.models import Playbook
from vigil.scoping import system


def _host(name, tags):
    return Host.objects.create(
        hostname=name, ip_address=f"10.40.0.{abs(hash(name)) % 250 + 1}",
        agent_token=f"tok-{name}", tags=tags, mode="managed",
        status=Host.Status.ONLINE)


class MatchQueryCountTests(TestCase):
    def setUp(self):
        scope = system(reason="test: counts what one reconcile pass reads")
        scope.__enter__()
        self.addCleanup(scope.__exit__, None, None, None)
        self.admin = get_user_model().objects.create_user(
            username="admin", password="pw", is_staff=True, is_superuser=True)

    def _playbook(self, tags, **kw):
        return Playbook.objects.create(
            name=kw.pop("name", "P"), created_by=self.admin, target_tags=tags, **kw)

    def _awaiting_cost(self, book):
        set_auto_enroll(book, True)
        baseline = Baseline.objects.get()  # a fresh instance, as a sweep has
        with CaptureQueriesContext(connection) as ctx:
            names = sorted(h.hostname for h, _ in _due(baseline))
        return len(ctx.captured_queries), names

    def test_cost_does_not_grow_with_the_fleet(self):
        _host("a0", ["prod"])
        _host("x0", ["dev"])
        book = self._playbook(["prod"])
        small, names = self._awaiting_cost(book)
        self.assertEqual(names, ["a0"])
        for i in range(1, 11):
            _host(f"a{i}", ["prod"])
            _host(f"x{i}", ["dev"])
        large, names = self._awaiting_cost(book)
        self.assertEqual(len(names), 11)
        self.assertEqual(large, small)

    def test_retargeting_a_saved_playbook_takes_effect_at_once(self):
        _host("p", ["prod"])
        dev = _host("d", ["dev"])
        book = self._playbook(["prod"])
        self.assertFalse(book.matches(dev))
        book.target_tags = ["dev"]
        book.save()
        self.assertTrue(book.matches(Host.objects.get(pk=dev.pk)))

    def test_an_unsaved_playbook_compares_its_strings(self):
        host = _host("p", ["Prod"])
        book = Playbook(name="U", created_by=self.admin, target_tags=["prod"])
        self.assertTrue(book.matches(host))

    def test_case_variants_are_one_tag(self):
        host = _host("p", ["PROD"])
        self.assertTrue(self._playbook(["prod"]).matches(host))

    def test_no_target_tags_matches_every_host(self):
        host = _host("p", [])
        self.assertTrue(self._playbook([]).matches(host))
