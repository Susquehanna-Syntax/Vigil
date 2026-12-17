"""Scoped alert rules (issue #96): target_tags, target_site_id, target_hosts.

A rule with no scope is exactly today's rule — every online host; the scope
fields only ever narrow it. A host that leaves a rule's scope while its alert
is FIRING has that alert auto-resolved on the pass that notices it.
"""
from datetime import timedelta
from unittest.mock import patch

from django.contrib.auth import get_user_model
from django.test import TestCase
from django.utils.timezone import now
from rest_framework.test import APIClient

from apps.accounts.models import Role, UserProfile
from apps.hosts.models import Host
from apps.metrics.models import MetricPoint
from vigil import scoping
from vigil.testsupport import requires_business

from .models import Alert, AlertRule
from .tasks import evaluate_alert_rules, hosts_in_scope

INDEX = "/api/v1/alerts/rules/"


def _detail(rule_id):
    return f"{INDEX}{rule_id}/"


def _host(name="box", **kw):
    return Host.objects.create(
        hostname=name, ip_address=f"10.11.{len(name) % 200}.3",
        agent_token=f"tok-{name}" + "0" * 24,
        mode="managed", status=Host.Status.ONLINE, **kw)


def _user(name, role):
    user = get_user_model().objects.create_user(name, password="pw")
    UserProfile.objects.create(user=user, role=role)
    return user


def _rule_body(**extra):
    body = {"name": "Busy disk", "category": "disk", "metric": "usage_percent",
            "operator": "gt", "threshold": 90.0, "severity": "warning"}
    body.update(extra)
    return body


class HostsInScopeTests(TestCase):
    """The helper is the single scope predicate the evaluator uses."""

    def setUp(self):
        self.db = _host("db-1", tags=["db"])
        self.web = _host("web-1", tags=["web"])

    def _rule(self, **kw):
        defaults = dict(name="r", category="disk", metric="usage_percent",
                        operator="gt", threshold=90.0, severity="warning")
        defaults.update(kw)
        return AlertRule.objects.create(**defaults)

    def _in_scope(self, rule, hosts):
        scoping.prime_site_ids(list(hosts))
        return {h.pk for h in hosts_in_scope(rule, hosts)}

    def test_empty_scope_matches_every_host(self):
        self.assertEqual(self._in_scope(self._rule(), [self.db, self.web]),
                         {self.db.pk, self.web.pk})

    def test_target_tags_match_any_tag_case_insensitively(self):
        rule = self._rule(target_tags=["DB"])
        self.assertEqual(self._in_scope(rule, [self.db, self.web]), {self.db.pk})

    def test_target_hosts_restricts_to_named_hosts(self):
        rule = self._rule()
        rule.target_hosts.add(self.web)
        self.assertEqual(self._in_scope(rule, [self.db, self.web]), {self.web.pk})

    @requires_business
    def test_target_site_id_excludes_another_sites_host(self):
        from apps_business.sites.models import HostSiteAssignment, Site

        site = Site.objects.create(name="North", slug="north-scope")
        HostSiteAssignment.objects.create(host=self.db, site=site)
        rule = self._rule(target_site_id=site.pk)
        self.assertEqual(self._in_scope(rule, [self.db, self.web]), {self.db.pk})


class ScopeEvaluationTests(TestCase):
    """The evaluator fires a scoped rule only in scope, and resolves on exit."""

    def setUp(self):
        AlertRule.objects.update(enabled=False)
        self.db = _host("db-1", tags=["db"])
        self.web = _host("web-1", tags=["web"])

    def _rule(self, **kw):
        defaults = dict(name="Busy disk", category="disk", metric="usage_percent",
                        operator="gt", threshold=90.0, severity="warning",
                        enabled=True, duration_seconds=0)
        defaults.update(kw)
        return AlertRule.objects.create(**defaults)

    def _breach(self, host):
        MetricPoint.objects.create(host=host, time=now(), category="disk",
                                   metric="usage_percent", value=97.0)

    def _evaluate(self):
        with patch("apps.alerts.tasks.dispatch_alert_notification") as notify:
            evaluate_alert_rules()
        return notify

    def _firing_hosts(self, rule):
        return {a.host_id for a in
                Alert.objects.filter(rule=rule, state=Alert.State.FIRING)}

    def test_a_tagged_rule_never_fires_for_an_untagged_host(self):
        rule = self._rule(target_tags=["db"])
        self._breach(self.db)
        self._breach(self.web)
        self._evaluate()
        self.assertEqual(self._firing_hosts(rule), {self.db.pk})

    def test_named_hosts_scope_fires_only_for_those_hosts(self):
        rule = self._rule()
        rule.target_hosts.add(self.web)
        self._breach(self.db)
        self._breach(self.web)
        self._evaluate()
        self.assertEqual(self._firing_hosts(rule), {self.web.pk})

    def test_empty_scope_still_matches_every_host(self):
        rule = self._rule()
        self._breach(self.db)
        self._breach(self.web)
        self._evaluate()
        self.assertEqual(self._firing_hosts(rule), {self.db.pk, self.web.pk})

    def test_a_firing_alert_auto_resolves_when_its_host_leaves_scope(self):
        rule = self._rule(target_tags=["db"])
        self._breach(self.db)
        self._evaluate()
        alert = Alert.objects.get(rule=rule)
        self.assertEqual(alert.state, Alert.State.FIRING)

        self.db.tags = ["retired"]
        self.db.save(update_fields=["tags"])
        notify = self._evaluate()

        alert.refresh_from_db()
        self.assertEqual(alert.state, Alert.State.RESOLVED)
        self.assertIsNotNone(alert.resolved_at)
        self.assertIn("resolved", {c.kwargs.get("event") for c in notify.call_args_list})

        # Leaving scope is not a recovery followed by a new breach: it must
        # not re-fire on the next pass either.
        self._evaluate()
        alert.refresh_from_db()
        self.assertEqual(alert.state, Alert.State.RESOLVED)

    def test_an_acknowledged_alert_also_resolves_when_its_host_leaves_scope(self):
        """Nothing else would ever close it: the evaluator no longer visits
        a host outside the rule's scope."""
        rule = self._rule(target_tags=["db"])
        self._breach(self.db)
        self._evaluate()
        Alert.objects.filter(rule=rule).update(state=Alert.State.ACKNOWLEDGED)
        self.db.tags = ["retired"]
        self.db.save(update_fields=["tags"])
        self._evaluate()
        alert = Alert.objects.get(rule=rule)
        self.assertEqual(alert.state, Alert.State.RESOLVED)


@requires_business
class RuleApiScopeTests(TestCase):
    def setUp(self):
        self.client = APIClient()
        self.admin = _user("scope-admin", Role.ADMIN)
        self.client.force_authenticate(self.admin)

    def test_create_persists_and_returns_the_scope_fields(self):
        answer = self.client.post(INDEX, _rule_body(
            target_tags=["db"], target_hosts=[str(_host("named").id)]), format="json")
        self.assertEqual(answer.status_code, 201, answer.content)
        body = answer.json()
        self.assertEqual(body["target_tags"], ["db"])
        self.assertEqual(len(body["target_hosts"]), 1)
        self.assertIsNone(body["target_site_id"])

    def test_update_narrows_the_scope(self):
        created = self.client.post(INDEX, _rule_body(), format="json").json()
        answer = self.client.patch(_detail(created["id"]),
                                   {"target_tags": ["db"]}, format="json")
        self.assertEqual(answer.status_code, 200, answer.content)
        self.assertEqual(answer.json()["target_tags"], ["db"])

    def test_a_host_the_caller_cannot_see_is_rejected(self):
        answer = self.client.post(INDEX, _rule_body(target_hosts=[
            "11111111-1111-1111-1111-111111111111"]), format="json")
        self.assertEqual(answer.status_code, 400, answer.content)
        self.assertIn("Unknown host", answer.json()["error"])

    def test_a_site_the_caller_cannot_see_is_rejected(self):
        from apps_business.sites.models import Site, UserSiteRole

        mine = Site.objects.create(name="Mine2", slug="mine2-scope")
        theirs = Site.objects.create(name="Theirs2", slug="theirs2-scope")
        site_admin = _user("site-admin2", Role.VIEWER)
        UserSiteRole.objects.create(user=site_admin, site=mine, role="admin")

        self.client.force_authenticate(site_admin)
        answer = self.client.post(INDEX, _rule_body(target_site_id=str(theirs.pk)),
                                  format="json")
        self.assertEqual(answer.status_code, 400, answer.content)
        self.assertIn("Unknown site", answer.json()["error"])

    def test_a_site_admin_cannot_point_a_rule_at_another_sites_host(self):
        from apps_business.sites.models import HostSiteAssignment, Site

        mine = Site.objects.create(name="Mine", slug="mine-scope")
        theirs = Site.objects.create(name="Theirs", slug="theirs-scope")
        site_admin = _user("site-admin", Role.VIEWER)
        from apps_business.sites.models import UserSiteRole

        UserSiteRole.objects.create(user=site_admin, site=mine, role="admin")
        foreign = _host("foreign-box")
        HostSiteAssignment.objects.create(host=foreign, site=theirs)

        self.client.force_authenticate(site_admin)
        answer = self.client.post(INDEX, _rule_body(target_hosts=[str(foreign.id)]),
                                  format="json")
        self.assertEqual(answer.status_code, 400, answer.content)
        self.assertIn("Unknown host", answer.json()["error"])

    def _site_admin(self, slug):
        from apps_business.sites.models import Site, UserSiteRole

        site = Site.objects.create(name=slug, slug=slug)
        user = _user(f"admin-{slug}", Role.VIEWER)
        UserSiteRole.objects.create(user=user, site=site, role="admin")
        return site, user

    def test_a_site_admin_may_not_write_an_install_wide_rule(self):
        """An unscoped rule pages every site; only an install admin makes one."""
        _site, user = self._site_admin("west-rules")
        self.client.force_authenticate(user)
        answer = self.client.post(INDEX, _rule_body(), format="json")
        self.assertEqual(answer.status_code, 403, answer.content)

    def test_a_site_admin_may_not_change_an_install_wide_rule(self):
        from .models import AlertRule

        shared = AlertRule.objects.create(name="shared", category="cpu", metric="cpu_percent",
                                          operator="gt", threshold=90, severity="warning")
        site, user = self._site_admin("west-rules2")
        self.client.force_authenticate(user)
        answer = self.client.patch(_detail(shared.id), {"threshold": 1000,
                                                        "target_site_id": str(site.pk)},
                                   format="json")
        self.assertEqual(answer.status_code, 403, answer.content)
        shared.refresh_from_db()
        self.assertEqual(shared.threshold, 90)

    def test_a_site_admin_writes_rules_pinned_to_their_own_site(self):
        site, user = self._site_admin("west-rules3")
        self.client.force_authenticate(user)
        answer = self.client.post(INDEX, _rule_body(target_site_id=str(site.pk)), format="json")
        self.assertEqual(answer.status_code, 201, answer.content)
        rid = answer.json()["id"]
        answer = self.client.patch(_detail(rid), {"threshold": 75}, format="json")
        self.assertEqual(answer.status_code, 200, answer.content)
        answer = self.client.patch(_detail(rid), {"target_site_id": None}, format="json")
        self.assertEqual(answer.status_code, 403, answer.content)

    def test_a_non_admin_cannot_create_a_rule(self):
        self.client.force_authenticate(_user("viewer", Role.VIEWER))
        self.assertEqual(self.client.get(INDEX).status_code, 200)
        answer = self.client.post(INDEX, _rule_body(), format="json")
        self.assertEqual(answer.status_code, 403, answer.content)
