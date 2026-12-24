"""Per-host and per-tag threshold overrides for alert rules (issue #96, phase 2).

A rule keeps its default threshold and one row can carry per-host and per-tag
values. Precedence is host, then tag, then the rule's own values; a null field
on an override inherits the next level down; an override with enabled=False
takes that host out of the rule. The API is admin-only.
"""
import uuid
from unittest.mock import patch

from django.contrib.auth import get_user_model
from django.db import IntegrityError, transaction
from django.test import TestCase
from django.utils.timezone import now
from rest_framework.test import APIClient

from apps.accounts.models import Role, UserProfile
from apps.hosts.models import Host
from apps.metrics.models import MetricPoint
from vigil.testsupport import requires_business

from .models import Alert, AlertRule, AlertRuleOverride
from .tasks import effective_rule, evaluate_alert_rules

INDEX = "/api/v1/alerts/rules/"


def _overrides_url(rule_id):
    return f"{INDEX}{rule_id}/overrides/"


def _override_url(rule_id, override_id):
    return f"{_overrides_url(rule_id)}{override_id}/"


def _host(name="box", **kw):
    return Host.objects.create(
        hostname=name, ip_address=f"10.12.{len(name) % 200}.4",
        agent_token=f"tok-{name}" + "1" * 24,
        mode="managed", status=Host.Status.ONLINE, **kw)


def _user(name, role):
    user = get_user_model().objects.create_user(name, password="pw")
    UserProfile.objects.create(user=user, role=role)
    return user


def _rule(**kw):
    defaults = dict(name="Busy disk", category="disk", metric="usage_percent",
                    operator="gt", threshold=90.0, severity="warning",
                    enabled=True, duration_seconds=0)
    defaults.update(kw)
    return AlertRule.objects.create(**defaults)


class EffectiveRuleTests(TestCase):
    """The resolver is the single precedence the evaluator and the tests share."""

    def setUp(self):
        self.db = _host("db-1", tags=["db"])
        self.web = _host("web-1", tags=["web"])
        self.rule = _rule(threshold=90.0, duration_seconds=120)

    def _eff(self, host, overrides):
        return effective_rule(self.rule, host, list(overrides))

    def test_no_overrides_returns_the_rule_itself(self):
        eff = self._eff(self.db, [])
        self.assertEqual((eff.threshold, eff.duration_seconds, eff.enabled),
                         (90.0, 120, True))

    def test_host_override_beats_tag_override(self):
        overrides = [
            AlertRuleOverride(rule=self.rule, tag="db", threshold=95.0),
            AlertRuleOverride(rule=self.rule, host=self.db, threshold=98.0),
        ]
        self.assertEqual(self._eff(self.db, overrides).threshold, 98.0)

    def test_tag_override_applies_to_a_tagged_host_only(self):
        overrides = [AlertRuleOverride(rule=self.rule, tag="db", threshold=95.0)]
        self.assertEqual(self._eff(self.db, overrides).threshold, 95.0)
        self.assertEqual(self._eff(self.web, overrides).threshold, 90.0)

    def test_tag_override_tag_matches_case_insensitively(self):
        overrides = [AlertRuleOverride(rule=self.rule, tag="DB", threshold=95.0)]
        self.assertEqual(self._eff(self.db, overrides).threshold, 95.0)

    def test_lowest_pk_tag_override_wins(self):
        low = "00000000-0000-0000-0000-000000000001"
        high = "00000000-0000-0000-0000-000000000009"
        a = AlertRuleOverride.objects.create(id=uuid.UUID(low), rule=self.rule,
                                             tag="db", threshold=80.0)
        b = AlertRuleOverride.objects.create(id=uuid.UUID(high), rule=self.rule,
                                             tag="primary", threshold=95.0)
        self.db.tags = ["db", "primary"]
        self.db.save(update_fields=["tags"])
        # Both tags are carried; the lower pk decides.
        self.assertEqual(self._eff(self.db, [b, a]).threshold, 80.0)

    def test_null_fields_inherit_from_the_next_level(self):
        overrides = [
            AlertRuleOverride(rule=self.rule, tag="db", threshold=95.0,
                              duration_seconds=30),
            AlertRuleOverride(rule=self.rule, host=self.db, threshold=98.0),
        ]
        eff = self._eff(self.db, overrides)
        self.assertEqual(eff.threshold, 98.0)          # host
        self.assertEqual(eff.duration_seconds, 30)     # tag (host row is null)
        self.assertTrue(eff.enabled)                   # rule (both rows null)

    def test_enabled_false_override_excludes_the_host(self):
        overrides = [AlertRuleOverride(rule=self.rule, host=self.db,
                                       enabled=False)]
        self.assertFalse(self._eff(self.db, overrides).enabled)
        self.assertTrue(self._eff(self.web, overrides).enabled)

    def test_enabled_true_override_overrides_a_disabled_tag_row(self):
        overrides = [
            AlertRuleOverride(rule=self.rule, tag="db", enabled=False),
            AlertRuleOverride(rule=self.rule, host=self.db, enabled=True),
        ]
        self.assertTrue(self._eff(self.db, overrides).enabled)


class OverrideEvaluationTests(TestCase):
    """The evaluator resolves the effective values per host on every pass."""

    def setUp(self):
        AlertRule.objects.update(enabled=False)
        self.db = _host("db-1", tags=["db"])
        self.web = _host("web-1", tags=["web"])

    def _breach(self, host, value=97.0):
        MetricPoint.objects.create(host=host, time=now(), category="disk",
                                   metric="usage_percent", value=value)

    def _evaluate(self):
        with patch("apps.alerts.tasks.dispatch_alert_notification"):
            evaluate_alert_rules()

    def _firing_hosts(self, rule):
        return {a.host_id for a in
                Alert.objects.filter(rule=rule, state=Alert.State.FIRING)}

    def test_host_override_fires_at_its_value_not_the_fleet_default(self):
        rule = _rule(threshold=90.0)
        AlertRuleOverride.objects.create(rule=rule, host=self.db, threshold=98.0)
        self._breach(self.db)
        self._breach(self.web)
        self._evaluate()
        self.assertEqual(self._firing_hosts(rule), {self.web.pk})

        self._breach(self.db, value=98.5)
        self._evaluate()
        self.assertEqual(self._firing_hosts(rule), {self.db.pk, self.web.pk})
        alert = Alert.objects.get(rule=rule, host=self.db)
        self.assertIn("98.0", alert.message)

    def test_tag_override_applies_only_to_tagged_hosts(self):
        rule = _rule(threshold=90.0)
        AlertRuleOverride.objects.create(rule=rule, tag="db", threshold=99.0)
        self._breach(self.db)
        self._breach(self.web)
        self._evaluate()
        # 97 breaches the fleet default but not the db tag's 99; web-1 has no
        # tag match so it fires on 90.
        self.assertEqual(self._firing_hosts(rule), {self.web.pk})

    def test_host_override_beats_tag_override_in_the_evaluator(self):
        rule = _rule(threshold=90.0)
        AlertRuleOverride.objects.create(rule=rule, tag="db", threshold=85.0)
        AlertRuleOverride.objects.create(rule=rule, host=self.db, threshold=98.0)
        self._breach(self.db)
        self._evaluate()
        self.assertEqual(self._firing_hosts(rule), set())

    def test_enabled_false_override_suppresses_the_rule_for_that_host(self):
        rule = _rule(threshold=90.0)
        AlertRuleOverride.objects.create(rule=rule, host=self.db, enabled=False)
        self._breach(self.db, value=99.0)
        self._breach(self.web, value=99.0)
        self._evaluate()
        self.assertEqual(self._firing_hosts(rule), {self.web.pk})

    def test_a_firing_alert_resolves_on_the_next_pass_when_disabled_by_override(self):
        rule = _rule(threshold=90.0)
        self._breach(self.db)
        self._evaluate()
        self.assertEqual(self._firing_hosts(rule), {self.db.pk})

        AlertRuleOverride.objects.create(rule=rule, host=self.db, enabled=False)
        self._evaluate()
        alert = Alert.objects.get(rule=rule, host=self.db)
        self.assertEqual(alert.state, Alert.State.RESOLVED)

        # And it stays closed while the override holds.
        self._evaluate()
        alert.refresh_from_db()
        self.assertEqual(alert.state, Alert.State.RESOLVED)


class OverrideConstraintTests(TestCase):
    def setUp(self):
        self.db = _host("db-2", tags=["db"])
        self.rule = _rule()

    def test_both_host_and_tag_is_rejected(self):
        with self.assertRaises(IntegrityError), transaction.atomic():
            AlertRuleOverride.objects.create(rule=self.rule, host=self.db,
                                             tag="db", threshold=95.0)

    def test_neither_host_nor_tag_is_rejected(self):
        with self.assertRaises(IntegrityError), transaction.atomic():
            AlertRuleOverride.objects.create(rule=self.rule, threshold=95.0)

    def test_one_host_override_per_rule_and_host(self):
        AlertRuleOverride.objects.create(rule=self.rule, host=self.db,
                                         threshold=95.0)
        with self.assertRaises(IntegrityError), transaction.atomic():
            AlertRuleOverride.objects.create(rule=self.rule, host=self.db,
                                             threshold=80.0)

    def test_one_override_per_rule_and_tag(self):
        AlertRuleOverride.objects.create(rule=self.rule, tag="db", threshold=95.0)
        with self.assertRaises(IntegrityError), transaction.atomic():
            AlertRuleOverride.objects.create(rule=self.rule, tag="db",
                                             threshold=80.0)

    def test_host_and_tag_rows_coexist_on_one_rule(self):
        AlertRuleOverride.objects.create(rule=self.rule, host=self.db,
                                         threshold=98.0)
        AlertRuleOverride.objects.create(rule=self.rule, tag="db", threshold=95.0)
        self.assertEqual(self.rule.overrides.count(), 2)


class OverrideApiTests(TestCase):
    def setUp(self):
        self.client = APIClient()
        self.admin = _user("override-admin", Role.ADMIN)
        self.client.force_authenticate(self.admin)
        self.db = _host("db-3", tags=["db"])
        self.rule = _rule()

    def _post(self, body):
        return self.client.post(_overrides_url(self.rule.id), body, format="json")

    def test_admin_creates_lists_and_deletes_a_host_override(self):
        answer = self._post({"host": str(self.db.id), "threshold": 98.0})
        self.assertEqual(answer.status_code, 201, answer.content)
        body = answer.json()
        self.assertEqual(body["host"], str(self.db.id))
        self.assertIsNone(body["tag"])
        self.assertEqual(body["threshold"], 98.0)
        self.assertIsNone(body["enabled"])

        answer = self.client.get(_overrides_url(self.rule.id))
        self.assertEqual(answer.status_code, 200, answer.content)
        self.assertEqual(len(answer.json()), 1)

        answer = self.client.delete(_override_url(self.rule.id, body["id"]))
        self.assertEqual(answer.status_code, 204, answer.content)
        self.assertEqual(AlertRuleOverride.objects.count(), 0)

    def test_admin_creates_a_tag_override(self):
        answer = self._post({"tag": "db", "threshold": 95.0,
                             "duration_seconds": 300, "enabled": True})
        self.assertEqual(answer.status_code, 201, answer.content)
        body = answer.json()
        self.assertEqual(body["tag"], "db")
        self.assertIsNone(body["host"])
        self.assertEqual(body["duration_seconds"], 300)
        self.assertTrue(body["enabled"])

    def test_both_host_and_tag_is_a_400(self):
        answer = self._post({"host": str(self.db.id), "tag": "db",
                             "threshold": 95.0})
        self.assertEqual(answer.status_code, 400, answer.content)

    def test_neither_host_nor_tag_is_a_400(self):
        answer = self._post({"threshold": 95.0})
        self.assertEqual(answer.status_code, 400, answer.content)

    def test_an_unknown_host_is_a_400(self):
        answer = self._post({"host": "11111111-1111-1111-1111-111111111111",
                             "threshold": 95.0})
        self.assertEqual(answer.status_code, 400, answer.content)

    def test_a_duplicate_target_is_a_400(self):
        first = self._post({"host": str(self.db.id), "threshold": 98.0})
        self.assertEqual(first.status_code, 201, first.content)
        answer = self._post({"host": str(self.db.id), "threshold": 80.0})
        self.assertEqual(answer.status_code, 400, answer.content)

    def test_an_empty_override_is_valid(self):
        answer = self._post({"host": str(self.db.id)})
        self.assertEqual(answer.status_code, 201, answer.content)
        eff = effective_rule(self.rule, self.db,
                             AlertRuleOverride.objects.all())
        self.assertEqual((eff.threshold, eff.duration_seconds, eff.enabled),
                         (90.0, 0, True))

    def test_a_non_admin_gets_403_on_every_method(self):
        self.client.force_authenticate(_user("viewer-9", Role.VIEWER))
        self.assertEqual(
            self.client.get(_overrides_url(self.rule.id)).status_code, 403)
        self.assertEqual(
            self._post({"host": str(self.db.id), "threshold": 95.0}).status_code,
            403)
        override = AlertRuleOverride.objects.create(rule=self.rule,
                                                    host=self.db, threshold=95.0)
        self.assertEqual(self.client.delete(
            _override_url(self.rule.id, override.id)).status_code, 403)
        self.assertTrue(AlertRuleOverride.objects.filter(pk=override.pk).exists())

    def test_a_rule_that_does_not_exist_is_a_404(self):
        missing = uuid.uuid4()
        self.assertEqual(
            self.client.get(_overrides_url(missing)).status_code, 404)
        self.assertEqual(self.client.post(_overrides_url(missing),
                                          {"host": str(self.db.id)},
                                          format="json").status_code, 404)
        override = AlertRuleOverride.objects.create(rule=self.rule,
                                                    host=self.db, threshold=95.0)
        self.assertEqual(self.client.delete(_override_url(missing, override.id))
                         .status_code, 404)
        self.assertTrue(AlertRuleOverride.objects.filter(pk=override.pk).exists())

    def test_an_override_of_another_rule_is_a_404(self):
        other = _rule(name="Other rule")
        override = AlertRuleOverride.objects.create(rule=other, host=self.db,
                                                    threshold=95.0)
        answer = self.client.delete(_override_url(self.rule.id, override.id))
        self.assertEqual(answer.status_code, 404, answer.content)
        self.assertTrue(AlertRuleOverride.objects.filter(pk=override.pk).exists())

    def test_a_missing_override_is_a_404(self):
        answer = self.client.delete(_override_url(self.rule.id, uuid.uuid4()))
        self.assertEqual(answer.status_code, 404, answer.content)

    def test_a_non_numeric_threshold_is_a_400(self):
        answer = self._post({"host": str(self.db.id), "threshold": "plenty"})
        self.assertEqual(answer.status_code, 400, answer.content)
        self.assertEqual(AlertRuleOverride.objects.count(), 0)

    def test_a_threshold_nothing_can_cross_is_a_400(self):
        for bad in ("nan", "inf", True):
            answer = self.client.post(_overrides_url(self.rule.id),
                                      {"tag": "db", "threshold": bad}, format="json")
            self.assertEqual(answer.status_code, 400, bad)
            answer = self.client.patch(f"{INDEX}{self.rule.id}/", {"threshold": bad}, format="json")
            self.assertEqual(answer.status_code, 400, bad)

    def test_enabled_must_be_a_real_boolean(self):
        answer = self.client.post(_overrides_url(self.rule.id),
                                  {"tag": "db", "enabled": "false"}, format="json")
        self.assertEqual(answer.status_code, 400)

    def test_the_same_tag_in_another_case_is_a_duplicate(self):
        for tag, code in (("db", 201), ("DB", 400)):
            answer = self.client.post(_overrides_url(self.rule.id),
                                      {"tag": tag, "threshold": 95}, format="json")
            self.assertEqual(answer.status_code, code)

    def test_a_bad_duration_is_a_400(self):
        for bad in (-1, 12.5, "thirty"):
            answer = self._post({"host": str(self.db.id),
                                 "duration_seconds": bad})
            self.assertEqual(answer.status_code, 400, f"{bad}: {answer.content}")
        self.assertEqual(AlertRuleOverride.objects.count(), 0)

    def test_a_tag_must_be_a_tag_name(self):
        answer = self._post({"tag": ["db"], "threshold": 95.0})
        self.assertEqual(answer.status_code, 400, answer.content)
        self.assertEqual(AlertRuleOverride.objects.count(), 0)

    def test_a_tag_over_the_column_width_is_a_400(self):
        answer = self._post({"tag": "x" * 121, "threshold": 95.0})
        self.assertEqual(answer.status_code, 400, answer.content)
        self.assertEqual(AlertRuleOverride.objects.count(), 0)


@requires_business
class OverrideApiScopeTests(TestCase):
    """An override moves the line a host is paged on, so a site's own admin may
    only write the rows that stay inside what they administer: a host they can
    see, or a tag on a rule pinned to one of their sites. An install-wide rule
    pages every site, so its tag rows are an install admin's — the same rule the
    rule API applies to the scope fields."""

    def setUp(self):
        from apps_business.sites.models import (HostSiteAssignment, Site,
                                                UserSiteRole)

        self.client = APIClient()
        self.install_admin = _user("install-admin", Role.ADMIN)
        self.client.force_authenticate(self.install_admin)

        self.mine = Site.objects.create(name="West Ov", slug="west-ov")
        self.theirs = Site.objects.create(name="East Ov", slug="east-ov")
        self.site_admin = _user("west-only", Role.VIEWER)
        UserSiteRole.objects.create(user=self.site_admin, site=self.mine,
                                    role="admin")

        self.rule = _rule()
        self.home = _host("home-ov", tags=["db"])
        HostSiteAssignment.objects.create(host=self.home, site=self.mine)
        self.foreign = _host("foreign-ov", tags=["db"])
        HostSiteAssignment.objects.create(host=self.foreign, site=self.theirs)

    def _as_site_admin(self):
        self.client.force_authenticate(self.site_admin)

    def test_a_site_admin_may_override_a_host_in_their_own_site(self):
        self._as_site_admin()
        answer = self._post_host(self.home, 98.0)
        self.assertEqual(answer.status_code, 201, answer.content)
        self.assertEqual(
            AlertRuleOverride.objects.filter(rule=self.rule,
                                             host=self.home).count(), 1)

    def test_a_site_admin_may_not_tag_override_an_install_wide_rule(self):
        self._as_site_admin()
        answer = self.client.post(_overrides_url(self.rule.id),
                                  {"tag": "db", "threshold": 95.0}, format="json")
        self.assertEqual(answer.status_code, 403, answer.content)
        self.assertFalse(
            AlertRuleOverride.objects.filter(rule=self.rule).exists())

    def test_a_site_admin_may_tag_override_a_rule_of_their_own_site(self):
        pinned = _rule(name="West rule", target_site_id=self.mine.pk)
        self._as_site_admin()
        answer = self.client.post(_overrides_url(pinned.id),
                                  {"tag": "db", "threshold": 95.0}, format="json")
        self.assertEqual(answer.status_code, 201, answer.content)

    def test_a_site_admin_may_not_override_a_host_of_another_site(self):
        self._as_site_admin()
        answer = self._post_host(self.foreign, 98.0)
        self.assertEqual(answer.status_code, 400, answer.content)
        self.assertIn("Unknown host", answer.json()["error"])
        self.assertFalse(
            AlertRuleOverride.objects.filter(rule=self.rule).exists())

    def test_a_site_admin_may_not_delete_a_tag_override_of_an_install_wide_rule(self):
        override = AlertRuleOverride.objects.create(rule=self.rule, tag="db",
                                                    threshold=95.0)
        self._as_site_admin()
        answer = self.client.delete(_override_url(self.rule.id, override.id))
        self.assertEqual(answer.status_code, 403, answer.content)
        self.assertTrue(AlertRuleOverride.objects.filter(pk=override.pk).exists())

    def test_a_site_admin_may_not_delete_an_override_of_another_sites_host(self):
        override = AlertRuleOverride.objects.create(rule=self.rule,
                                                    host=self.foreign,
                                                    threshold=95.0)
        self._as_site_admin()
        answer = self.client.delete(_override_url(self.rule.id, override.id))
        self.assertEqual(answer.status_code, 404, answer.content)
        self.assertTrue(AlertRuleOverride.objects.filter(pk=override.pk).exists())

    def test_a_site_admin_may_delete_an_override_of_their_own_host(self):
        override = AlertRuleOverride.objects.create(rule=self.rule,
                                                    host=self.home,
                                                    threshold=95.0)
        self._as_site_admin()
        answer = self.client.delete(_override_url(self.rule.id, override.id))
        self.assertEqual(answer.status_code, 204, answer.content)
        self.assertFalse(
            AlertRuleOverride.objects.filter(pk=override.pk).exists())

    def test_the_list_leaves_out_another_sites_hosts(self):
        for host in (self.home, self.foreign):
            AlertRuleOverride.objects.create(rule=self.rule, host=host, threshold=95.0)
        self._as_site_admin()
        answer = self.client.get(_overrides_url(self.rule.id))
        self.assertEqual([row["hostname"] for row in answer.json()], ["home-ov"])
        self.assertNotIn(str(self.foreign.pk), answer.content.decode())

    def test_an_admin_of_one_site_may_not_override_a_host_they_only_view(self):
        from apps_business.sites.models import UserSiteRole

        UserSiteRole.objects.create(user=self.site_admin, site=self.theirs, role="viewer")
        row = AlertRuleOverride.objects.create(rule=self.rule, host=self.foreign, threshold=95.0)
        self._as_site_admin()
        self.assertEqual(self.client.delete(_override_url(self.rule.id, row.id)).status_code, 403)
        row.delete()
        self.assertEqual(self._post_host(self.foreign, 98.0).status_code, 403)
        self.assertFalse(self.rule.overrides.exists())

    def test_an_install_admin_writes_any_override_row(self):
        answer = self._post_host(self.foreign, 98.0)
        self.assertEqual(answer.status_code, 201, answer.content)
        answer = self.client.post(_overrides_url(self.rule.id),
                                  {"tag": "db", "threshold": 95.0}, format="json")
        self.assertEqual(answer.status_code, 201, answer.content)
        self.assertEqual(self.rule.overrides.count(), 2)

    def _post_host(self, host, threshold):
        return self.client.post(_overrides_url(self.rule.id),
                               {"host": str(host.id), "threshold": threshold},
                               format="json")
