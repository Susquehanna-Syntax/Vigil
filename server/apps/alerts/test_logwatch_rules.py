"""Issue #100, server half: LogWatchRule, check-in delivery, the labels
filter on AlertRule, and the admin API.

The agent side (already on this branch) validates every pushed rule again;
what the server delivers here must pass `validate_log_watch_rules` on the
other end, so the delivered shape is asserted exactly.
"""
from datetime import timedelta

from django.contrib.auth import get_user_model
from django.test import TestCase
from django.utils.timezone import now
from rest_framework.test import APIClient

from apps.accounts.models import Role, UserProfile
from apps.hosts.models import Host
from apps.metrics.models import MetricPoint
from vigil.testsupport import requires_business

from .logwatch import MAX_PUSHED_RULES, rules_for_host
from .models import AlertRule, LogWatchRule
from .tasks import _check_rule

INDEX = "/api/v1/alerts/log-watch/"
WATCHERS = "/api/v1/alerts/log-watch/watchers/"


def _detail(rule_id):
    return f"{INDEX}{rule_id}/"


def _user(name, role):
    user = get_user_model().objects.create_user(name, password="pw")
    UserProfile.objects.create(user=user, role=role)
    return user


def _host(name="box", **kw):
    return Host.objects.create(
        hostname=name, ip_address=f"10.9.{len(name) % 200}.7",
        agent_token=f"tok-{name}" + "0" * 24,
        mode="managed", status=Host.Status.ONLINE, **kw)


def _watched(name="watched", **kw):
    return _host(name, agent_features=["event_watch"], **kw)


def _eventlog_params(**extra):
    params = {"log": "System", "levels": [1, 2], "event_ids": None,
              "provider": None, "window_minutes": 60}
    params.update(extra)
    return params


def _rule(name="disk-errors", **kw):
    kw.setdefault("params", _eventlog_params())
    kw.setdefault("kind", "eventlog")
    return LogWatchRule.objects.create(name=name, **kw)


class CheckinDeliveryTests(TestCase):
    """`log_watch_rules` rides the check-in response, feature-gated."""

    def setUp(self):
        self.client = APIClient()
        self.watched = _watched("watched")
        self.plain = _host("plain")

    def _checkin(self, host):
        return self.client.post(
            "/api/v1/checkin", {"hostname": host.hostname},
            content_type="application/json",
            HTTP_AUTHORIZATION=f"Bearer {host.raw_agent_token}")

    def test_rules_arrive_only_for_hosts_with_the_feature(self):
        rule = _rule(name="disk_errors.1")
        body = self._checkin(self.watched).json()
        self.assertEqual(body["log_watch_rules"], [
            {"name": "disk_errors.1", "kind": "eventlog", "params": rule.params},
        ])
        self.assertNotIn("log_watch_rules", self._checkin(self.plain).json())

    def test_a_watched_host_with_no_matching_rules_gets_an_empty_list(self):
        _rule(name="silent", enabled=False)
        body = self._checkin(self.watched).json()
        self.assertEqual(body["log_watch_rules"], [])

    def test_rules_match_whole_tag_values(self):
        _rule(name="web-only", target_tags=["web"])
        self.watched.tags = ["web"]
        self.watched.save()
        self.plain.tags = ["webserver"]
        self.plain.save()
        pushed = self._checkin(self.watched).json()["log_watch_rules"]
        self.assertEqual([r["name"] for r in pushed], ["web-only"])
        # The plain host lacks the feature anyway; prove targeting on the
        # featureful host with a non-matching tag set.
        self.watched.tags = ["webserver"]
        self.watched.save()
        pushed = self._checkin(self.watched).json()["log_watch_rules"]
        self.assertEqual(pushed, [])

    def test_rules_for_host_matches_site_disabled_and_kind(self):
        _rule(name="off", enabled=False)
        _rule(name="future", kind="logwatch")
        _rule(name="on")
        self.assertEqual([r["name"] for r in rules_for_host(self.watched)], ["on"])

    def test_the_push_is_capped_like_the_agent(self):
        for n in range(MAX_PUSHED_RULES + 5):
            _rule(name=f"r{n}")
        pushed = self._checkin(self.watched).json()["log_watch_rules"]
        self.assertEqual(len(pushed), MAX_PUSHED_RULES)

    def test_a_newer_rule_wins_a_spot_in_the_cap(self):
        old = _rule(name="old")
        fresh = []
        for n in range(MAX_PUSHED_RULES):
            fresh.append(_rule(name=f"fresh{n}"))
        names = {r["name"] for r in rules_for_host(self.watched)}
        self.assertNotIn(old.name, names)
        self.assertTrue({r.name for r in fresh} <= names)


class CheckinDeliverySiteTests(TestCase):
    def setUp(self):
        from apps_business.sites.models import HostSiteAssignment, Site

        self.client = APIClient()
        self.site_a = Site.objects.create(name="Alpha", slug="alpha")
        self.site_b = Site.objects.create(name="Bravo", slug="bravo")
        self.host_a = _watched("alpha-box")
        self.host_b = _watched("bravo-box")
        HostSiteAssignment.objects.create(host=self.host_a, site=self.site_a)
        HostSiteAssignment.objects.create(host=self.host_b, site=self.site_b)

    def _checkin(self, host):
        return self.client.post(
            "/api/v1/checkin", {"hostname": host.hostname},
            content_type="application/json",
            HTTP_AUTHORIZATION=f"Bearer {host.raw_agent_token}")

    def test_a_site_rule_reaches_only_that_sites_hosts(self):
        _rule(name="alpha-only", site_id=self.site_a.pk)
        names = {r["name"] for r in self._checkin(self.host_a).json()["log_watch_rules"]}
        self.assertEqual(names, {"alpha-only"})
        names = {r["name"] for r in self._checkin(self.host_b).json()["log_watch_rules"]}
        self.assertEqual(names, set())

    def test_a_global_rule_reaches_both_sites(self):
        _rule(name="everywhere")
        for host in (self.host_a, self.host_b):
            names = {r["name"] for r in self._checkin(host).json()["log_watch_rules"]}
            self.assertEqual(names, {"everywhere"})


class LabelsFilterTests(TestCase):
    """AlertRule.labels: a point matches when every key equals."""

    def setUp(self):
        self.host = _host("metrics-box")

    def _rule(self, **kw):
        kw.setdefault("threshold", 8)
        kw.setdefault("duration_seconds", 0)
        return AlertRule.objects.create(
            name="eventlog rule", category="eventlog", metric="count",
            operator="gt", severity="warning", **kw)

    def _point(self, value, labels=None, seconds_ago=0):
        return MetricPoint.objects.create(
            host=self.host, category="eventlog", metric="count",
            value=value, labels=labels or {},
            time=now() - timedelta(seconds=seconds_ago))

    def test_only_matching_points_are_read(self):
        self._point(100, {"rule": "other"}, seconds_ago=0)
        self._point(10, {"rule": "backup-fail"}, seconds_ago=10)
        breaching, latest, _ = _check_rule(
            self._rule(labels={"rule": "backup-fail"}), self.host, now())
        self.assertTrue(breaching)
        self.assertEqual(latest, 10)

    def test_empty_labels_is_no_filter(self):
        self._point(100, {"rule": "other"}, seconds_ago=0)
        self._point(10, {"rule": "backup-fail"}, seconds_ago=10)
        breaching, latest, _ = _check_rule(self._rule(), self.host, now())
        self.assertTrue(breaching)
        self.assertEqual(latest, 100)

    def test_the_sustained_average_only_sees_matching_points(self):
        self._point(0, {"rule": "other"}, seconds_ago=0)
        self._point(0, {"rule": "other"}, seconds_ago=30)
        self._point(10, {"rule": "backup-fail"}, seconds_ago=40)
        self._point(10, {"rule": "backup-fail"}, seconds_ago=50)
        breaching, _, _ = _check_rule(
            self._rule(duration_seconds=120, labels={"rule": "backup-fail"}),
            self.host, now())
        self.assertTrue(breaching)
        # Without labels each series is read on its own (#115) and the worst
        # decides, so the quiet "other" series cannot average this one away.
        breaching, _, _ = _check_rule(
            self._rule(duration_seconds=120), self.host, now())
        self.assertTrue(breaching)

    def test_every_key_must_equal(self):
        self._point(99, {"rule": "x", "group": "b"}, seconds_ago=0)
        self._point(4, {"rule": "x", "group": "a"}, seconds_ago=10)
        _, latest, _ = _check_rule(
            self._rule(threshold=5, labels={"rule": "x", "group": "a"}),
            self.host, now())
        self.assertEqual(latest, 4)

    def test_a_label_key_no_point_carries_matches_nothing(self):
        self._point(100, {"rule": "backup-fail"}, seconds_ago=0)
        breaching, latest, _ = _check_rule(
            self._rule(labels={"rule": "backup-fail", "host_group": "a"}),
            self.host, now())
        self.assertFalse(breaching)
        self.assertIsNone(latest)

    def test_a_lookup_shaped_key_is_compared_not_obeyed(self):
        # Keys are compared with the stored labels in Python, never turned
        # into ORM lookups, so "rule__contains" means a key of that name.
        self._point(100, {"rule": "backup-fail"}, seconds_ago=0)
        breaching, latest, _ = _check_rule(
            self._rule(labels={"rule__contains": "backup"}), self.host, now())
        self.assertFalse(breaching)
        self.assertIsNone(latest)

    def test_labels_default_to_empty_on_alert_rule(self):
        self.assertEqual(self._rule().labels, {})


INDEX_ROWS = ["id", "name", "kind", "target_tags", "site_id", "enabled", "params"]


class LogWatchApiTests(TestCase):
    def setUp(self):
        self.client = APIClient()
        self.admin = _user("admin", Role.ADMIN)
        self.client.force_authenticate(self.admin)
        self.watched = _watched("watched", tags=["sql"])

    def _post(self, **body):
        return self.client.post(INDEX, body, format="json")

    def test_an_admin_creates_an_eventlog_rule(self):
        created = self._post(name="disk-errors", kind="eventlog",
                             params={"log": "System", "levels": [1, 2, 3]},
                             target_tags=["sql"])
        self.assertEqual(created.status_code, 201, created.content)
        row = created.json()
        self.assertEqual(sorted(row), sorted(INDEX_ROWS))
        self.assertEqual(row["name"], "disk-errors")
        self.assertEqual(row["kind"], "eventlog")
        self.assertEqual(row["target_tags"], ["sql"])
        self.assertIsNone(row["site_id"])
        self.assertTrue(row["enabled"])
        # Normalized exactly into the shape the agent validates.
        self.assertEqual(row["params"], _eventlog_params(levels=[1, 2, 3]))
        listed = self.client.get(INDEX).json()
        self.assertEqual([r["id"] for r in listed], [row["id"]])

    def test_the_security_log_is_accepted_for_an_admin(self):
        created = self._post(name="brute-force", kind="eventlog",
                             params={"log": "Security"})
        self.assertEqual(created.status_code, 201, created.content)
        self.assertEqual(created.json()["params"]["log"], "Security")

    def test_a_bad_name_is_refused(self):
        for name in ("", "  ", "bad name", "back\\slash", "x" * 61):
            answer = self._post(name=name, kind="eventlog", params={"log": "System"})
            self.assertEqual(answer.status_code, 400, name)
            self.assertIn("error", answer.json())
        ok = self._post(name="Disk.err-2_ok", kind="eventlog", params={"log": "System"})
        self.assertEqual(ok.status_code, 201, ok.content)

    def test_the_log_must_be_a_known_name_or_a_valid_channel(self):
        for log in ("", "Backup*Log", "sys tem!!", "S" * 121, 7, ["System"]):
            answer = self._post(name="chan", kind="eventlog", params={"log": log})
            self.assertEqual(answer.status_code, 400, log)
        for n, log in enumerate(("System", "Application", "Security", "Backup/Operational",
                                 "Microsoft-Windows-Folder Redirection/Operational")):
            answer = self._post(name=f"chan-{n}", kind="eventlog", params={"log": log})
            self.assertEqual(answer.status_code, 201, log)

    def test_params_are_bounded_as_the_agent_validates_them(self):
        bad_params = [
            {"log": "System", "levels": []},
            {"log": "System", "levels": [0]},
            {"log": "System", "levels": [6]},
            {"log": "System", "levels": "1"},
            {"log": "System", "levels": [1.5]},
            {"log": "System", "event_ids": ["700"]},
            {"log": "System", "event_ids": [0]},
            {"log": "System", "event_ids": [2**31]},
            {"log": "System", "provider": ""},
            {"log": "System", "provider": "p" * 121},
            {"log": "System", "window_minutes": 0},
            {"log": "System", "window_minutes": 1441},
            {"log": "System", "window_minutes": True},
            {"log": "Application", "unknown": 1},
            {"log": 3},
        ]
        for params in bad_params:
            answer = self._post(name="bounded", kind="eventlog", params=params)
            self.assertEqual(answer.status_code, 400, params)
            self.assertIn("error", answer.json())

    def test_good_params_default_like_the_agent(self):
        answer = self._post(name="plain", kind="eventlog", params={"log": "Application"})
        self.assertEqual(answer.status_code, 201, answer.content)
        self.assertEqual(answer.json()["params"],
                         _eventlog_params(log="Application"))
        answer = self._post(name="detailed", kind="eventlog", params={
            "log": "System", "levels": [3], "event_ids": [700, 701],
            "provider": "disk", "window_minutes": 1440})
        self.assertEqual(answer.status_code, 201, answer.content)
        self.assertEqual(answer.json()["params"], {
            "log": "System", "levels": [3], "event_ids": [700, 701],
            "provider": "disk", "window_minutes": 1440})

    def test_only_known_kinds_are_created(self):
        for kind in ("bogus", "", None, 7):
            answer = self._post(name="kinded", kind=kind, params={"log": "System"})
            self.assertEqual(answer.status_code, 400, kind)
            self.assertIn("kind", answer.json()["error"])
        _host("journal-box", agent_features=["log_watch"])
        answer = self._post(name="journal", kind="logwatch", params={"pattern": "error"})
        self.assertEqual(answer.status_code, 201, answer.content)

    def test_a_bad_logwatch_regex_is_refused_at_save(self):
        _host("journal-box", agent_features=["log_watch"])
        answer = self._post(name="bad-regex", kind="logwatch", params={"pattern": "["})
        self.assertEqual(answer.status_code, 400, answer.content)
        self.assertIn("pattern", answer.json()["error"])

    def test_target_tags_must_be_short_strings(self):
        for tags in ("sql", ["x" * 101], [7], {"a": 1}):
            answer = self._post(name="tagged", kind="eventlog",
                                params={"log": "System"}, target_tags=tags)
            self.assertEqual(answer.status_code, 400, tags)
        ok = self._post(name="tagged", kind="eventlog",
                        params={"log": "System"}, target_tags=["sql", "db"])
        self.assertEqual(ok.status_code, 201, ok.content)
        self.assertEqual(ok.json()["target_tags"], ["sql", "db"])

    def test_a_non_admin_is_refused(self):
        self.client.force_authenticate(_user("watcher", Role.VIEWER))
        self.assertEqual(self.client.get(INDEX).status_code, 403)
        self.assertEqual(self.client.get(WATCHERS).status_code, 403)
        answer = self._post(name="brute-force", kind="eventlog",
                            params={"log": "Security"})
        self.assertEqual(answer.status_code, 403)

    def test_eventlog_needs_a_host_that_advertises_event_watch(self):
        Host.objects.all().delete()
        answer = self._post(name="nobody-listens", kind="eventlog",
                            params={"log": "System"})
        self.assertEqual(answer.status_code, 400)
        self.assertIn("event_watch", answer.json()["error"])

        _host("plain-old-agent")
        answer = self._post(name="still-nobody", kind="eventlog",
                            params={"log": "System"})
        self.assertEqual(answer.status_code, 400)

        _watched("new-box")
        answer = self._post(name="finally", kind="eventlog", params={"log": "System"})
        self.assertEqual(answer.status_code, 201, answer.content)

    def test_the_targeting_must_reach_a_watching_host(self):
        self.watched.tags = ["sql"]
        self.watched.save()
        answer = self._post(name="off-target", kind="eventlog",
                            params={"log": "System"}, target_tags=["sqlserver"])
        self.assertEqual(answer.status_code, 400)
        self.assertIn("event_watch", answer.json()["error"])
        ok = self._post(name="on-target", kind="eventlog",
                        params={"log": "System"}, target_tags=["sql"])
        self.assertEqual(ok.status_code, 201, ok.content)

    def test_twenty_rules_is_the_cap(self):
        for n in range(20):
            answer = self._post(name=f"rule{n}", kind="eventlog",
                                params={"log": "System"})
            self.assertEqual(answer.status_code, 201, answer.content)
        answer = self._post(name="one-too-many", kind="eventlog",
                            params={"log": "System"})
        self.assertEqual(answer.status_code, 400)
        self.assertIn("20", answer.json()["error"])

    def test_a_patch_keeps_fields_it_omits(self):
        row = self._post(name="nightly", kind="eventlog",
                         params={"log": "Application", "window_minutes": 240},
                         target_tags=["sql"]).json()
        answer = self.client.patch(_detail(row["id"]), {"name": "nightly-v2"},
                                   format="json")
        self.assertEqual(answer.status_code, 200, answer.content)
        body = answer.json()
        self.assertEqual(body["name"], "nightly-v2")
        self.assertEqual(body["params"],
                         _eventlog_params(log="Application", window_minutes=240))
        self.assertEqual(body["target_tags"], ["sql"])

        answer = self.client.patch(
            _detail(row["id"]), {"params": {"log": "System"}}, format="json")
        self.assertEqual(answer.status_code, 200, answer.content)
        self.assertEqual(answer.json()["params"], _eventlog_params())

        answer = self.client.patch(_detail(row["id"]), {"name": "bad name"},
                                   format="json")
        self.assertEqual(answer.status_code, 400)

    def test_a_patch_cannot_retarget_onto_hosts_without_the_feature(self):
        row = self._post(name="picky", kind="eventlog",
                         params={"log": "System"}, target_tags=["sql"]).json()
        answer = self.client.patch(_detail(row["id"]), {"target_tags": ["sqlserver"]},
                                   format="json")
        self.assertEqual(answer.status_code, 400)
        self.assertIn("event_watch", answer.json()["error"])
        reloaded = self.client.get(_detail(row["id"])).json()
        self.assertEqual(reloaded["target_tags"], ["sql"])

    def test_an_enabled_toggle_does_not_re_ask_for_a_watching_host(self):
        row = self._post(name="sleepy", kind="eventlog",
                         params={"log": "System"}).json()
        self.watched.agent_features = []
        self.watched.save()
        answer = self.client.patch(_detail(row["id"]), {"enabled": False},
                                   format="json")
        self.assertEqual(answer.status_code, 200, answer.content)
        self.assertFalse(answer.json()["enabled"])

    def test_delete_answers_204_then_404(self):
        row = self._post(name="temp", kind="eventlog", params={"log": "System"}).json()
        self.assertEqual(self.client.delete(_detail(row["id"])).status_code, 204)
        self.assertEqual(self.client.get(_detail(row["id"])).status_code, 404)
        self.assertEqual(self.client.delete(_detail(row["id"])).status_code, 404)

    def test_watchers_names_hosts_the_feature_got(self):
        _host("plain")
        _watched("second-box", tags=["web"])
        answer = self.client.get(WATCHERS)
        self.assertEqual(answer.status_code, 200)
        names = sorted(answer.json()["hosts"])
        self.assertEqual(names, ["second-box", "watched"])
        self.assertEqual(answer.json()["count"], 2)

    def test_watchers_can_be_filtered_by_tags(self):
        _watched("web-box", tags=["web"])
        answer = self.client.get(WATCHERS + "?tags=web")
        self.assertEqual(answer.json()["hosts"], ["web-box"])
        answer = self.client.get(WATCHERS + "?tags=webb")
        self.assertEqual(answer.json()["hosts"], [])


@requires_business
class LogWatchApiSiteTests(TestCase):
    def setUp(self):
        from apps_business.sites.models import HostSiteAssignment, Site, UserSiteRole

        self.client = APIClient()
        self.root = _user("root", Role.ADMIN)
        self.site_a = Site.objects.create(name="Alpha", slug="alpha")
        self.site_b = Site.objects.create(name="Bravo", slug="bravo")
        self.anna = get_user_model().objects.create_user("anna", password="pw")
        UserProfile.objects.create(user=self.anna, role=Role.VIEWER)
        UserSiteRole.objects.create(user=self.anna, site=self.site_a, role="admin")
        self.host_a = _watched("alpha-box")
        self.host_b = _watched("bravo-box")
        HostSiteAssignment.objects.create(host=self.host_a, site=self.site_a)
        HostSiteAssignment.objects.create(host=self.host_b, site=self.site_b)

    def _rule(self, site, name):
        return _rule(name=name, site_id=site.pk)

    def test_a_site_admin_cannot_reach_another_sites_rule(self):
        foreign = self._rule(self.site_b, "bravo-rule")
        own = self._rule(self.site_a, "alpha-rule")
        self.client.force_authenticate(self.anna)
        listed = self.client.get(INDEX).json()
        self.assertEqual([r["name"] for r in listed], ["alpha-rule"])
        self.assertEqual(self.client.get(_detail(foreign.id)).status_code, 404)
        self.assertEqual(
            self.client.patch(_detail(foreign.id), {"name": "mine"},
                              format="json").status_code, 404)
        self.assertEqual(self.client.delete(_detail(foreign.id)).status_code, 404)
        self.assertEqual(self.client.get(_detail(own.id)).status_code, 200)

    def test_a_site_admin_cannot_create_a_global_rule(self):
        self.client.force_authenticate(self.anna)
        answer = self.client.post(INDEX, {"name": "everywhere", "kind": "eventlog",
                                          "params": {"log": "System"}}, format="json")
        self.assertEqual(answer.status_code, 403)

    def test_a_site_admin_creates_inside_her_site(self):
        self.client.force_authenticate(self.anna)
        answer = self.client.post(INDEX, {"name": "alpha-rule", "kind": "eventlog",
                                          "params": {"log": "System"},
                                          "site_id": str(self.site_a.pk)},
                                  format="json")
        self.assertEqual(answer.status_code, 201, answer.content)
        self.assertEqual(answer.json()["site_id"], str(self.site_a.pk))
        answer = self.client.post(INDEX, {"name": "bravo-rule", "kind": "eventlog",
                                          "params": {"log": "System"},
                                          "site_id": str(self.site_b.pk)},
                                  format="json")
        self.assertEqual(answer.status_code, 404)

    def test_a_site_rule_targets_a_watching_host_of_its_own_site(self):
        self.client.force_authenticate(self.anna)
        answer = self.client.post(INDEX, {"name": "alpha-only", "kind": "eventlog",
                                          "params": {"log": "System"},
                                          "target_tags": ["box"],
                                          "site_id": str(self.site_a.pk)},
                                  format="json")
        # "box" is no tag at all: neither site's host is reached.
        self.assertEqual(answer.status_code, 400)
        answer = self.client.post(INDEX, {"name": "alpha-only", "kind": "eventlog",
                                          "params": {"log": "System"},
                                          "site_id": str(self.site_a.pk)},
                                  format="json")
        self.assertEqual(answer.status_code, 201, answer.content)

    def test_a_global_rule_is_readable_but_not_writable_for_a_site_admin(self):
        global_rule = _rule(name="everywhere")
        self.client.force_authenticate(self.anna)
        self.assertEqual(self.client.get(_detail(global_rule.id)).status_code, 200)
        self.assertEqual(
            self.client.patch(_detail(global_rule.id), {"enabled": False},
                              format="json").status_code, 403)
        self.assertEqual(self.client.delete(_detail(global_rule.id)).status_code, 403)

    def test_an_install_admin_moves_a_rule_between_sites(self):
        own = self._rule(self.site_a, "mover")
        self.client.force_authenticate(self.anna)
        self.assertEqual(
            self.client.patch(_detail(own.id), {"site_id": str(self.site_b.pk)},
                              format="json").status_code, 404)
        self.assertEqual(
            self.client.patch(_detail(own.id), {"site_id": str(self.site_a.pk)},
                              format="json").status_code, 200)
        self.client.force_authenticate(self.root)
        answer = self.client.patch(_detail(own.id), {"site_id": str(self.site_b.pk)},
                                   format="json")
        self.assertEqual(answer.status_code, 200, answer.content)
        self.assertEqual(answer.json()["site_id"], str(self.site_b.pk))

    def test_the_cap_is_per_site(self):
        for n in range(20):
            self._rule(self.site_a, f"a{n}")
        self.client.force_authenticate(self.anna)
        answer = self.client.post(INDEX, {"name": "too-many", "kind": "eventlog",
                                          "params": {"log": "System"},
                                          "site_id": str(self.site_a.pk)},
                                  format="json")
        self.assertEqual(answer.status_code, 400)
        self.assertIn("20", answer.json()["error"])
        self.client.force_authenticate(self.root)
        answer = self.client.post(INDEX, {"name": "fresh-site", "kind": "eventlog",
                                          "params": {"log": "System"},
                                          "site_id": str(self.site_b.pk)},
                                  format="json")
        self.assertEqual(answer.status_code, 201, answer.content)

    def test_watchers_only_name_hosts_the_admin_can_see(self):
        self.client.force_authenticate(self.anna)
        answer = self.client.get(WATCHERS)
        self.assertEqual(answer.status_code, 200)
        self.assertEqual(answer.json()["hosts"], ["alpha-box"])
        self.assertNotIn("bravo-box", answer.content.decode())


class AlertRuleLabelsApiTests(TestCase):
    """The alert-rule API is how a rule on eventlog/count gets its labels."""

    def setUp(self):
        self.client = APIClient()
        self.client.force_authenticate(_user("labeller", Role.ADMIN))

    def _create(self, **extra):
        body = {"name": "backups failing", "category": "eventlog", "metric": "count",
                "operator": "gt", "threshold": 0, "severity": "warning", **extra}
        return self.client.post("/api/v1/alerts/rules/", body, format="json")

    def test_labels_are_saved_and_shown(self):
        resp = self._create(labels={"rule": "backup-fail"})
        self.assertEqual(resp.status_code, 201, resp.content)
        self.assertEqual(resp.json()["labels"], {"rule": "backup-fail"})
        self.assertEqual(AlertRule.objects.get(pk=resp.json()["id"]).labels,
                         {"rule": "backup-fail"})

    def test_no_labels_means_none(self):
        resp = self._create()
        self.assertEqual(resp.status_code, 201, resp.content)
        self.assertEqual(resp.json()["labels"], {})

    def test_bad_labels_are_refused(self):
        for labels in (["rule"], {"rule": 3}, {"": "x"}, {"a__b": "x"},
                       {"Rule Name": "x"}, {"rule": "x" * 121},
                       {f"k{i}": "v" for i in range(6)}):
            with self.subTest(labels=labels):
                resp = self._create(labels=labels)
                self.assertEqual(resp.status_code, 400, resp.content)
        self.assertFalse(AlertRule.objects.filter(name="backups failing").exists())

    def test_labels_can_be_changed_and_cleared(self):
        rule_id = self._create(labels={"rule": "a"}).json()["id"]
        url = f"/api/v1/alerts/rules/{rule_id}/"
        self.assertEqual(self.client.patch(url, {"labels": {"rule": "b"}}, format="json")
                         .json()["labels"], {"rule": "b"})
        self.assertEqual(self.client.patch(url, {"labels": {}}, format="json")
                         .json()["labels"], {})


class ProviderValidationTests(TestCase):
    def setUp(self):
        self.client = APIClient()
        self.client.force_authenticate(_user("prov-admin", Role.ADMIN))
        _watched("prov-watched")

    def test_a_provider_that_is_not_a_plain_name_is_refused(self):
        for provider in ("x'; Remove-Item C:\\ -Recurse; '", "a$(whoami)", "a`b", "a;b"):
            with self.subTest(provider=provider):
                resp = self.client.post(INDEX, {"name": "p", "kind": "eventlog", "params": {
                    "log": "System", "provider": provider}}, format="json")
                self.assertEqual(resp.status_code, 400, resp.content)
        resp = self.client.post(INDEX, {"name": "p2", "kind": "eventlog", "params": {
            "log": "System", "provider": "Service Control Manager"}}, format="json")
        self.assertEqual(resp.status_code, 201, resp.content)


class LogWatchNameTests(TestCase):
    """One name, one series: an agent reports a count per rule name, so two
    rules a host could both receive must never share one."""

    def setUp(self):
        self.client = APIClient()
        self.client.force_authenticate(_user("names-admin", Role.ADMIN))
        _watched("names-watched")

    def _post(self, name, log="System"):
        return self.client.post(INDEX, {"name": name, "kind": "eventlog",
                                        "params": {"log": log}}, format="json")

    def test_a_second_rule_with_a_taken_name_is_refused(self):
        self.assertEqual(self._post("disk-errors").status_code, 201)
        resp = self._post("disk-errors", log="Application")
        self.assertEqual(resp.status_code, 400, resp.content)
        self.assertIn("name", resp.json()["error"].lower())

    def test_the_name_check_ignores_case(self):
        self.assertEqual(self._post("disk-errors").status_code, 201)
        self.assertEqual(self._post("Disk-Errors").status_code, 400)

    def test_renaming_onto_a_taken_name_is_refused(self):
        self.assertEqual(self._post("a-rule").status_code, 201)
        other = self._post("b-rule").json()["id"]
        resp = self.client.patch(f"{INDEX}{other}/", {"name": "a-rule"}, format="json")
        self.assertEqual(resp.status_code, 400, resp.content)

    def test_a_site_rule_cannot_shadow_a_global_one(self):
        LogWatchRule.objects.create(name="global-one", kind="eventlog", site_id=None,
                                    params={"log": "System", "levels": [1, 2]})
        site_rule = LogWatchRule(name="global-one", kind="eventlog",
                                 site_id=__import__("uuid").uuid4(), params={})
        from .logwatch_views import _name_taken

        self.assertTrue(_name_taken(site_rule.name, site_rule.site_id))

    def test_the_security_log_in_any_case_counts_as_security(self):
        from .serializers import LogWatchRuleSerializer

        ser = LogWatchRuleSerializer(data={"name": "s", "kind": "eventlog",
                                           "params": {"log": "security"}})
        self.assertTrue(ser.is_valid(), ser.errors)
        self.assertEqual(ser.validated_data["params"]["log"], "Security")

    def test_the_push_never_carries_two_rules_with_one_name(self):
        host = _watched("dup-host")
        for site_id in (None, None):
            LogWatchRule.objects.create(name="dup", kind="eventlog", site_id=site_id,
                                        params={"log": "System", "levels": [1, 2]})
        self.assertEqual([r["name"] for r in rules_for_host(host)], ["dup"])
