"""RBAC surface for the logs API (Spec 6)."""
from django.contrib.auth import get_user_model
from django.test import TestCase
from django.utils.timezone import now

from apps.accounts.models import Role, UserProfile
from apps.accounts.permissions import CAPABILITIES
from apps.hosts.models import Host
from apps.logs.models import LogEntry, LogRetention, LogShipRule
from rest_framework.test import APIClient
from vigil.testsupport import requires_business

SEARCH = "/api/v1/logs/"
RULES = "/api/v1/logs/rules/"
RETENTION = "/api/v1/logs/retention/"


def _user(username, role):
    user = get_user_model().objects.create_user(username, password="pw")
    UserProfile.objects.create(user=user, role=role)
    return user


class CapabilityRegistryTests(TestCase):
    def test_logs_registered_with_its_verbs(self):
        self.assertEqual(CAPABILITIES["logs"], frozenset({"view", "tail", "manage"}))


class SearchPermissionTests(TestCase):
    def setUp(self):
        self.host = Host.objects.create(hostname="perm-1", agent_token="tok-perm-1",
                                        status=Host.Status.ONLINE)

    def as_(self, role, username):
        client = APIClient()
        client.force_authenticate(_user(username, role))
        return client

    def test_anonymous_denied(self):
        self.assertEqual(APIClient().get(SEARCH).status_code, 401)

    def test_viewer_may_search(self):
        self.assertEqual(self.as_(Role.VIEWER, "p-view").get(SEARCH).status_code, 200)

    def test_operator_may_search(self):
        self.assertEqual(self.as_(Role.OPERATOR, "p-op").get(SEARCH).status_code, 200)

    def test_admin_may_search(self):
        self.assertEqual(self.as_(Role.ADMIN, "p-adm").get(SEARCH).status_code, 200)


class RulesPermissionTests(TestCase):
    def as_(self, role, username):
        client = APIClient()
        client.force_authenticate(_user(username, role))
        return client

    def test_viewer_cannot_list_create_or_touch_rules(self):
        viewer = self.as_(Role.VIEWER, "r-view")
        rule = LogShipRule.objects.create(name="r", sources=[], streams=[])
        self.assertEqual(viewer.get(RULES).status_code, 403)
        self.assertEqual(viewer.post(RULES, {"name": "x", "sources": [],
                                             "streams": []}, format="json").status_code, 403)
        detail = f"/api/v1/logs/rules/{rule.id}/"
        self.assertEqual(viewer.get(detail).status_code, 403)
        self.assertEqual(viewer.delete(detail).status_code, 403)

    def test_operator_cannot_touch_rules(self):
        op = self.as_(Role.OPERATOR, "r-op")
        self.assertEqual(op.get(RULES).status_code, 403)
        self.assertEqual(op.post(RULES, {"name": "x", "sources": [], "streams": []},
                                 format="json").status_code, 403)

    def test_admin_crud_round_trip(self):
        adm = self.as_(Role.ADMIN, "r-adm")
        created = adm.post(RULES, {"name": "journald only", "target": "all",
                                   "sources": ["journald"], "streams": ["nginx*"],
                                   "min_severity": 3,
                                   "max_lines_per_minute": 120}, format="json")
        self.assertEqual(created.status_code, 201, created.content)
        rule_id = created.json()["id"]
        rule = LogShipRule.objects.get(pk=rule_id)
        self.assertEqual(rule.name, "journald only")
        self.assertEqual(rule.min_severity, 3)

        patched = adm.patch(f"/api/v1/logs/rules/{rule_id}/",
                            {"enabled": False, "max_lines_per_minute": 60},
                            format="json")
        self.assertEqual(patched.status_code, 200, patched.content)
        rule.refresh_from_db()
        self.assertFalse(rule.enabled)
        self.assertEqual(rule.max_lines_per_minute, 60)

        listed = adm.get(RULES).json()
        self.assertIn(rule_id, [r["id"] for r in listed["rules"]])
        self.assertEqual(adm.delete(f"/api/v1/logs/rules/{rule_id}/").status_code, 204)
        self.assertFalse(LogShipRule.objects.filter(pk=rule_id).exists())

    def test_body_site_id_is_never_a_direct_write(self):
        # The serializer never copies site_id onto the row: the writer's
        # authority places the rule (global here, no site asked for).
        adm = self.as_(Role.ADMIN, "r-adm3")
        created = adm.post(RULES, {"name": "no site asked", "target": "all",
                                   "sources": [], "streams": []}, format="json")
        self.assertEqual(created.status_code, 201, created.content)
        self.assertIsNone(created.json()["site_id"])

    def test_sources_may_not_aim_at_the_server_audit_stream(self):
        adm = self.as_(Role.ADMIN, "r-adm4")
        resp = adm.post(RULES, {"name": "audit steering", "target": "all",
                                "sources": ["vigil"], "streams": []}, format="json")
        self.assertEqual(resp.status_code, 400)


class RetentionPermissionTests(TestCase):
    def as_(self, role, username):
        client = APIClient()
        client.force_authenticate(_user(username, role))
        return client

    def test_viewer_denied_on_retention(self):
        # Spec 8: the retention window is a storage setting; rules and
        # retention are logs:manage on both verbs, read included.
        viewer = self.as_(Role.VIEWER, "t-view")
        self.assertEqual(viewer.get(RETENTION).status_code, 403)
        self.assertEqual(viewer.put(RETENTION, {"days": 3}, format="json").status_code, 403)

    def test_admin_sets_days(self):
        adm = self.as_(Role.ADMIN, "t-adm")
        resp = adm.put(RETENTION, {"days": 30}, format="json")
        self.assertEqual(resp.status_code, 200, resp.content)
        self.assertEqual(LogRetention.load().days, 30)
        read = adm.get(RETENTION)
        self.assertEqual(read.status_code, 200)
        self.assertEqual(read.json()["days"], 30)

    def test_days_out_of_range_400(self):
        adm = self.as_(Role.ADMIN, "t-adm2")
        for days in (0, 366, "x"):
            self.assertEqual(adm.put(RETENTION, {"days": days}, format="json").status_code, 400)


@requires_business
class RuleSiteScopeTests(TestCase):
    """Rules follow the existing scoping helpers (Specs 2 and 7)."""

    def setUp(self):
        from apps_business.sites.models import HostSiteAssignment, Site
        self.west = Site.objects.create(name="West", slug="west-rp")
        self.east = Site.objects.create(name="East", slug="east-rp")
        self.west_host = Host.objects.create(hostname="rp-west", agent_token="tok-rp-w")
        self.east_host = Host.objects.create(hostname="rp-east", agent_token="tok-rp-e")
        HostSiteAssignment.objects.create(host=self.west_host, site=self.west)
        HostSiteAssignment.objects.create(host=self.east_host, site=self.east)
        self.westy = self._client("rp-westy", self.west)

    def _client(self, username, site):
        from apps_business.sites.models import UserSiteRole
        user = get_user_model().objects.create_user(username, password="pw")
        UserProfile.objects.create(user=user, role=Role.OPERATOR)
        UserSiteRole.objects.create(user=user, site=site, role=Role.ADMIN)
        client = APIClient()
        client.force_authenticate(user)
        return client

    def _rule(self, site, **kw):
        kw.setdefault("name", f"rule-{site.pk if site else 'global'}")
        kw.setdefault("sources", [])
        kw.setdefault("streams", [])
        return LogShipRule.objects.create(site_id=site.pk if site else None, **kw)

    def test_rule_is_placed_in_the_writer_site(self):
        resp = self.westy.post(RULES, {"name": "west ships", "target": "all",
                                       "sources": [], "streams": [],
                                       "site_id": str(self.west.pk)}, format="json")
        self.assertEqual(resp.status_code, 201, resp.content)
        self.assertEqual(resp.json()["site_id"], str(self.west.pk))
        self.assertEqual(LogShipRule.objects.get(pk=resp.json()["id"]).site_id,
                         self.west.pk)

    def test_site_admin_cannot_place_a_rule_globally(self):
        resp = self.westy.post(RULES, {"name": "everywhere", "target": "all",
                                       "sources": [], "streams": []}, format="json")
        self.assertEqual(resp.status_code, 403)
        self.assertFalse(LogShipRule.objects.filter(name="everywhere").exists())

    def test_foreign_or_unknown_site_is_refused(self):
        resp = self.westy.post(RULES, {"name": "east guess", "target": "all",
                                       "sources": [], "streams": [],
                                       "site_id": str(self.east.pk)}, format="json")
        self.assertEqual(resp.status_code, 404)
        resp = self.westy.post(RULES, {"name": "uuid guess", "target": "all",
                                       "sources": [], "streams": [],
                                       "site_id": "0f47b3f8-cf1b-4f46-b6a0-0a1cd0d5c0de"},
                               format="json")
        self.assertEqual(resp.status_code, 404)

    def test_target_host_must_be_in_the_writers_reach(self):
        # A host in another site is not a choice for this writer at all.
        resp = self.westy.post(RULES, {"name": "reach", "target": "hosts",
                                       "target_hosts": [str(self.east_host.pk)],
                                       "sources": [], "streams": [],
                                       "site_id": str(self.west.pk)}, format="json")
        self.assertEqual(resp.status_code, 400)
        resp = self.westy.post(RULES, {"name": "reach", "target": "hosts",
                                       "target_hosts": [str(self.west_host.pk)],
                                       "sources": [], "streams": [],
                                       "site_id": str(self.west.pk)}, format="json")
        self.assertEqual(resp.status_code, 201, resp.content)

    def test_a_sites_rule_stays_with_that_site(self):
        rule = self._rule(self.west, target="site", target_site=self.west.pk)
        url = f"/api/v1/logs/rules/{rule.pk}/"
        self.assertEqual(self.westy.patch(url, {"target_site": str(self.east.pk)}, format="json").status_code, 400)
        self.assertEqual(self.westy.patch(url, {"target": "all"}, format="json").status_code, 200)

    def test_foreign_rule_is_invisible(self):
        east_rule = self._rule(self.east)
        detail = f"/api/v1/logs/rules/{east_rule.pk}/"
        self.assertEqual(self.westy.get(detail).status_code, 404)
        self.assertEqual(self.westy.patch(detail, {"enabled": False},
                                          format="json").status_code, 404)
        self.assertEqual(self.westy.delete(detail).status_code, 404)
        listed = self.westy.get(RULES).json()["rules"]
        self.assertNotIn(str(east_rule.pk), [r["id"] for r in listed])

    def test_global_rule_is_readable_but_not_writable(self):
        global_rule = self._rule(None)
        detail = f"/api/v1/logs/rules/{global_rule.pk}/"
        self.assertEqual(self.westy.get(detail).status_code, 200)
        self.assertEqual(self.westy.patch(detail, {"enabled": False},
                                          format="json").status_code, 403)
        self.assertEqual(self.westy.delete(detail).status_code, 403)
        global_rule.refresh_from_db()
        self.assertTrue(global_rule.enabled)

    def test_update_cannot_move_a_rule(self):
        rule = self._rule(self.west)
        resp = self.westy.patch(f"/api/v1/logs/rules/{rule.pk}/",
                                {"name": "renamed", "site_id": str(self.east.pk)},
                                format="json")
        self.assertEqual(resp.status_code, 200, resp.content)
        rule.refresh_from_db()
        self.assertEqual(rule.name, "renamed")
        self.assertEqual(rule.site_id, self.west.pk)

    def test_site_rule_steers_only_its_own_hosts(self):
        from apps.logs.rules import matching_rules
        self.west_host.tags = ["prod"]
        self.west_host.save()
        self.east_host.tags = ["prod"]
        self.east_host.save()
        for rule in (self._rule(self.west, target="all"),
                     self._rule(self.west, target="tags", target_tags=["prod"])):
            self.assertIn(rule, matching_rules(self.west_host))
            self.assertNotIn(rule, matching_rules(self.east_host))
        global_rule = self._rule(None, target="all")
        self.assertIn(global_rule, matching_rules(self.west_host))
        self.assertIn(global_rule, matching_rules(self.east_host))


@requires_business
class PerSiteReadTests(TestCase):
    """logs:view is asked per site: an operator's role in a site says whether
    that site's lines are theirs to read."""

    def setUp(self):
        from apps_business.sites.models import HostSiteAssignment, Site, UserSiteRole
        self.west = Site.objects.create(name="West", slug="west-lr")
        self.east = Site.objects.create(name="East", slug="east-lr")
        self.user = _user("lr-op", Role.OPERATOR)
        self.roles, self.lines = {}, {}
        for site in (self.west, self.east):
            host = Host.objects.create(hostname=f"lr-{site.slug}", agent_token=f"tok-{site.slug}")
            HostSiteAssignment.objects.create(host=host, site=site)
            self.lines[site] = LogEntry.objects.create(
                host=host, source="syslog", stream="s", message=site.name, ts=now())
            self.roles[site] = UserSiteRole.objects.create(
                user=self.user, site=site, role=Role.OPERATOR)
        self.client = APIClient()
        self.client.force_authenticate(self.user)

    def grant(self, site):
        self.roles[site].capabilities.create(app="logs", verb="view")

    def test_no_site_grants_it_so_every_read_is_refused(self):
        for path in (SEARCH, f"{SEARCH}export/", f"{SEARCH}{self.lines[self.west].pk}/context/"):
            self.assertEqual(self.client.get(path).status_code, 403, path)

    def test_only_the_site_that_grants_it_is_read(self):
        self.grant(self.west)
        found = [row["message"] for row in self.client.get(SEARCH).json()["entries"]]
        self.assertEqual(found, ["West"])
        export = self.client.get(f"{SEARCH}export/").content.decode()
        self.assertIn("West", export)
        self.assertNotIn("East", export)
        self.assertEqual(self.client.get(f"{SEARCH}{self.lines[self.west].pk}/context/").status_code, 200)
        self.assertEqual(self.client.get(f"{SEARCH}{self.lines[self.east].pk}/context/").status_code, 404)

    def test_an_unassigned_host_goes_by_the_global_role(self):
        from apps_business.sites.models import Site, UserSiteRole
        loose = Host.objects.create(hostname="lr-loose", agent_token="tok-lr-loose")
        LogEntry.objects.create(host=loose, source="syslog", message="Loose", ts=now())
        self.grant(self.west)
        glob = Site.objects.filter(is_global=True).first() or Site.objects.create(
            name="Global", slug="global-lr", is_global=True)
        role = UserSiteRole.objects.create(user=self.user, site=glob, role=Role.OPERATOR)
        read = lambda: {row["message"] for row in self.client.get(SEARCH).json()["entries"]}
        self.assertEqual(read(), {"West"})
        role.capabilities.create(app="logs", verb="view")
        self.assertEqual(read(), {"West", "Loose"})

    def test_viewers_and_operators_without_site_rows_are_unchanged(self):
        for name, role in (("lr-v", Role.VIEWER), ("lr-o", Role.OPERATOR)):
            client = APIClient()
            client.force_authenticate(_user(name, role))
            self.assertEqual(len(client.get(SEARCH).json()["entries"]), 2, name)
