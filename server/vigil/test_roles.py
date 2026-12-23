"""Signs in as a viewer and as an operator and tries every change Vigil offers,
on real objects of a site they belong to.

The two tables below are the whole answer to "what can they change?". A route
that is not in them must refuse. So a new page that forgets its role check fails
here, and a change to what a role may do shows up as a change to a table.
"""
import re
from datetime import date, timedelta
from unittest import mock

from django.contrib.auth import get_user_model
from django.test import TestCase
from django.urls import Resolver404, resolve

from apps.accounts.models import Role
from apps.aisuggest.models import AiProvider
from apps.alerts.models import Alert, AlertRule
from apps.catalog.models import CatalogPackage
from apps.localadmin.models import LocalAdminPolicy
from apps.relays.models import Relay
from apps.reprovision.models import InstallProfile, OSImage
from apps.sshkeys.models import SshKeySet
from vigil import licensing
from vigil import test_site_isolation as walk

#: Answers that mean no: sign in, not allowed, no such thing for you, no such verb.
REFUSED = {401, 402, 403, 404, 405}

#: Your own account, your own view of the app, and reading that happens to POST.
PERSONAL = {
    "DELETE api/v1/accounts/me/avatar/", "PUT api/v1/accounts/me/avatar/",
    "POST api/v1/accounts/session/activity/", "POST api/v1/accounts/tokens/",
    "POST api/v1/accounts/totp/enroll/", "POST api/v1/accounts/totp/enroll/confirm/",
    "POST api/v1/accounts/totp/disable/",
    "POST api/v1/accounts/security-keys/assert/", "POST api/v1/accounts/security-keys/assert/options/",
    "POST api/v1/accounts/security-keys/register/", "POST api/v1/accounts/security-keys/register/options/",
    "DELETE api/v1/hosts/<uuid:host_id>/pin/", "PUT api/v1/hosts/<uuid:host_id>/pin/",
    "PUT api/v1/scope/selection/", "POST api/v1/dashboards/",
    # Reads.
    "POST api/v1/compliance/benchmarks.html", "POST api/v1/compliance/exceptions.csv",
    "POST api/v1/compliance/export.csv", "POST api/v1/compliance/export.json",
    "POST api/v1/reports/preview/", "POST api/v1/tasks/definitions/validate/",
    "POST api/v1/hosts/<uuid:host_id>/poll/",
}
#: Refused with 400 for an empty request, before the role is looked at. Each is
#: tried again with a complete request in test_a_viewer_with_a_complete_request.
CHECKS_THE_REQUEST_FIRST = {
    "POST api/v1/alerts/bulk/", "POST api/v1/compliance/exceptions/", "POST api/v1/rollouts/",
    "POST api/v1/compliance/scan/",
}
#: For machines, which prove themselves with a token of their own.
FOR_AGENTS = {"POST api/v1/register", "POST api/v1/reprovision/enroll"}
#: What an operator may do on top of a viewer.
OPERATOR = {
    "POST api/v1/alerts/devices/<uuid:alert_id>/acknowledge/", "POST api/v1/reports/",
    "POST api/v1/ai/suggest/alert/<uuid:alert_id>/", "POST api/v1/ai/suggest/fix-group/",
    "POST api/v1/ai/suggest/vuln/<uuid:finding_id>/",
}
#: Routes with nothing to try them on here, and what guards them instead.
UNTRIED = {
    "api/v1/accounts/tokens/<uuid:token_id>/": "your own tokens only",
    "api/v1/accounts/tokens/<uuid:token_id>/regenerate/": "your own tokens only",
    "api/v1/accounts/security-keys/<int:key_id>/": "your own keys only",
    "api/v1/builder/drafts/<uuid:draft_id>/": "admins, and your own drafts only (apps.builder tests)",
    "api/v1/hosts/<uuid:host_id>/wipe/approve/<int:approval_id>/": "admins only (apps.hosts tests)",
    "api/v1/alerts/rules/<uuid:rule_id>/overrides/<uuid:override_id>/": "admins only (apps.alerts tests)",
    "api/v1/backups/stores/<uuid:store_id>/": "full admins only (apps.stacks tests)",
    "api/v1/sites/grants/<int:grant_id>/": "admins of the whole install (Business tests)",
    "api/v1/instance/^upgrade/runs/(?P<run_id>[^/]+)/(?P<action>pause|resume|stop)/$":
        "admins of the whole install (apps.instance tests)",
}
EVERYONE = PERSONAL | CHECKS_THE_REQUEST_FIRST | FOR_AGENTS


class RoleTests(TestCase):
    @classmethod
    def setUpTestData(cls):
        # The same two sites, with one of everything in each.
        walk.SiteIsolationTests.setUpTestData.__func__(cls)
        cls.addClassCleanup(cls._media_override.disable)
        cls.mine = cls.objs[walk.MINE]
        cls.people = {}
        for role in (Role.VIEWER, Role.OPERATOR):
            user = get_user_model().objects.create_user(f"only-{role}", password="x")
            walk.UserSiteRole.objects.create(user=user, site=cls.west, role=role)
            cls.people[role] = user
        # Shared things, which the site walk skips because no site owns them.
        cls.shared = {
            "rule_id": AlertRule.objects.first().pk, "relay_id": Relay.objects.first().pk,
            "image_id": OSImage.objects.first().pk, "profile_id": InstallProfile.objects.first().pk,
            "user_id": cls.dana.pk,
            "provider_id": AiProvider.objects.create(name="Model", enabled=False).pk,
            "package_id": CatalogPackage.objects.create(source="winget", package_id="App", name="App").pk,
            "policy_id": LocalAdminPolicy.objects.create(name="Laptops", target_tags=["laptop"]).pk,
            "set_id": SshKeySet.objects.create(name="Keys", tag="web", user="ops").pk,
        }

    def setUp(self):
        self.client.raise_request_exception = False
        licensing.reload()
        licensing.set_license(walk._business_license())
        self.addCleanup(licensing.reload)

    def address(self, route):
        """The route with real ids in it, or None if this test has nothing of that kind."""
        shared = "/" + re.sub(r"<\w+:(\w+)>", lambda m: str(self.shared.get(m[1], m[0])), route)
        try:
            urls = [walk._fill(route, self.mine), shared]
        except LookupError:
            urls = [shared]
        for url in urls:
            try:
                resolve(url)
                return url
            except Resolver404:
                pass
        return None

    def allowed(self, role):
        """Every change this role is not refused, as "VERB route"."""
        self.client.force_login(self.people[role])
        found, tried, self.untried = set(), 0, set()
        with mock.patch("socket.socket.connect", side_effect=OSError("no network in this test")):
            for route, view in walk.all_routes():
                url = self.address(route) if route.startswith("api/v1/") else None
                if url is None and route.startswith("api/v1/"):
                    self.untried.add(route)
                for verb in walk.verb_set(view) if url else []:
                    if verb == "get":
                        continue
                    tried += 1
                    if walk.probe(self.client, verb, url).status_code not in REFUSED:
                        found.add(f"{verb.upper()} {route}")
        self.assertGreater(tried, 250, "the walk lost most of its routes")
        return found

    def test_a_viewer_changes_only_their_own_things(self):
        self.assertEqual(self.allowed(Role.VIEWER), EVERYONE)

    def test_an_operator_gets_exactly_these_on_top(self):
        self.assertEqual(self.allowed(Role.OPERATOR), EVERYONE | OPERATOR)

    def test_only_these_routes_are_left_out(self):
        self.allowed(Role.VIEWER)
        self.assertEqual({r for r in self.untried if not r.startswith("api/v1/agent/")}, set(UNTRIED))

    def test_a_viewer_with_a_complete_request(self):
        """The routes that look at the request first refuse a viewer too, once it is complete."""
        self.client.force_login(self.people[Role.VIEWER])
        host, alert, task = self.mine["host"], self.mine["alert"], self.mine["definition"]

        def post(path, body):
            return self.client.post(f"/api/v1/{path}", body, content_type="application/json")

        exception = {"rule_id": "r1", "reason": "test", "hosts": [str(host.pk)], "expires_at": str(date.today() + timedelta(days=30))}
        self.assertEqual(post("compliance/exceptions/", exception).status_code, 403)
        self.assertEqual(post("compliance/scan/", {"hosts": [str(host.pk)], "totp": "123456"}).status_code, 403)
        self.assertEqual(post("rollouts/", {"definition_id": str(task.pk)}).status_code, 403)

        bulk = post("alerts/bulk/", {"ids": [str(alert.pk)], "action": "acknowledge"})
        self.assertEqual((bulk.json()["updated"], bulk.json()["skipped"]), (0, 1))
        alert.refresh_from_db()
        self.assertEqual(alert.state, Alert.State.FIRING)

        # Even a task of the viewer's own never reaches a host.
        task.owner = self.people[Role.VIEWER]
        task.parsed_spec = {"actions": [{"id": "go", "type": "restart_service", "params": {"service": "nginx"}}]}
        task.save()
        with mock.patch("apps.tasks.views.deploy._verify_confirmation", return_value=None):
            sent = post(f"tasks/definitions/{task.pk}/deploy/", {"host_ids": [str(host.pk)]})
        self.assertEqual(sent.status_code, 403, sent.content)
