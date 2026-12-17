"""Site scope on wizard picker answers (wiz.1).

A wizard picker may only resolve an object the answering user can see, so a
host that lives in another site must be refused by id and named by field. This
needs the Business apps (sites + host assignments), hence the module-level skip.
"""
import uuid

from django.contrib.auth import get_user_model
from django.test import TestCase

from apps.accounts.models import Role
from apps.hosts.models import Host, Tag
from apps.policies.models import AppRule, UpdatePolicy
from apps.wizards.models import Wizard, WizardRun
from vigil.testsupport import require_business_module

# Exercises core with the Business apps; a source checkout has none.
require_business_module()
from apps_business.sites.models import HostSiteAssignment, Site, UserSiteRole

BASE = "/api/v1/wizards/"

# A host picker whose answer must be checked against the caller's site scope.
# The template is a self-contained valid task so that an in-scope host yields a
# clean 200 preview and the only reason to fail is the refused picker.
STEPS = [{"id": "s1", "title": "Pick",
          "fields": [{"id": "host1", "type": "host"}]}]
TAG_STEPS = [{"id": "s1", "title": "Pick",
              "fields": [{"id": "tag1", "type": "tag"}]}]
SITE_STEPS = [{"id": "s1", "title": "Pick",
               "fields": [{"id": "site1", "type": "site"}]}]
APP_RULE_STEPS = [{"id": "s1", "title": "Pick",
                   "fields": [{"id": "policy_id", "type": "text"}]}]
APP_RULE_TEMPLATE = (
    "policy: \"{{ answers.policy_id }}\"\n"
    "app: nginx\n"
    "source: \"\"\n"
    "state: latest\n"
    "version: \"\"\n"
)
TEMPLATE = (
    "name: Housekeeping\n"
    "risk: low\n"
    "actions:\n"
    "  - id: c\n"
    "    type: clear_temp_files\n"
    "    params: {}\n"
)


def _user(name):
    return get_user_model().objects.create_user(username=name, password="pw")


def _superuser(name):
    user = _user(name)
    user.is_superuser = True
    user.save(update_fields=["is_superuser"])
    return user


def _host(name, site):
    host = Host.objects.create(hostname=name, agent_token=f"tok-{name}",
                               status=Host.Status.ONLINE, mode="managed", tags=[])
    HostSiteAssignment.objects.create(host=host, site=site)
    return host


class HostScopeTests(TestCase):
    def setUp(self):
        self.site_a = Site.objects.create(name="Alpha", slug="alpha")
        self.site_b = Site.objects.create(name="Bravo", slug="bravo")
        self.host_a = _host("alpha-1", self.site_a)
        self.host_b = _host("bravo-1", self.site_b)

        # An admin scoped to site A only: a single site row restricts them to
        # site A's objects (and globals), so site B's host is invisible.
        self.admin = _user("site-admin")
        UserSiteRole.objects.create(user=self.admin, site=self.site_a, role=Role.ADMIN)

        self.wizard = Wizard.objects.create(
            name="Touch a host", slug="touch-host", target="task",
            steps=STEPS, template=TEMPLATE, created_by=self.admin)
        self.client.force_login(self.admin)

    def _errors_mention_host_field(self, payload):
        return any("host1" in str(e) for e in payload["errors"])

    def test_preview_refuses_a_host_the_user_cannot_see(self):
        resp = self.client.post(f"{BASE}{self.wizard.id}/preview/",
                                {"answers": {"host1": str(self.host_b.id)}},
                                content_type="application/json")
        self.assertEqual(resp.status_code, 400, resp.content)
        self.assertTrue(resp.json()["errors"])
        self.assertTrue(self._errors_mention_host_field(resp.json()))

    def test_preview_accepts_a_visible_host(self):
        resp = self.client.post(f"{BASE}{self.wizard.id}/preview/",
                                {"answers": {"host1": str(self.host_a.id)}},
                                content_type="application/json")
        self.assertEqual(resp.status_code, 200, resp.content)
        errors = resp.json()["errors"]
        self.assertFalse(any("host1" in str(e) for e in errors))

    def test_create_refuses_a_foreign_host_and_saves_nothing(self):
        resp = self.client.post(f"{BASE}{self.wizard.id}/create/",
                                {"answers": {"host1": str(self.host_b.id)}},
                                content_type="application/json")
        self.assertEqual(resp.status_code, 400, resp.content)
        self.assertTrue(self._errors_mention_host_field(resp.json()))
        self.assertFalse(WizardRun.objects.exists())


class TagScopeTests(TestCase):
    def setUp(self):
        self.site_a = Site.objects.create(name="Alpha", slug="alpha")
        self.site_b = Site.objects.create(name="Bravo", slug="bravo")
        self.tag_a = Tag.objects.create(name="alpha-tag", site_id=self.site_a.pk)
        self.tag_b = Tag.objects.create(name="bravo-tag", site_id=self.site_b.pk)

        self.admin = _user("tag-admin")
        UserSiteRole.objects.create(user=self.admin, site=self.site_a, role=Role.ADMIN)

        self.wizard = Wizard.objects.create(
            name="Touch a tag", slug="touch-tag", target="task",
            steps=TAG_STEPS, template=TEMPLATE, created_by=self.admin)
        self.client.force_login(self.admin)

    def _errors_mention_tag_field(self, payload):
        return any("tag1" in str(e) for e in payload["errors"])

    def test_preview_refuses_a_tag_the_user_cannot_see(self):
        resp = self.client.post(f"{BASE}{self.wizard.id}/preview/",
                                {"answers": {"tag1": self.tag_b.name}},
                                content_type="application/json")
        self.assertEqual(resp.status_code, 400, resp.content)
        self.assertTrue(resp.json()["errors"])
        self.assertTrue(self._errors_mention_tag_field(resp.json()))

    def test_preview_accepts_a_visible_tag(self):
        resp = self.client.post(f"{BASE}{self.wizard.id}/preview/",
                                {"answers": {"tag1": self.tag_a.name}},
                                content_type="application/json")
        self.assertEqual(resp.status_code, 200, resp.content)
        self.assertFalse(self._errors_mention_tag_field(resp.json()))

    def test_create_refuses_a_foreign_tag_and_saves_nothing(self):
        resp = self.client.post(f"{BASE}{self.wizard.id}/create/",
                                {"answers": {"tag1": self.tag_b.name}},
                                content_type="application/json")
        self.assertEqual(resp.status_code, 400, resp.content)
        self.assertTrue(self._errors_mention_tag_field(resp.json()))
        self.assertFalse(WizardRun.objects.exists())


class SiteScopeTests(TestCase):
    def setUp(self):
        self.site_a = Site.objects.create(name="Alpha", slug="alpha")
        self.site_b = Site.objects.create(name="Bravo", slug="bravo")
        self.missing_site_id = str(uuid.uuid4())

        self.admin = _user("site-admin")
        UserSiteRole.objects.create(user=self.admin, site=self.site_a, role=Role.ADMIN)

        self.wizard = Wizard.objects.create(
            name="Touch a site", slug="touch-site", target="task",
            steps=SITE_STEPS, template=TEMPLATE, created_by=self.admin)
        self.client.force_login(self.admin)

    def _errors_mention_site_field(self, payload):
        return any("site1" in str(e) for e in payload["errors"])

    def test_preview_refuses_a_site_the_user_cannot_see(self):
        resp = self.client.post(f"{BASE}{self.wizard.id}/preview/",
                                {"answers": {"site1": str(self.site_b.pk)}},
                                content_type="application/json")
        self.assertEqual(resp.status_code, 400, resp.content)
        self.assertTrue(resp.json()["errors"])
        self.assertTrue(self._errors_mention_site_field(resp.json()))

    def test_preview_accepts_a_visible_site(self):
        resp = self.client.post(f"{BASE}{self.wizard.id}/preview/",
                                {"answers": {"site1": str(self.site_a.pk)}},
                                content_type="application/json")
        self.assertEqual(resp.status_code, 200, resp.content)
        self.assertFalse(self._errors_mention_site_field(resp.json()))

    def test_preview_refuses_a_nonexistent_site_for_a_scoped_admin(self):
        resp = self.client.post(f"{BASE}{self.wizard.id}/preview/",
                                {"answers": {"site1": self.missing_site_id}},
                                content_type="application/json")
        self.assertEqual(resp.status_code, 400, resp.content)
        self.assertTrue(self._errors_mention_site_field(resp.json()))

    def test_superuser_preview_refuses_a_nonexistent_site(self):
        global_admin = _superuser("global-site-admin")
        self.client.force_login(global_admin)
        resp = self.client.post(f"{BASE}{self.wizard.id}/preview/",
                                {"answers": {"site1": self.missing_site_id}},
                                content_type="application/json")
        self.assertEqual(resp.status_code, 400, resp.content)
        self.assertTrue(self._errors_mention_site_field(resp.json()))

    def test_create_refuses_a_foreign_site_and_saves_nothing(self):
        resp = self.client.post(f"{BASE}{self.wizard.id}/create/",
                                {"answers": {"site1": str(self.site_b.pk)}},
                                content_type="application/json")
        self.assertEqual(resp.status_code, 400, resp.content)
        self.assertTrue(self._errors_mention_site_field(resp.json()))
        self.assertFalse(WizardRun.objects.exists())

    def test_superuser_create_refuses_a_nonexistent_site_and_saves_nothing(self):
        global_admin = _superuser("global-site-admin")
        self.client.force_login(global_admin)
        resp = self.client.post(f"{BASE}{self.wizard.id}/create/",
                                {"answers": {"site1": self.missing_site_id}},
                                content_type="application/json")
        self.assertEqual(resp.status_code, 400, resp.content)
        self.assertTrue(self._errors_mention_site_field(resp.json()))
        self.assertFalse(WizardRun.objects.exists())


class AppRuleScopeTests(TestCase):
    def setUp(self):
        self.site_a = Site.objects.create(name="Alpha", slug="alpha")
        self.site_b = Site.objects.create(name="Bravo", slug="bravo")
        self.policy_a = UpdatePolicy.objects.create(name="Alpha policy",
                                                    site_id=self.site_a.pk)
        self.policy_b = UpdatePolicy.objects.create(name="Bravo policy",
                                                    site_id=self.site_b.pk)

        self.admin = _user("app-rule-admin")
        UserSiteRole.objects.create(user=self.admin, site=self.site_a, role=Role.ADMIN)

        self.wizard = Wizard.objects.create(
            name="Touch a policy", slug="touch-policy", target="app_rule",
            steps=APP_RULE_STEPS, template=APP_RULE_TEMPLATE, created_by=self.admin)
        self.client.force_login(self.admin)

    def _errors_mention_policy_field(self, payload):
        return any("policy" in str(e) for e in payload["errors"])

    def test_preview_refuses_a_policy_the_user_cannot_see(self):
        resp = self.client.post(f"{BASE}{self.wizard.id}/preview/",
                                {"answers": {"policy_id": str(self.policy_b.pk)}},
                                content_type="application/json")
        self.assertEqual(resp.status_code, 200, resp.content)
        self.assertTrue(self._errors_mention_policy_field(resp.json()))

    def test_preview_accepts_a_visible_policy(self):
        resp = self.client.post(f"{BASE}{self.wizard.id}/preview/",
                                {"answers": {"policy_id": str(self.policy_a.pk)}},
                                content_type="application/json")
        self.assertEqual(resp.status_code, 200, resp.content)
        self.assertFalse(resp.json()["errors"])

    def test_create_refuses_a_foreign_policy_and_makes_no_rule(self):
        resp = self.client.post(f"{BASE}{self.wizard.id}/create/",
                                {"answers": {"policy_id": str(self.policy_b.pk)}},
                                content_type="application/json")
        self.assertIn(resp.status_code, (400, 403, 404), resp.content)
        self.assertFalse(AppRule.objects.exists())
        run = WizardRun.objects.get(wizard=self.wizard)
        self.assertEqual(run.status, WizardRun.Status.FAILED)
        self.assertEqual(run.created_type, "")
        self.assertEqual(run.created_id, "")
