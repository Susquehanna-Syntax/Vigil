"""What the stack endpoints tell someone who works at one site only."""
from vigil.testsupport import require_business_module

require_business_module()
from django.contrib.auth import get_user_model  # noqa: E402
from django.test import TestCase  # noqa: E402

from apps.accounts.models import Role  # noqa: E402
from apps.hosts.models import Host  # noqa: E402
from apps_business.sites.models import HostSiteAssignment, Site, UserSiteRole  # noqa: E402

from .models import ContainerUpdatePolicy, ContainerUpdateRun, ManagedStack  # noqa: E402

BASE = "/api/v1/stacks/"
COMPOSE = "services:\n  web:\n    image: nginx\n"


class OneSiteTests(TestCase):
    def setUp(self):
        self.user = get_user_model().objects.create_user("sam", password="x")
        self.west, self.lab = (self._site(name) for name in ("west", "lab"))
        UserSiteRole.objects.create(user=self.user, site=self.west["site"], role=Role.ADMIN)
        self.client.force_login(self.user)

    def _site(self, name):
        site = Site.objects.create(name=name, slug=name)
        host = Host.objects.create(hostname=f"{name}-1", agent_token=f"tok-{name}", mode="managed")
        HostSiteAssignment.objects.create(host=host, site=site)
        stack = ManagedStack.objects.create(host=host, name=f"{name}-app", compose_yaml=COMPOSE)
        by_host = ContainerUpdatePolicy.objects.create(name=f"{name}-host", host=host)
        by_stack = ContainerUpdatePolicy.objects.create(name=f"{name}-stack", stack=stack)
        ContainerUpdateRun.objects.create(policy=by_host, host=host, container=f"{name}-web", log="pulled")
        return {"site": site, "host": host, "policies": [by_host, by_stack]}

    def _get(self, path):
        response = self.client.get(BASE + path)
        self.assertEqual(response.status_code, 200)
        return response.json()

    def test_update_policies_and_history_are_the_sites_own(self):
        ContainerUpdatePolicy.objects.create(name="tagged", tag="web")
        self.assertEqual({p["name"] for p in self._get("update-policies/")["policies"]},
                         {"west-host", "west-stack", "tagged"})
        self.assertEqual([r["container"] for r in self._get("update-runs/")["runs"]], ["west-web"])
        self.assertEqual(self._get(f"update-runs/?host={self.lab['host'].pk}")["runs"], [])
        for policy in self.lab["policies"]:
            self.assertEqual(self.client.get(f"{BASE}update-policies/{policy.pk}/").status_code, 404)
        for policy in self.west["policies"]:
            self._get(f"update-policies/{policy.pk}/")

    def test_a_viewer_elsewhere_does_not_get_its_compose_files(self):
        UserSiteRole.objects.create(user=self.user, site=self.lab["site"], role=Role.VIEWER)
        self.assertEqual([s["name"] for s in self._get("")["results"]], ["west-app"])
