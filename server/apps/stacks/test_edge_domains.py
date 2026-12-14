"""dom.1: the managed Caddy edge and stack domains — rendering, validation,
the enable refusal gates, and route changes queueing edge_apply."""

import json
from pathlib import Path
from unittest import mock

from django.contrib.auth import get_user_model
from django.core.exceptions import ValidationError
from django.test import SimpleTestCase, TestCase
from rest_framework.test import APIClient

from apps.accounts.models import Role, UserProfile
from apps.hosts.models import DockerContainer, Host
from vigil.schema_check import assert_shape

from . import caddy_schema, edge
from .api_schema import (
    StacksDomainsListSerializer,
    StacksEdgeStatusSerializer,
    StacksTaskSerializer,
)
from .models import ManagedStack, StackDomain
from .validation import StackError, validate_compose

_TOTP = "apps.accounts.totp.require_totp_confirmation"
_FIXTURES = Path(__file__).parent / "fixtures"

ROUTES_0 = []
ROUTES_1 = [{"hostname": "api.example.com", "path_prefix": "", "https": True,
             "redirect_http": False, "dial": "media-jellyfin:8096"}]
ROUTES_2 = [{"hostname": "docs.example.com", "path_prefix": "/docs", "https": True,
             "redirect_http": True, "dial": "docs-www:80"},
            {"hostname": "app.internal.example.com", "path_prefix": "", "https": False,
             "redirect_http": False, "dial": "media-app:8080"}]

COMPOSE = """services:
  jellyfin:
    image: jellyfin/jellyfin:10.9
"""


class RenderTests(SimpleTestCase):
    def test_0_1_2_routes_match_the_fixtures(self):
        for n, routes in enumerate((ROUTES_0, ROUTES_1, ROUTES_2)):
            with self.subTest(routes=n):
                rendered = edge.render_caddy_config(routes)
                expected = json.loads((_FIXTURES / f"edge_caddy_{n}.json").read_text())
                self.assertEqual(rendered, expected)

    def test_a_longer_path_prefix_is_tried_before_a_shorter_one(self):
        """Caddy runs routes in order and the proxy ends the chain, so on one
        host the catch-all route must come after the /api route."""
        routes = [{"hostname": "app.example.com", "path_prefix": "", "https": True,
                   "redirect_http": False, "dial": "web:80"},
                  {"hostname": "app.example.com", "path_prefix": "/api", "https": True,
                   "redirect_http": False, "dial": "api:80"}]
        served = edge.render_caddy_config(routes)["apps"]["http"]["servers"]["vigil-https"]
        dials = [r["handle"][-1]["upstreams"][0]["dial"] for r in served["routes"]]
        self.assertEqual(dials, ["api:80", "web:80"])

    def test_the_render_is_deterministic_in_input_order(self):
        import random

        ordered = edge.render_caddy_config(ROUTES_2)
        shuffled = list(ROUTES_2)
        random.shuffle(shuffled)
        self.assertEqual(edge.render_caddy_config(shuffled), ordered)

    def test_the_admin_api_listens_on_the_unix_socket_only(self):
        cfg = edge.render_caddy_config(ROUTES_1)
        # Caddy's admin.listen is a single address string; a list is a load
        # error ("cannot unmarshal array"), so every route change would fail.
        self.assertEqual(cfg["admin"], {"listen": "unix//var/lib/vigil-edge/admin.sock"})

    def test_caddy_starts_with_its_admin_api_on_the_socket(self):
        # The image's own Caddyfile puts the admin API on TCP inside the
        # container, out of the agent's reach: no config could ever load.
        import yaml

        caddy = yaml.safe_load(edge.edge_compose_yaml())["services"]["caddy"]
        script = caddy["command"][2]
        self.assertEqual(caddy["command"][:2], ["sh", "-c"])
        self.assertIn("caddy run --resume --config /config/vigil-seed.json", script)
        self.assertIn('"listen": "unix//var/lib/vigil-edge/admin.sock"', script)
        self.assertIn("rm -f /var/lib/vigil-edge/admin.sock", script)
        self.assertNotIn("2019", script)

    def test_resolving_a_name_leaves_the_process_socket_timeout_alone(self):
        import socket

        before = socket.getdefaulttimeout()
        with mock.patch.object(edge.socket, "getaddrinfo", return_value=[]):
            edge.resolve_ips("app.example.com")
        self.assertEqual(socket.getdefaulttimeout(), before)

    def test_no_routes_leaves_both_servers_open_of_nothing(self):
        cfg = edge.render_caddy_config([])
        self.assertEqual(cfg["apps"]["http"]["servers"], {})

    def test_every_render_uses_only_fields_caddy_has(self):
        """Caddy refuses a config with an unknown field, so one wrong key
        fails every route on the host."""
        with self.settings(VIGIL_EDGE_ACME_EMAIL="ops@example.com"):
            for n, routes in enumerate((ROUTES_0, ROUTES_1, ROUTES_2)):
                with self.subTest(routes=n):
                    self.assertEqual(
                        caddy_schema.problems(edge.render_caddy_config(routes)), [])

    def test_the_acme_email_goes_on_the_default_acme_issuer(self):
        with self.settings(VIGIL_EDGE_ACME_EMAIL="ops@example.com"):
            cfg = edge.render_caddy_config(ROUTES_1)
        self.assertNotIn("email", cfg["apps"]["http"])
        policies = cfg["apps"]["tls"]["automation"]["policies"]
        # The catch-all policy (no subjects) is the last one.
        self.assertNotIn("subjects", policies[-1])
        self.assertEqual(policies[-1]["issuers"],
                         [{"module": "acme", "email": "ops@example.com"}])

    def test_no_acme_email_adds_no_tls_app(self):
        with self.settings(VIGIL_EDGE_ACME_EMAIL=""):
            cfg = edge.render_caddy_config(ROUTES_1)
        self.assertNotIn("tls", cfg["apps"])

    def test_the_edge_compose_is_a_valid_stack(self):
        validate_compose(edge.edge_compose_yaml())
        self.assertIn("vigil-edge", edge.edge_compose_yaml())

    def test_the_admin_dir_is_bindable_and_never_under_run(self):
        # /run is a forbidden stack bind — if the socket moved there the edge
        # stack itself would be refused at deploy time.
        self.assertTrue(edge.EDGE_ADMIN_DIR.startswith("/var/lib/"))
        self.assertNotIn("/run", edge.edge_compose_yaml())


class HostnameTests(SimpleTestCase):
    def test_good_names(self):
        for name in ("api.example.com", "a-b.example.co.uk", "x1.y2.z3.io",
                     "www.example.com "):
            with self.subTest(name=name):
                edge.validate_hostname(name)

    def test_bad_names(self):
        for name in ("API.example.com", "nodot", "-bad.example.com", "bad-.example.com",
                     "a b.example.com", "trailing.dot.example.com.", "a..b.example.com",
                     "_d.example.com", "toolong" + "x" * 63 + ".example.com", "", "/"):
            with self.subTest(name=name), self.assertRaises(StackError):
                edge.validate_hostname(name)

    def test_prefixes(self):
        self.assertEqual(edge.validate_prefix(""), "")
        self.assertEqual(edge.validate_prefix("  /docs/  "), "/docs")
        for bad in ("docs", "/../etc", "/a/../../b"):
            with self.subTest(bad=bad), self.assertRaises(StackError):
                edge.validate_prefix(bad)


class DomainModelTests(TestCase):
    def setUp(self):
        self.host_a = Host.objects.create(hostname="a", agent_token="tok-a", mode="managed")
        self.host_b = Host.objects.create(hostname="b", agent_token="tok-b", mode="managed")
        self.stack = ManagedStack.objects.create(
            host=self.host_a, name="media", compose_yaml=COMPOSE,
            working_dir="/opt/vigil/stacks/media")
        self.other = ManagedStack.objects.create(
            host=self.host_b, name="docs", compose_yaml=COMPOSE,
            working_dir="/opt/vigil/stacks/docs")

    def _domain(self, **over):
        body = {"stack": self.stack, "service": "jellyfin", "port": 8096,
                "hostname": "api.example.com", **over}
        return StackDomain(**body)

    def test_a_plain_row_saves(self):
        d = self._domain()
        d.full_clean()
        d.save()
        self.assertEqual(str(d), "api.example.com")

    def test_the_same_hostname_and_prefix_is_unique_install_wide(self):
        self._domain().save()
        dup = self._domain(stack=self.other)
        with self.assertRaises(ValidationError):
            dup.full_clean()
        # the same name on a second path is a second site, not a duplicate
        second = self._domain(path_prefix="/app")
        second.full_clean()
        second.save()

    def test_a_name_on_another_host_is_refused_even_on_another_path(self):
        # One name, one A record, one certificate: it cannot live on two hosts.
        self._domain().save()
        with self.assertRaises(ValidationError):
            self._domain(stack=self.other, path_prefix="/docs").full_clean()

    def test_validation_refusals(self):
        for over in ({"hostname": "NOPE.example.com"}, {"hostname": "nodot"},
                     {"port": 0}, {"port": 70000}, {"service": "Bad Service"},
                     {"redirect_http": True, "https": False}):
            with self.subTest(**over), self.assertRaises(ValidationError):
                self._domain(**over).full_clean()


class EdgeApiTests(TestCase):
    def setUp(self):
        self.host = Host.objects.create(
            hostname="nas", agent_token="nastok", status=Host.Status.ONLINE,
            mode="managed", ip_address="203.0.113.7",
            agent_features=["edge_proxy"])
        self.user = get_user_model().objects.create_user("a", password="x")
        UserProfile.objects.create(user=self.user, role=Role.ADMIN)
        self.client_api = APIClient()
        self.client_api.force_authenticate(self.user)
        self.stack_id = self.client_api.post(
            "/api/v1/stacks/",
            {"host_id": str(self.host.id), "name": "media", "compose_yaml": COMPOSE},
            format="json").json()["id"]

    def _post(self, url, body=None):
        with mock.patch(_TOTP, return_value=None):
            return self.client_api.post(url, body or {"totp": "1"}, format="json")

    def _enable(self):
        return self._post(f"/api/v1/stacks/edge/{self.host.id}/")

    def test_status_shape_before_and_after_enabling(self):
        resp = self.client_api.get(f"/api/v1/stacks/edge/{self.host.id}/")
        self.assertEqual(resp.status_code, 200)
        body = resp.json()
        assert_shape(self, body, StacksEdgeStatusSerializer)
        self.assertFalse(body["enabled"])
        self.assertIn("203.0.113.7", body["dns_hint"])
        self.assertTrue(self._enable().status_code == 201)
        body = self.client_api.get(f"/api/v1/stacks/edge/{self.host.id}/").json()
        assert_shape(self, body, StacksEdgeStatusSerializer)
        self.assertTrue(body["enabled"])

    def test_an_old_agent_cannot_be_asked_for_domains(self):
        self.host.agent_features = []
        self.host.save(update_fields=["agent_features"])
        resp = self._enable()
        self.assertEqual(resp.status_code, 400)
        self.assertIn("needs agent 2027.1", resp.json()["detail"])

    def test_a_published_80_blocks_enabling(self):
        DockerContainer.objects.create(
            host=self.host, container_id="c" * 64, name="nginx",
            ports=[{"private": 80, "public": 80, "type": "tcp"}])
        resp = self._enable()
        self.assertEqual(resp.status_code, 409)
        self.assertIn("nginx", resp.json()["detail"])
        self.assertIn("port 80", resp.json()["detail"])

    def test_the_edge_proxys_own_ports_do_not_block_a_refresh(self):
        self.assertEqual(self._enable().status_code, 201)
        DockerContainer.objects.create(
            host=self.host, container_id="e" * 64, name="vigil-edge-caddy-1",
            stack="vigil-edge", service="caddy",
            ports=[{"private": 80, "public": 80, "type": "tcp"},
                   {"private": 443, "public": 443, "type": "tcp"}])
        self.assertEqual(self._enable().status_code, 201)

    def test_a_udp_publish_is_not_a_conflict(self):
        DockerContainer.objects.create(
            host=self.host, container_id="c" * 64, name="quic",
            ports=[{"private": 443, "public": 443, "type": "udp"}])
        self.assertEqual(self._enable().status_code, 201)

    def test_enabling_queues_the_edge_stack_deploy(self):
        from apps.hosts.models import ContainerStack
        from apps.tasks.models import Task

        resp = self._enable()
        assert_shape(self, resp.json(), StacksTaskSerializer)
        stack = ManagedStack.objects.get(host=self.host, name="vigil-edge")
        self.assertEqual(stack.compose_yaml, edge.edge_compose_yaml())
        self.assertIn("image: caddy:2@sha256:", stack.compose_yaml)
        self.assertIn("vigil_edge_data", stack.compose_yaml)
        task = Task.objects.get(pk=resp.json()["task"])
        self.assertEqual(task.params["steps"][0]["action"], "stack_deploy")
        self.assertEqual(task.params["steps"][0]["params"]["project"], "vigil-edge")
        self.assertEqual(ContainerStack.objects.get(host=self.host, project="vigil-edge")
                         .ownership, ContainerStack.Ownership.MANAGED)

    def _add_domain(self, **over):
        body = {"totp": "1", "service": "jellyfin", "port": 8096,
                "hostname": "api.example.com", **over}
        return self._post(f"/api/v1/stacks/{self.stack_id}/domains/", body)

    def test_a_new_route_reloads_the_whole_host_config(self):
        from apps.tasks.models import Task

        self._enable()
        resp = self._add_domain()
        self.assertEqual(resp.status_code, 201, resp.content)
        task = Task.objects.get(pk=resp.json()["task"])
        step = task.params["steps"][0]
        self.assertEqual(step["action"], "edge_apply")
        params = step["params"]
        self.assertEqual(params["socket"], "/var/lib/vigil-edge/admin.sock")
        self.assertFalse(params["socket"].startswith("tcp"))
        self.assertEqual(params["network"], "vigil-edge")
        config = json.loads(params["config"])
        servers = config["apps"]["http"]["servers"]
        self.assertEqual(servers["vigil-https"]["routes"][0]["match"][0]["host"],
                         ["api.example.com"])
        self.assertEqual(
            servers["vigil-https"]["routes"][0]["handle"][0]["upstreams"][0]["dial"],
            "media-jellyfin:8096")
        self.assertEqual(json.loads(params["services"]), [{
            "project": "media", "service": "jellyfin", "alias": "media-jellyfin",
            "working_dir": "/opt/vigil/stacks/media", "compose_file": "compose.yaml"}])

    def test_routes_without_enabling_are_refused(self):
        resp = self._add_domain()
        self.assertEqual(resp.status_code, 400)
        self.assertIn("enable domains", resp.json()["detail"])

    def test_bad_bodies_are_refused(self):
        self._enable()
        for over in ({"hostname": "NOPE"}, {"port": "abc"}, {"port": 0},
                     {"service": "Bad Name"}):
            with self.subTest(**over):
                self.assertEqual(self._add_domain(**over).status_code, 400)

    def test_duplicates_are_refused(self):
        self._enable()
        self.assertEqual(self._add_domain().status_code, 201)
        self.assertEqual(self._add_domain().status_code, 400)

    def test_the_list_shows_dns_and_cert_state(self):
        self._enable()
        self._add_domain()
        with mock.patch("apps.stacks.edge.resolve_ips", return_value={"203.0.113.7"}):
            resp = self.client_api.get(f"/api/v1/stacks/{self.stack_id}/domains/")
        assert_shape(self, resp.json(), StacksDomainsListSerializer)
        row = resp.json()["results"][0]
        self.assertTrue(row["dns_ok"])
        self.assertEqual(row["cert_state"], "pending")
        self.assertIn("203.0.113.7", row["dns_hint"])
        self.host.ip_address = "198.51.100.9"
        self.host.save(update_fields=["ip_address"])
        with mock.patch("apps.stacks.edge.resolve_ips", return_value={"203.0.113.7"}), \
                mock.patch("apps.stacks.edge.edge_cert_names",
                           return_value={"api.example.com"}):
            row = self.client_api.get(
                f"/api/v1/stacks/{self.stack_id}/domains/").json()["results"][0]
        self.assertEqual(row["cert_state"], "issued")
        with mock.patch("apps.stacks.edge.resolve_ips", return_value=set()), \
                mock.patch("apps.stacks.edge.edge_cert_names", return_value=set()):
            row = self.client_api.get(
                f"/api/v1/stacks/{self.stack_id}/domains/").json()["results"][0]
        self.assertFalse(row["dns_ok"])
        self.assertEqual(row["cert_state"], "dns")

    def test_removing_a_route_reloads_without_it(self):
        from apps.tasks.models import Task

        self._enable()
        domain_id = self._add_domain().json()["id"]
        self._add_domain(hostname="other.example.com")
        with mock.patch(_TOTP, return_value=None):
            resp = self.client_api.delete(
                f"/api/v1/stacks/{self.stack_id}/domains/{domain_id}/", {"totp": "1"},
                format="json")
        self.assertEqual(resp.status_code, 200, resp.content)
        self.assertFalse(StackDomain.objects.filter(pk=domain_id).exists())
        task = Task.objects.get(pk=resp.json()["task"])
        config = json.loads(task.params["steps"][0]["params"]["config"])
        hosts = [r["match"][0]["host"][0] for r in config["apps"]["http"]["servers"]["vigil-https"]["routes"]]
        self.assertEqual(hosts, ["other.example.com"])
