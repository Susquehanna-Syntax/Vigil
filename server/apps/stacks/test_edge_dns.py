"""dom.2: DNS-01 certificates, wildcards and per-route options — the
rendered shapes, the sealed provider credentials, and the gates that keep the
tokens out of configs, task results and logs."""

import json
import logging
import uuid
from pathlib import Path
from unittest import mock

from django.contrib.auth import get_user_model
from django.core.exceptions import ValidationError
from django.db.models import ProtectedError
from django.test import SimpleTestCase, TestCase
from rest_framework.test import APIClient

from apps.accounts.models import Role, UserProfile
from apps.hosts.crypto import encrypt_secret
from apps.hosts.models import Host
from vigil.schema_check import assert_shape

from . import caddy_schema, edge
from .api_schema import (
    StacksDnsCredentialListSerializer,
    StacksDnsCredentialSerializer,
    StacksDomainsListSerializer,
    StacksRevealedDnsCredentialSerializer,
)
from .models import DnsProviderCredential, ManagedStack, StackDomain
from .validation import validate_compose

_TOTP = "apps.accounts.totp.require_totp_confirmation"
_FIXTURES = Path(__file__).parent / "fixtures"

CF_ID = "11111111-1111-2222-3333-444444444444"
R53_ID = "22222222-2222-3333-4444-555555555555"
CF_VAR = "VIGIL_DNS_CLOUDFLARE_11111111111122223333444444444444"

DNS01_ROUTE = [{"hostname": "api.example.com", "path_prefix": "", "https": True,
                "redirect_http": False, "dial": "media-jellyfin:8096",
                "tls_mode": "dns01", "dns_provider": "cloudflare",
                "dns_credential_id": CF_ID}]
WILDCARD_ROUTES = [
    {"hostname": "example.com", "path_prefix": "", "https": True,
     "redirect_http": False, "dial": "edge-wildcard:80",
     "tls_mode": "dns01", "wildcard": True, "dns_provider": "route53",
     "dns_credential_id": R53_ID},
    {"hostname": "sub.example.com", "path_prefix": "", "https": True,
     "redirect_http": False, "dial": "edge-sub:8080"}]
INTERNAL_ROUTES = [{"hostname": "app.internal.example.com", "path_prefix": "",
                    "https": True, "redirect_http": False, "dial": "lan-app:8080",
                    "tls_mode": "internal"}]
OPTIONS_ROUTE = [{"hostname": "secure.example.com", "path_prefix": "", "https": True,
                  "redirect_http": False, "dial": "secure-app:8443",
                  "basic_auth": [{"username": "admin", "hash": "$2b$12$abcdefghijklmnopqrstuv"}],
                  "ip_allowlist": ["203.0.113.0/24", "198.51.100.7"],
                  "headers": {"hsts": True, "frame": True, "referrer": True},
                  "max_body_bytes": 10485760}]

COMPOSE = """services:
  jellyfin:
    image: jellyfin/jellyfin:10.9
"""


class _LogCapture(logging.Handler):
    def __init__(self):
        super().__init__(level=logging.DEBUG)
        self.lines = []

    def emit(self, record):
        self.lines.append(record.getMessage())


class RenderDnsTests(SimpleTestCase):
    def _fixture(self, name):
        return json.loads((_FIXTURES / name).read_text())

    def test_dns01_wildcard_internal_and_options_match_their_fixtures(self):
        for name, routes in (("edge_caddy_dns01.json", DNS01_ROUTE),
                             ("edge_caddy_wildcard.json", WILDCARD_ROUTES),
                             ("edge_caddy_internal.json", INTERNAL_ROUTES),
                             ("edge_caddy_options.json", OPTIONS_ROUTE)):
            with self.subTest(fixture=name):
                self.assertEqual(edge.render_caddy_config(routes), self._fixture(name))

    def test_the_render_is_deterministic_in_input_order(self):
        shuffled = list(reversed(WILDCARD_ROUTES))
        self.assertEqual(edge.render_caddy_config(shuffled),
                         edge.render_caddy_config(WILDCARD_ROUTES))

    def test_the_config_never_holds_a_token_only_the_env_placeholder(self):
        # The token lives in the 0600 env file on the host; Caddy reads it by
        # name ({env.VAR}), so nothing loaded through the socket carries it.
        cfg = json.dumps(edge.render_caddy_config(DNS01_ROUTE))
        self.assertIn("{env." + CF_VAR + "}", cfg)
        self.assertNotIn("tok", cfg.replace("token", ""))

    def test_exact_names_are_served_before_the_wildcard(self):
        # "*.example.com" also matches "sub.example.com", and Caddy stops at
        # the first route that proxies, so every exact name goes first.
        routes = WILDCARD_ROUTES + [{"hostname": "example.com", "path_prefix": "",
                                     "https": True, "redirect_http": False,
                                     "dial": "apex-app:80"}]
        servers = edge.render_caddy_config(routes)["apps"]["http"]["servers"]
        hosts = [r["match"][0]["host"][0] for r in servers["vigil-https"]["routes"]]
        self.assertEqual(hosts, ["example.com", "sub.example.com", "*.example.com"])

    def test_every_dom2_render_uses_only_fields_caddy_has(self):
        with self.settings(VIGIL_EDGE_ACME_EMAIL="ops@example.com"):
            for name, routes in (("dns01", DNS01_ROUTE), ("wildcard", WILDCARD_ROUTES),
                                 ("internal", INTERNAL_ROUTES), ("options", OPTIONS_ROUTE),
                                 ("plain options", [dict(OPTIONS_ROUTE[0], https=False)])):
                with self.subTest(routes=name):
                    self.assertEqual(
                        caddy_schema.problems(edge.render_caddy_config(routes)), [])

    def test_an_allowlist_denies_everyone_else_before_the_proxy(self):
        served = edge.render_caddy_config(OPTIONS_ROUTE)["apps"]["http"]["servers"]
        deny, proxied = served["vigil-https"]["routes"][:2]
        self.assertEqual(deny["handle"][0]["status_code"], 403)
        self.assertEqual(deny["match"][0]["not"],
                         [{"remote_ip": {"ranges": OPTIONS_ROUTE[0]["ip_allowlist"]}}])
        self.assertEqual(deny["match"][0]["host"], proxied["match"][0]["host"])

    def test_the_acme_email_lands_on_the_dns_issuers_too(self):
        with self.settings(VIGIL_EDGE_ACME_EMAIL="ops@example.com"):
            cfg = edge.render_caddy_config(DNS01_ROUTE)
        policies = cfg["apps"]["tls"]["automation"]["policies"]
        self.assertEqual(policies[0]["issuers"][0]["email"], "ops@example.com")
        self.assertEqual(policies[0]["issuers"][0]["challenges"]["dns"]["provider"],
                         {"name": "cloudflare", "api_token": "{env." + CF_VAR + "}"})

    def test_options_on_a_plain_route_land_on_the_http_server(self):
        routes = [dict(OPTIONS_ROUTE[0], https=False)]
        servers = edge.render_caddy_config(routes)["apps"]["http"]["servers"]
        self.assertEqual(servers["vigil-http"]["routes"][0]["handle"][0]["status_code"], 403)
        self.assertNotIn("vigil-https", servers)

    def test_the_render_carries_the_internal_issuer_once_per_host(self):
        routes = INTERNAL_ROUTES + [dict(INTERNAL_ROUTES[0],
                                         hostname="other.internal.example.com",
                                         dial="lan-other:80")]
        policies = edge.render_caddy_config(routes)["apps"]["tls"]["automation"]["policies"]
        self.assertEqual(sorted(p["subjects"][0] for p in policies),
                         ["app.internal.example.com", "other.internal.example.com"])
        self.assertTrue(all(p["issuers"] == [{"module": "internal"}] for p in policies))

    def test_the_edge_compose_gives_caddy_the_dns_env_file(self):
        import yaml

        compose = yaml.safe_load(edge.edge_compose_yaml())
        caddy = compose["services"]["caddy"]
        self.assertEqual(caddy["env_file"],
                         [{"path": "/var/lib/vigil-edge/dns.env", "required": False}])
        validate_compose(edge.edge_compose_yaml())

    def test_the_default_image_is_the_stock_pinned_caddy(self):
        # No Vigil DNS build is published; an operator who builds
        # edge/Dockerfile points VIGIL_EDGE_CADDY_IMAGE at it.
        self.assertTrue(edge.caddy_image().startswith("caddy:2@sha256:"))

    def test_dns_image_providers_default_to_none(self):
        with self.settings(VIGIL_EDGE_CADDY_DNS_PROVIDERS=[]):
            self.assertEqual(edge.dns_image_providers(), [])
            self.assertFalse(edge.image_has_dns_provider("cloudflare"))
        with self.settings(VIGIL_EDGE_CADDY_DNS_PROVIDERS=["cloudflare"]):
            self.assertFalse(edge.image_has_dns_provider("route53"))
            self.assertTrue(edge.image_has_dns_provider("cloudflare"))

    def test_dns_env_var_is_stable_per_credential(self):
        self.assertEqual(edge.dns_env_var("cloudflare", CF_ID), CF_VAR)

    def test_dns_env_entries_map_names_to_the_sealed_values(self):
        cf = DnsProviderCredential(id=uuid.UUID(CF_ID), provider="cloudflare",
                                   token_encrypted=encrypt_secret("cf-token"))
        r53 = DnsProviderCredential(
            id=uuid.UUID(R53_ID), provider="route53", access_key_id="AKIA123",
            secret_access_key_encrypted=encrypt_secret("r53-secret"), region="eu-west-1")
        domain_cf = mock.Mock(stack=mock.Mock(host=mock.Mock()), tls_mode="dns01",
                              dns_credential=cf)
        domain_r53 = mock.Mock(tls_mode="dns01", dns_credential=r53)
        domain_off = mock.Mock(tls_mode="http01", dns_credential=None)
        entries = edge.dns_env_entries([domain_cf, domain_r53, domain_off])
        self.assertEqual(entries, {
            CF_VAR: "cf-token",
            "AWS_ACCESS_KEY_ID": "AKIA123",
            "AWS_SECRET_ACCESS_KEY": "r53-secret",
            "AWS_REGION": "eu-west-1",
        })


class DnsCredentialModelTests(TestCase):
    def test_the_token_is_sealed_at_rest_and_round_trips(self):
        cred = DnsProviderCredential.objects.create(
            name="ops", provider="cloudflare", token_encrypted=encrypt_secret("sekret"))
        self.assertNotIn(b"sekret", bytes(cred.token_encrypted))
        self.assertEqual(DnsProviderCredential.objects.get(pk=cred.pk).token, "sekret")

    def test_a_route53_row_needs_both_keys_and_no_token(self):
        for over in ({"provider": "route53", "access_key_id": "AKIA", "token_encrypted": encrypt_secret("t")},
                     {"provider": "route53", "access_key_id": "AKIA"},
                     {"provider": "cloudflare"}):
            with self.subTest(**{k: "…" for k in over}), self.assertRaises(ValidationError):
                DnsProviderCredential(name="c", **over).clean()

    def test_a_credential_in_use_cannot_be_deleted(self):
        host = Host.objects.create(hostname="a", agent_token="t", mode="managed")
        stack = ManagedStack.objects.create(host=host, name="media", compose_yaml=COMPOSE,
                                            working_dir="/opt/vigil/stacks/media")
        cred = DnsProviderCredential.objects.create(
            name="ops", provider="cloudflare", token_encrypted=encrypt_secret("t"))
        StackDomain.objects.create(stack=stack, service="jellyfin", port=8096,
                                   hostname="api.example.com", tls_mode="dns01",
                                   dns_credential=cred)
        with self.assertRaises(ProtectedError):
            cred.delete()


class DomainOptionModelTests(TestCase):
    def setUp(self):
        self.host = Host.objects.create(hostname="a", agent_token="tok-a", mode="managed")
        self.stack = ManagedStack.objects.create(host=self.host, name="media",
                                                 compose_yaml=COMPOSE,
                                                 working_dir="/opt/vigil/stacks/media")

    def _domain(self, **over):
        body = {"stack": self.stack, "service": "jellyfin", "port": 8096,
                "hostname": "api.example.com", **over}
        return StackDomain(**body)

    def test_wildcard_needs_dns01_or_internal(self):
        for mode in ("http01", "dns01", "internal"):
            domain = self._domain(wildcard=True, tls_mode=mode,
                                  dns_credential=DnsProviderCredential.objects.create(
                                      name="c", provider="cloudflare",
                                      token_encrypted=encrypt_secret("t"))
                                  if mode == "dns01" else None)
            if mode == "http01":
                with self.assertRaises(ValidationError):
                    domain.clean()
            else:
                domain.clean()

    def test_dns01_needs_a_credential_and_forces_https(self):
        with self.assertRaises(ValidationError):
            self._domain(tls_mode="dns01").clean()
        domain = self._domain(tls_mode="dns01", https=False,
                              dns_credential=DnsProviderCredential.objects.create(
                                  name="c", provider="cloudflare",
                                  token_encrypted=encrypt_secret("t")))
        domain.clean()
        self.assertTrue(domain.https)

    def test_bad_option_values_are_refused(self):
        for over in ({"ip_allowlist": ["not-a-cidr"]},
                     {"ip_allowlist": "203.0.113.0/24"},
                     {"headers": {"hsts": "yes"}},
                     {"headers": {"csp": True}},
                     {"max_body_bytes": -1},
                     {"max_body_bytes": "lots"},
                     {"tls_mode": "dns99"}):
            with self.subTest(over=sorted(over)), \
                    self.assertRaises(ValidationError):
                self._domain(**over).clean()

    def test_a_name_can_have_both_its_exact_and_its_wildcard_route(self):
        cred = DnsProviderCredential.objects.create(
            name="c", provider="cloudflare", token_encrypted=encrypt_secret("t"))
        self._domain().save()
        wild = self._domain(tls_mode="dns01", wildcard=True, dns_credential=cred)
        wild.clean()
        wild.save()
        dup = self._domain(tls_mode="dns01", wildcard=True, dns_credential=cred)
        with self.assertRaises(ValidationError):
            dup.full_clean()


class ApiMixin:
    def setUp(self):
        self.host = Host.objects.create(
            hostname="nas", agent_token="nastok", status=Host.Status.ONLINE,
            mode="managed", ip_address="203.0.113.7",
            agent_features=["edge_proxy", "edge_dns"])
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

    def _credential(self, provider="cloudflare", **over):
        body = {"totp": "1", "name": "ops", "provider": provider}
        if provider == "route53":
            body.update(access_key_id="AKIAIOSFODNN7", secret_access_key="wJal+r53sekret")
        else:
            body["token"] = "cf-" + provider + "-sekret"
        body.update(over)
        return self._post("/api/v1/stacks/dns-credentials/", body)

    def _domain(self, **over):
        body = {"totp": "1", "service": "jellyfin", "port": 8096,
                "hostname": "api.example.com", **over}
        return self._post(f"/api/v1/stacks/{self.stack_id}/domains/", body)


class DnsCredentialApiTests(ApiMixin, TestCase):
    def test_creating_seals_the_token_and_the_list_hides_it(self):
        logs = _LogCapture()
        logging.getLogger().addHandler(logs)
        try:
            resp = self._credential()
            self.assertEqual(resp.status_code, 201, resp.content)
            assert_shape(self, resp.json(), StacksDnsCredentialSerializer)
            row = resp.json()
            self.assertTrue(row["has_token"])
            self.assertNotIn("token", row)
            body = self.client_api.get("/api/v1/stacks/dns-credentials/").json()
            assert_shape(self, body, StacksDnsCredentialListSerializer)
            text = json.dumps(resp.json()) + json.dumps(body)
            self.assertNotIn("cf-cloudflare-sekret", text)
            self.assertFalse([line for line in logs.lines if "cf-cloudflare-sekret" in line])
            raw = bytes(DnsProviderCredential.objects.get(pk=row["id"]).token_encrypted)
            self.assertNotIn(b"cf-cloudflare-sekret", raw)
        finally:
            logging.getLogger().removeHandler(logs)

    def test_bodies_that_do_not_fit_the_provider_are_refused(self):
        for over in ({"provider": "knotdnssss"},
                     {"provider": "route53", "secret_access_key": ""},
                     {"provider": "cloudflare", "token": ""},
                     {"name": ""}):
            with self.subTest(over=sorted(over)):
                self.assertEqual(self._credential(**over).status_code, 400)

    def test_revealing_needs_totp_and_audits_without_the_token(self):
        cred_id = self._credential().json()["id"]
        resp = self.client_api.post(f"/api/v1/stacks/dns-credentials/{cred_id}/reveal/",
                                    {"totp": "000000"}, format="json")
        self.assertEqual(resp.status_code, 401)
        self.assertTrue(resp.json()["needs_totp"])
        emitted = []
        real_emit = __import__("vigil.hooks", fromlist=["emit"]).emit

        def spy(event, **kw):
            emitted.append((event, kw))
            return real_emit(event, **kw)

        with mock.patch("vigil.hooks.emit", side_effect=spy):
            body = self._post(f"/api/v1/stacks/dns-credentials/{cred_id}/reveal/").json()
        assert_shape(self, body, StacksRevealedDnsCredentialSerializer)
        self.assertEqual(body["token"], "cf-cloudflare-sekret")
        self.assertIn("dns_credential_revealed", [e for e, _ in emitted])
        for _, kw in emitted:
            self.assertNotIn("cf-cloudflare-sekret", repr(kw))

    def test_a_credential_in_use_refuses_deletion(self):
        cred_id = self._credential().json()["id"]
        self._enable()
        self._domain(tls_mode="dns01", dns_credential=cred_id)
        with mock.patch(_TOTP, return_value=None):
            resp = self.client_api.delete(f"/api/v1/stacks/dns-credentials/{cred_id}/",
                                          {"totp": "1"}, format="json")
        self.assertEqual(resp.status_code, 409)
        self.assertIn("route", resp.json()["detail"])


class EdgeDnsApiTests(ApiMixin, TestCase):
    def setUp(self):
        super().setUp()
        self._enable()
        self.cf_id = self._credential("cloudflare").json()["id"]
        self.r53_id = self._credential("route53").json()["id"]

    def test_dns01_needs_an_agent_that_advertises_it(self):
        self.host.agent_features = ["edge_proxy"]
        self.host.save(update_fields=["agent_features"])
        resp = self._domain(tls_mode="dns01", dns_credential=self.cf_id)
        self.assertEqual(resp.status_code, 400)
        self.assertIn("needs agent 2027.1", resp.json()["detail"])

    def test_an_internal_route_still_works_on_an_old_agent(self):
        self.host.agent_features = ["edge_proxy"]
        self.host.save(update_fields=["agent_features"])
        resp = self._domain(tls_mode="internal")
        self.assertEqual(resp.status_code, 201, resp.content)

    def test_a_credential_the_user_may_not_edit_is_refused(self):
        """Using a credential puts its token on the host, where that host's
        admins can read it: the same power as owning the credential."""
        from rest_framework.response import Response

        with mock.patch("vigil.scoping.write_denied",
                        return_value=Response({"detail": "no"}, status=403)):
            resp = self._domain(tls_mode="dns01", dns_credential=self.cf_id)
        self.assertEqual(resp.status_code, 400, resp.content)
        self.assertFalse(StackDomain.objects.filter(tls_mode="dns01").exists())

    def test_another_sites_credential_is_refused(self):
        DnsProviderCredential.objects.filter(pk=self.cf_id).update(site_id=uuid.uuid4())
        resp = self._domain(tls_mode="dns01", dns_credential=self.cf_id)
        self.assertEqual(resp.status_code, 400, resp.content)

    def test_dns01_without_a_credential_is_refused(self):
        resp = self._domain(tls_mode="dns01")
        self.assertEqual(resp.status_code, 400)
        resp = self._domain(tls_mode="dns01", dns_credential=str(uuid.uuid4()))
        self.assertEqual(resp.status_code, 400)

    def test_the_token_is_never_stored_in_the_task_only_behind_a_ticket(self):
        """Task params are readable by anyone who can see the task, so the
        token rides in a one-time ticket the agent redeems for itself."""
        resp = self._domain(tls_mode="dns01", dns_credential=self.cf_id)
        self.assertEqual(resp.status_code, 201, resp.content)
        from apps.tasks.models import Task

        task = Task.objects.get(pk=resp.json()["task"])
        self.assertNotIn("cf-cloudflare-sekret", json.dumps(task.params))
        params = task.params["steps"][0]["params"]
        self.assertNotIn("dns", params)
        # The agent, authenticated as this host, redeems the ticket once.
        url = f"/api/v1/agent/edge-dns/{params['dns_ticket']}/"
        agent = APIClient()
        got = agent.get(url, HTTP_AUTHORIZATION="Bearer nastok")
        self.assertEqual(got.status_code, 200, got.content)
        self.assertEqual(got.json()["dns"],
                         {edge.dns_env_var("cloudflare", self.cf_id): "cf-cloudflare-sekret"})
        again = agent.get(url, HTTP_AUTHORIZATION="Bearer nastok")
        self.assertEqual(again.status_code, 404)
        self.assertIn("{env." + edge.dns_env_var("cloudflare", self.cf_id) + "}",
                      params["config"])
        self.assertEqual(json.loads(params["edge"]),
                         {"working_dir": "/opt/vigil-edge", "compose_file": "compose.yaml"})

    def test_old_agents_receive_no_dns_or_edge_params(self):
        self.host.agent_features = ["edge_proxy"]
        self.host.save(update_fields=["agent_features"])
        resp = self._domain(tls_mode="internal")
        from apps.tasks.models import Task

        params = Task.objects.get(pk=resp.json()["task"]).params["steps"][0]["params"]
        self.assertNotIn("dns", params)
        self.assertNotIn("dns_ticket", params)
        self.assertNotIn("edge", params)

    def test_two_route53_credentials_on_one_host_collide(self):
        # The AWS modules read one env, so the second one would silently
        # override the first — refuse it at the door instead.
        self._domain(tls_mode="dns01", dns_credential=self.r53_id,
                     hostname="one.example.com")
        second = DnsProviderCredential.objects.create(
            name="other", provider="route53", access_key_id="AKIA2",
            token_encrypted=b"", secret_access_key_encrypted=encrypt_secret("s2"))
        resp = self._domain(tls_mode="dns01", dns_credential=str(second.pk),
                            hostname="two.example.com")
        self.assertEqual(resp.status_code, 400)
        self.assertIn("route53", resp.json()["detail"])

    def test_the_rows_carry_the_options_and_never_a_hash(self):
        self._domain(tls_mode="dns01", dns_credential=self.r53_id, wildcard=True,
                     hostname="example.com")
        with self.settings(VIGIL_EDGE_CADDY_DNS_PROVIDERS=["cloudflare"]):
            body = self.client_api.get(f"/api/v1/stacks/{self.stack_id}/domains/").json()
        assert_shape(self, body, StacksDomainsListSerializer)
        row = body["results"][0]
        self.assertEqual(row["tls_mode"], "dns01")
        self.assertTrue(row["wildcard"])
        self.assertEqual(row["dns_provider"], "route53")
        self.assertEqual(row["needs_edge_image"], "route53")
        self.assertEqual(row["basic_auth_usernames"], [])
        self.assertNotIn("$2b", json.dumps(body))

    def test_the_image_flag_is_quiet_when_the_provider_is_built_in(self):
        self._domain(tls_mode="dns01", dns_credential=self.cf_id)
        with self.settings(VIGIL_EDGE_CADDY_DNS_PROVIDERS=["cloudflare"]):
            body = self.client_api.get(f"/api/v1/stacks/{self.stack_id}/domains/").json()
        self.assertEqual(body["results"][0]["needs_edge_image"], "")

    def test_dns01_cert_state_ignores_the_a_record(self):
        # DNS-01 validates through the provider API; the name itself may stay
        # private (LAN-only services) and the certificate is still issued.
        self._domain(tls_mode="dns01", dns_credential=self.cf_id, hostname="lan.example.com")
        with mock.patch("apps.stacks.edge.resolve_ips", return_value=set()), \
                mock.patch("apps.stacks.edge.edge_cert_names",
                           return_value={"lan.example.com"}):
            row = self.client_api.get(
                f"/api/v1/stacks/{self.stack_id}/domains/").json()["results"][0]
        self.assertFalse(row["dns_ok"])
        self.assertEqual(row["cert_state"], "issued")
        with mock.patch("apps.stacks.edge.resolve_ips", return_value=set()), \
                mock.patch("apps.stacks.edge.edge_cert_names", return_value=set()):
            row = self.client_api.get(
                f"/api/v1/stacks/{self.stack_id}/domains/").json()["results"][0]
        self.assertEqual(row["cert_state"], "pending")

    def test_a_wildcard_certificate_shows_under_its_star_name(self):
        self._domain(tls_mode="dns01", dns_credential=self.cf_id, wildcard=True,
                     hostname="example.com")
        with mock.patch("apps.stacks.edge.edge_cert_names",
                        return_value={"*.example.com"}):
            row = self.client_api.get(
                f"/api/v1/stacks/{self.stack_id}/domains/").json()["results"][0]
        self.assertEqual(row["cert_state"], "issued")

    def test_basic_auth_password_is_built_once_and_stays_a_hash(self):
        domain_id = self._domain().json()["id"]
        resp = self._post(f"/api/v1/stacks/{self.stack_id}/domains/{domain_id}/auth/",
                          {"totp": "1", "username": "admin"})
        self.assertEqual(resp.status_code, 201, resp.content)
        import bcrypt

        body = resp.json()
        self.assertEqual(body["username"], "admin")
        domain = StackDomain.objects.get(pk=domain_id)
        self.assertTrue(bcrypt.checkpw(body["password"].encode(),
                                       domain.basic_auth_users[0]["hash"].encode()))
        self.assertTrue(domain.basic_auth_users[0]["hash"].startswith("$2b$"))
        row = self.client_api.get(
            f"/api/v1/stacks/{self.stack_id}/domains/").json()["results"][0]
        self.assertEqual(row["basic_auth_usernames"], ["admin"])
        self.assertNotIn("$2b", json.dumps(row))
        # the reload carries the bcrypt hash into the config, so auth works
        from apps.tasks.models import Task

        params = Task.objects.get(pk=body["task"]).params["steps"][0]["params"]
        self.assertEqual(json.loads(params["config"])["apps"]["http"]["servers"]
                         ["vigil-https"]["routes"][0]["handle"][0]["providers"]
                         ["http_basic"]["accounts"][0]["password"],
                         domain.basic_auth_users[0]["hash"])
        self.assertNotIn(body["password"], json.dumps(params["config"]))

    def test_basic_auth_rejects_a_repeat_and_removal_works(self):
        domain_id = self._domain().json()["id"]
        self._post(f"/api/v1/stacks/{self.stack_id}/domains/{domain_id}/auth/",
                   {"totp": "1", "username": "admin"})
        self.assertEqual(self._post(
            f"/api/v1/stacks/{self.stack_id}/domains/{domain_id}/auth/",
            {"totp": "1", "username": "admin"}).status_code, 400)
        self.assertEqual(self._post(
            f"/api/v1/stacks/{self.stack_id}/domains/{domain_id}/auth/",
            {"totp": "1", "username": "bad name:"}).status_code, 400)
        with mock.patch(_TOTP, return_value=None):
            resp = self.client_api.delete(
                f"/api/v1/stacks/{self.stack_id}/domains/{domain_id}/auth/admin/",
                {"totp": "1"}, format="json")
        self.assertEqual(resp.status_code, 200, resp.content)
        self.assertEqual(StackDomain.objects.get(pk=domain_id).basic_auth_users, [])

    def test_options_come_back_in_the_row(self):
        self._domain(ip_allowlist=["203.0.113.0/24"], headers={"hsts": True},
                     max_body_bytes=1048576)
        resp = self._domain(hostname="two.example.com", ip_allowlist=["nope"])
        self.assertEqual(resp.status_code, 400)
        row = self.client_api.get(
            f"/api/v1/stacks/{self.stack_id}/domains/").json()["results"][0]
        self.assertEqual(row["ip_allowlist"], ["203.0.113.0/24"])
        self.assertEqual(row["headers"], {"hsts": True})
        self.assertEqual(row["max_body_bytes"], 1048576)
