from django.test import SimpleTestCase

from .caddy_schema import problems


def http_route(route):
    return {"apps": {"http": {"servers": {"s": {"routes": [route]}}}}}


def tls_policies(policies):
    return {"apps": {"tls": {"automation": {"policies": policies}}}}


def tls_issuer(issuer):
    return tls_policies([{"issuers": [issuer]}])


class CaddySchemaPinnedTests(SimpleTestCase):
    def test_error_table(self):
        cases = [
            ("config object", [], ["config: expected an object, got list"]),
            ("admin object", {"admin": []}, ["admin: expected an object, got list"]),
            ("apps object", {"apps": []}, ["apps: expected an object, got list"]),
            ("config field", {"extra": True}, ["config: Caddy has no field 'extra'"]),
            ("admin field", {"admin": {"extra": True}},
             ["admin: Caddy has no field 'extra'"]),
            ("http field", {"apps": {"http": {"extra": True}}},
             ["apps.http: Caddy has no field 'extra'"]),
            ("server object", {"apps": {"http": {"servers": {"s": []}}}},
             ["apps.http.servers.s: expected an object, got list"]),
            ("route object", http_route([]),
             ["apps.http.servers.s.routes[0]: expected an object, got list"]),
            ("matcher list", http_route({"match": "bad"}),
             ["apps.http.servers.s.routes[0].match: must be a list of matcher sets, got str"]),
            ("matcher object", http_route({"match": ["bad"]}),
             ["apps.http.servers.s.routes[0].match[0]: expected an object, got str"]),
            ("host list", http_route({"match": [{"host": "example.com"}]}),
             ["apps.http.servers.s.routes[0].match[0].host: must be a list of strings"]),
            ("path strings", http_route({"match": [{"path": [1]}]}),
             ["apps.http.servers.s.routes[0].match[0].path: must be a list of strings"]),
            ("remote ip object", http_route({"match": [{"remote_ip": "bad"}]}),
             ["apps.http.servers.s.routes[0].match[0].remote_ip: expected an object, got str"]),
            ("remote ranges", http_route({"match": [{"remote_ip": {"ranges": "bad"}}]}),
             ["apps.http.servers.s.routes[0].match[0].remote_ip.ranges: must be a list"]),
            ("not matchers", http_route({"match": [{"not": "bad"}]}),
             ["apps.http.servers.s.routes[0].match[0].not: must be a list of matcher sets, got str"]),
            ("unknown handler", http_route({"handle": [{}]}),
             ["apps.http.servers.s.routes[0].handle[0]: unknown handler None"]),
            ("handler field", http_route({"handle": [{"handler": "static_response", "extra": True}]}),
             ["apps.http.servers.s.routes[0].handle[0]: Caddy has no field 'extra'"]),
            ("upstream object", http_route({"handle": [{"handler": "reverse_proxy", "upstreams": [[]]}]}),
             ["apps.http.servers.s.routes[0].handle[0].upstreams[0]: expected an object, got list"]),
            ("response headers", http_route({"handle": [{"handler": "headers", "response": {"extra": True}}]}),
             ["apps.http.servers.s.routes[0].handle[0].response: Caddy has no field 'extra'"]),
            ("providers object", http_route({"handle": [{"handler": "authentication", "providers": "bad"}]}),
             ["apps.http.servers.s.routes[0].handle[0].providers: expected an object, got str"]),
            ("basic object", http_route({"handle": [{"handler": "authentication", "providers": {"http_basic": "bad"}}]}),
             ["apps.http.servers.s.routes[0].handle[0].providers.http_basic: expected an object, got str"]),
            ("password hash", http_route({"handle": [{"handler": "authentication", "providers": {"http_basic": {"accounts": [{"password": "plain"}]}}}]}),
             ["apps.http.servers.s.routes[0].handle[0]: account 0 password is not a bcrypt hash"]),
            ("request body size", http_route({"handle": [{"handler": "request_body", "max_size": "1"}]}),
             ["apps.http.servers.s.routes[0].handle[0].max_size: must be an integer"]),
            ("unknown issuer", tls_issuer({}),
             ["apps.tls.automation.policies[0].issuers[0]: unknown issuer module None"]),
            ("issuer field", tls_issuer({"module": "acme", "extra": True}),
             ["apps.tls.automation.policies[0].issuers[0]: Caddy has no field 'extra'"]),
            ("challenges object", tls_issuer({"module": "acme", "challenges": "bad"}),
             ["apps.tls.automation.policies[0].issuers[0].challenges: expected an object, got str"]),
            ("dns object", tls_issuer({"module": "acme", "challenges": {"dns": "bad"}}),
             ["apps.tls.automation.policies[0].issuers[0].challenges.dns: expected an object, got str"]),
            ("provider missing", tls_issuer({"module": "acme", "challenges": {"dns": {}}}),
             ["apps.tls.automation.policies[0].issuers[0].challenges.dns.provider: unknown provider None"]),
            ("provider unknown", tls_issuer({"module": "acme", "challenges": {"dns": {"provider": {"name": "bad"}}}}),
             ["apps.tls.automation.policies[0].issuers[0].challenges.dns.provider: unknown provider 'bad'"]),
            ("provider field", tls_issuer({"module": "acme", "challenges": {"dns": {"provider": {"name": "cloudflare", "extra": True}}}}),
             ["apps.tls.automation.policies[0].issuers[0].challenges.dns.provider: Caddy has no field 'extra'"]),
            ("policies list", tls_policies("bad"),
             ["apps.tls.automation.policies: must be a list"]),
            ("policy object", tls_policies(["bad"]),
             ["apps.tls.automation.policies[0]: expected an object, got str"]),
        ]
        for label, cfg, expected in cases:
            with self.subTest(label=label):
                self.assertEqual(problems(cfg), expected)

    def test_config_parts_and_nested_checks_keep_their_order(self):
        cfg = {
            "extra": True,
            "admin": {"extra": True},
            "apps": {
                "extra": True,
                "http": {"servers": {"s": {"routes": [{"match": "bad", "handle": [{}]}]}}},
                "tls": {"automation": {"policies": "bad"}},
            },
        }
        self.assertEqual(problems(cfg), [
            "config: Caddy has no field 'extra'",
            "admin: Caddy has no field 'extra'",
            "apps: Caddy has no field 'extra'",
            "apps.http.servers.s.routes[0].match: must be a list of matcher sets, got str",
            "apps.http.servers.s.routes[0].handle[0]: unknown handler None",
            "apps.tls.automation.policies: must be a list",
        ])

    def test_valid_config_has_no_problems(self):
        self.assertEqual(problems({"admin": {}, "apps": {}}), [])
