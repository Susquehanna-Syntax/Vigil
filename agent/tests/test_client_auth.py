"""Every agent request is signed, and the token goes along only while it must
(issue #66).

What these tests pin down is what leaves this host: a `Vigil-Agent-Signature`
that verifies over the exact method, wire path and body bytes `requests` (or the
WebSocket client) will send, not whatever string the caller wrote, beside the
bearer token until the server has confirmed this agent's key.
"""

import base64
import re
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock
from unittest.mock import patch

import tests._safety_net  # noqa: F401 — the guard, even when this file is run or imported on its own

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

# isort: split
import requests
from nacl.exceptions import BadSignatureError
from nacl.signing import VerifyKey
from vigil_agent import agentkey, client, sessions, verify
from vigil_agent.config import AgentConfig

TOKEN = "t" * 64

#: Same shape the server's parse_header accepts (see test_agent_signature).
HEADER_RE = re.compile(
    r'^v1 kid="([0-9a-f]{16})" ts="(\d{1,12})" nonce="([0-9a-f]{32})"'
    r' sig="([A-Za-z0-9+/]{86}==)"$')


def _verified(pubkey: bytes, header: str, method: str, path: str, body: bytes) -> bool:
    """Does *header* verify as a signature over this exact request line?"""
    match = HEADER_RE.fullmatch(header)
    if match is None:
        return False
    kid, ts, nonce, sig = match.groups()
    if kid != agentkey.key_id(pubkey):
        return False
    try:
        VerifyKey(pubkey).verify(
            agentkey.canonical_bytes(method, path, body, ts, nonce),
            base64.b64decode(sig))
        return True
    except BadSignatureError:
        return False


class _Keyed(unittest.TestCase):
    """A config whose data_dir holds a real key, like a running agent's."""

    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.dir = Path(tmp.name)
        self.config = AgentConfig(server_url="https://srv.example.com",
                                  agent_token=TOKEN, data_dir=self.dir)
        self.pubkey = bytes(agentkey.load_or_create(self.dir).verify_key)

    @staticmethod
    def _response(payload=None):
        resp = mock.Mock(status_code=200)
        resp.json.return_value = payload if payload is not None else {"tasks": []}
        return resp


class CheckinSignatureTests(_Keyed):
    def _checkin(self):
        with patch.object(client.requests, "post", return_value=self._response()) as post:
            client.checkin(self.config, metrics=[{"cpu": 1}])
        self.assertEqual(post.call_count, 1)
        return post.call_args

    def test_checkin_carries_both_headers(self):
        headers = self._checkin().kwargs["headers"]
        self.assertEqual(headers["Authorization"], f"Bearer {TOKEN}")
        self.assertIn(agentkey.SIGNATURE_HEADER, headers)

    def test_the_header_survives_the_relays_prefix_drop(self):
        # Relays and the server's link strip `X-Vigil-*` off forwarded requests.
        for name in self._checkin().kwargs["headers"]:
            self.assertFalse(name.lower().startswith("x-vigil-"), name)

    def test_the_signature_covers_the_exact_bytes_that_go_out(self):
        call = self._checkin()
        header = call.kwargs["headers"][agentkey.SIGNATURE_HEADER]
        # What requests will actually send: its own preparation of this call.
        prepared = requests.Request("POST", call.args[0],
                                    json=call.kwargs["json"]).prepare()
        self.assertTrue(_verified(self.pubkey, header, "POST",
                                  prepared.path_url, prepared.body))

    def test_a_body_that_differs_from_the_signed_one_does_not_verify(self):
        call = self._checkin()
        header = call.kwargs["headers"][agentkey.SIGNATURE_HEADER]
        prepared = requests.Request("POST", call.args[0],
                                    json=call.kwargs["json"]).prepare()
        self.assertFalse(_verified(self.pubkey, header, "POST",
                                   prepared.path_url, prepared.body + b" "))

    def test_a_host_with_no_usable_key_still_reports_unsigned(self):
        # A corrupt key file is not a monitoring outage (the 66.1 rule).
        (self.dir / agentkey.AGENT_KEY_FILENAME).write_bytes(b"not a seed")
        headers = self._checkin().kwargs["headers"]
        self.assertEqual(headers["Authorization"], f"Bearer {TOKEN}")
        self.assertNotIn(agentkey.SIGNATURE_HEADER, headers)


class RegisterSignatureTests(_Keyed):
    def test_register_proves_the_key_it_brings(self):
        with patch.object(client.requests, "post", return_value=self._response({"id": "h", "status": "pending"})) as post:
            client.register(self.config)
        call = post.call_args
        body = requests.Request("POST", call.args[0], json=call.kwargs["json"]).prepare().body
        self.assertTrue(_verified(self.pubkey, call.kwargs["headers"][agentkey.SIGNATURE_HEADER],
                                  "POST", "/api/v1/register", body))


class ConfirmedKeyTests(_Keyed):
    """Once the server holds the key, no request shows the token to anyone."""

    def setUp(self):
        super().setUp()
        self.own = agentkey.identity(self.dir)
        self.own._confirmed = agentkey.key_id(self.pubkey)

    def _refusal(self, code):
        resp = self._response()
        resp.status_code = code
        resp.raise_for_status.side_effect = requests.HTTPError(response=resp)
        return resp

    def _checkin(self, resp):
        with patch.object(client.requests, "post", return_value=resp) as post:
            try:
                client.checkin(self.config, [])
            except requests.HTTPError:
                pass
        return post.call_args

    def test_no_request_carries_the_token(self):
        call = self._checkin(self._response())
        self.assertNotIn(TOKEN, repr(call))
        self.assertEqual(call.kwargs["headers"][agentkey.AGENT_ID_HEADER],
                         verify.agent_fingerprint(TOKEN))
        headers = client.agent_request_headers(self.config, "GET", "wss://srv.example.com/ws/x")
        self.assertNotIn(TOKEN, repr(headers))
        self.assertIn(agentkey.SIGNATURE_HEADER, headers)

    def test_it_has_nothing_to_register(self):
        self.assertTrue(client.server_holds_our_key(self.config))
        self.own._confirmed = ""
        self.assertFalse(client.server_holds_our_key(self.config))

    def test_no_refusal_brings_the_token_back_without_the_servers_word(self):
        for code in (401, 401, 401, 401, 403, 500, 503):
            self.assertNotIn(TOKEN, repr(self._checkin(self._refusal(code))))
        self.assertTrue(client.server_holds_our_key(self.config))

    def test_a_refusal_is_read_for_the_servers_word(self):
        refusal = self._refusal(401)
        refusal.json.return_value = {"agent_key": {"key_id": ""}}
        with patch.object(agentkey.Identity, "learn") as learn:
            self._checkin(refusal)
        self.assertEqual(learn.call_args.args[0], refusal.json.return_value)
        refusal.json.side_effect = ValueError
        self._checkin(refusal)      # an HTML error page from a proxy

    def test_an_agent_without_the_server_key_introduces_itself_again(self):
        client.forget_confirmation(self.config)
        self.assertFalse(client.server_holds_our_key(self.config))
        self.assertFalse(agentkey.Identity(self.dir)._confirmed)

    def test_an_unusable_key_file_means_the_token_again(self):
        (self.dir / agentkey.AGENT_KEY_FILENAME).write_bytes(b"short")
        headers = client._auth_headers(self.config, "GET", "/x")
        self.assertEqual(headers, {"Authorization": f"Bearer {TOKEN}"})

    def test_a_disk_error_does_not_cost_the_check_in(self):
        with patch.object(agentkey.Identity, "learn", side_effect=OSError("disk full")):
            client.learn_agent_key(self.config, {"agent_key": {}}, None)


class GetSignatureTests(_Keyed):
    def test_the_query_as_requests_encodes_it_is_what_gets_signed(self):
        registry = "gh cr/io:x"  # characters requests re-quotes
        with patch.object(client.requests, "get", return_value=self._response()) as get:
            client.fetch_registry_auth(self.config, registry)
        call = get.call_args
        header = call.kwargs["headers"][agentkey.SIGNATURE_HEADER]
        prepared = requests.Request("GET", call.args[0],
                                    params=call.kwargs["params"]).prepare()
        self.assertIn("registry=gh+cr%2Fio%3Ax", prepared.path_url)
        self.assertTrue(_verified(self.pubkey, header, "GET",
                                  prepared.path_url, b""))


class WakePollSignatureTests(_Keyed):
    def test_the_wake_long_poll_is_signed_over_its_empty_body(self):
        http = mock.Mock()
        http.get.return_value = self._response({"sessions": []})
        thread = sessions.WakeThread(self.config, lambda: None, lambda: False)
        with patch.object(sessions.WakeThread, "http", http):
            self.assertEqual(thread._poll_once(), 0)
        call = http.get.call_args
        headers = call.kwargs["headers"]
        self.assertEqual(headers["Authorization"], f"Bearer {TOKEN}")
        url = call.args[0]
        path = requests.Request("GET", url).prepare().path_url
        self.assertTrue(_verified(self.pubkey,
                                  headers[agentkey.SIGNATURE_HEADER],
                                  "GET", path, b""))


class WebSocketUpgradeTests(_Keyed):
    def _headers_of(self, url):
        with patch("websocket.create_connection") as connect:
            sessions._connect(url, TOKEN, self.config)
        return connect.call_args.kwargs["header"]

    def test_the_upgrade_is_signed_get_path_and_query_empty_body(self):
        url = "wss://srv.example.com/ws/agent/session/9/"
        header = self._headers_of(url)
        self.assertIn(f"Authorization: Bearer {TOKEN}", header)
        line = next(h for h in header if h.lower().startswith("vigil-agent-signature:"))
        value = line.split(":", 1)[1].strip()
        path = requests.Request("GET", url).prepare().path_url
        self.assertEqual(path, "/ws/agent/session/9/")
        self.assertTrue(_verified(self.pubkey, value, "GET", path, b""))

    def test_the_session_threads_default_factory_signs(self):
        # run() hands a factory (url, token); the default must know the key
        # file, so it is bound to this thread's config, not left 2-arg.
        thread = sessions.SessionThread(self.config, {"sid": "9", "kind": "shell"})
        with patch("websocket.create_connection") as connect:
            thread.ws_factory("wss://srv.example.com/ws/agent/session/9/", TOKEN)
        header = connect.call_args.kwargs["header"]
        self.assertTrue(any(h.lower().startswith("vigil-agent-signature:")
                            for h in header))


if __name__ == "__main__":
    unittest.main()


class TenantRelayPathTests(unittest.TestCase):
    """A tenant relay strips /t/<tenant> before forwarding (relay/vigil_relay/
    paths.split_tenant), so the agent signs the path the dashboard receives."""

    def _signed_path(self, server_url, call):
        from vigil_agent import client
        seen = {}

        def fake_auth(config, method, path, body=b""):
            seen["path"] = path
            return {}

        config = mock.Mock(server_url=server_url)
        with mock.patch.object(client, "_auth_headers", side_effect=fake_auth), \
                mock.patch("vigil_agent.client.requests.post"), \
                mock.patch("vigil_agent.client.requests.get"):
            call(client, config)
        return seen["path"]

    def test_a_tenant_relay_prefix_is_not_signed(self):
        path = self._signed_path("https://relay.example.com/t/acme",
                                 lambda c, cfg: c._post(cfg, f"{cfg.server_url}/api/v1/checkin", {}))
        self.assertEqual(path, "/api/v1/checkin")

    def test_the_query_survives_and_the_prefix_does_not(self):
        path = self._signed_path("https://relay.example.com/t/acme/",
                                 lambda c, cfg: c._get(cfg, "https://relay.example.com/t/acme/api/v1/agent/registry-auth/",
                                                       params={"registry": "ghcr.io"}))
        self.assertEqual(path, "/api/v1/agent/registry-auth/?registry=ghcr.io")

    def test_a_root_base_url_signs_the_whole_path(self):
        path = self._signed_path("https://vigil.example.com",
                                 lambda c, cfg: c._post(cfg, "https://vigil.example.com/api/v1/checkin", {}))
        self.assertEqual(path, "/api/v1/checkin")

    def test_a_similar_prefix_is_not_stripped(self):
        path = self._signed_path("https://relay.example.com/t/acme",
                                 lambda c, cfg: c._post(cfg, "https://relay.example.com/t/acmeco/api/v1/checkin", {}))
        self.assertEqual(path, "/t/acmeco/api/v1/checkin")

    def test_the_wake_poll_and_the_socket_sign_the_dashboard_path(self):
        from vigil_agent import client, sessions
        config = mock.Mock(server_url="https://relay.example.com/t/acme")
        with mock.patch.object(client, "_auth_headers", side_effect=lambda c, m, p, b=b"": {"p": p}):
            wake = client.agent_request_headers(config, "GET", "https://relay.example.com/t/acme/api/v1/agent/wake/")
            ws = client.agent_request_headers(config, "GET", sessions.session_url(config.server_url, "s1"))
        self.assertEqual(wake["p"], "/api/v1/agent/wake/")
        self.assertEqual(ws["p"], "/ws/agent/session/s1/")
