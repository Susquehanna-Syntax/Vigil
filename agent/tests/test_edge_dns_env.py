"""dom.2: edge_apply — the DNS-01 token env file.

The ``dns`` param lands in a 0600 ``KEY=value`` env file the edge stack's
compose reads as an env_file; when its content changes the edge container
is recreated (before the config is loaded) so ACME sees the new tokens.
Token values never appear in logs, in the summary or in the result data.
"""
import json
import os
import stat
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

import tests._safety_net  # noqa: F401 — the guard, even when this file is run or imported on its own

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

# isort: split
from vigil_agent import engine, executor, features
from vigil_agent.actions import edge
from vigil_agent.config import AgentConfig

from tests.fake_engine import FakeEngine

_CFG = AgentConfig(server_url="https://v", agent_token="t", mode="full_control")

CADDY_CONFIG = {
    "admin": {"listen": ["unix//run/vigil-edge/admin.sock"]},
    "apps": {"http": {"servers": {
        "vigil-https": {"listen": [":443"], "routes": [
            {"match": [{"host": ["api.example.com"], "path": ["/*"]}],
             "handle": [{"handler": "reverse_proxy",
                         "upstreams": [{"dial": "web-api:8080"}]}]}]}}}},
}

TOKEN = "s3cr3t-DNS-T0KEN"


class EdgeDnsEnvTests(unittest.TestCase):
    def setUp(self):
        self.workdir = Path(tempfile.mkdtemp())
        self.env_path = self.workdir / "dns.env"
        p = patch.object(edge, "EDGE_DNS_ENV", str(self.env_path))
        p.start()
        self.addCleanup(p.stop)
        self.engine_fake = FakeEngine(routes={
            ("GET", "/networks/vigil-edge"): (200, {"Id": "nid"}),
            ("POST", "/networks/create"): (201, {"Id": "nid"}),
            ("GET", "/containers/json"): (200, [{"Mounts": [
                {"Destination": "/data", "Source": str(self.workdir / "data")}]}]),
        })
        self.addCleanup(self.engine_fake.close)
        self.calls = []
        self.order = []

        def fake_run(cmd, timeout=600, extra_env=None):
            self.calls.append(list(cmd))
            self.order.append(("run", list(cmd)))
            return "up"

        def fake_admin(sock_path, method, path, body=None):
            self.order.append(("load", method, path))
            return 200, b"[]"

        for name, value in (("_engine", engine.EngineClient(self.engine_fake.path)),
                            ("_compose_cmd", ["docker", "compose"])):
            p = patch.object(executor, name, return_value=value)
            p.start()
            self.addCleanup(p.stop)
        p = patch.object(executor, "_run", side_effect=fake_run)
        p.start()
        self.addCleanup(p.stop)
        p = patch.object(edge, "_admin_request", side_effect=fake_admin)
        p.start()
        self.addCleanup(p.stop)
        p = patch.object(executor.collector, "request_docker_recheck")
        p.start()
        self.addCleanup(p.stop)

    def _params(self, services=None, **extra):
        p = {"config": CADDY_CONFIG,
             "services": [{**s, "working_dir": str(self.workdir)} for s in services or []]}
        p.update(extra)
        return p

    def _edge_param(self):
        return {"working_dir": str(self.workdir), "compose_file": "compose.yaml"}

    def _edge_ups(self):
        return [c for c in self.calls if "-p" in c and c[c.index("-p") + 1] == "vigil-edge"]

    def _mode(self):
        return stat.S_IMODE(os.stat(self.env_path).st_mode)

    # ── the env file itself ─────────────────────────────────────────────

    def test_a_dns_ticket_is_redeemed_and_written_like_inline_dns(self):
        ticket = "0b1c2d3e-4f50-6172-8394-a5b6c7d8e9f0"
        with patch("vigil_agent.client.fetch_edge_dns",
                        return_value={"ZE_TOKEN": TOKEN}) as fetch:
            out = edge._edge_apply(self._params(dns_ticket=ticket, edge=json.dumps(self._edge_param())),
                                   _CFG)
        fetch.assert_called_once_with(_CFG, ticket)
        self.assertEqual(out.data["dns_entries"], 1)
        self.assertIn(TOKEN, self.env_path.read_text())
        self.assertNotIn(TOKEN, str(out))

    def test_a_malformed_dns_ticket_is_refused_before_any_fetch(self):
        with patch("vigil_agent.client.fetch_edge_dns") as fetch, \
                self.assertRaises(ValueError):
            edge._edge_apply(self._params(dns_ticket="../../etc", edge=json.dumps(self._edge_param())),
                             _CFG)
        fetch.assert_not_called()

    def test_dns_entries_written_sorted_at_mode_0600(self):
        out = edge._edge_apply(self._params(
            dns=json.dumps({"ZE_TOKEN": TOKEN, "AB_TOKEN": "other"}),
            edge=json.dumps(self._edge_param())), _CFG)
        self.assertEqual(self.env_path.read_text(), f"AB_TOKEN=other\nZE_TOKEN={TOKEN}\n")
        self.assertEqual(self._mode(), 0o600)
        self.assertEqual(out.data["dns_entries"], 2)
        self.assertIn("2 DNS env entries", str(out))

    def test_unchanged_content_does_not_rewrite_or_recreate(self):
        self.env_path.write_text(f"AB_TOKEN=other\nZE_TOKEN={TOKEN}\n")
        before = os.stat(self.env_path)
        out = edge._edge_apply(self._params(
            dns={"ZE_TOKEN": TOKEN, "AB_TOKEN": "other"},
            edge=self._edge_param(),
            services=[{"project": "web", "service": "api", "alias": "web-api"}]), _CFG)
        after = os.stat(self.env_path)
        self.assertEqual(before.st_ino, after.st_ino, "unchanged content must not rewrite the file")
        self.assertEqual(self._edge_ups(), [])
        self.assertEqual([c for c in self.calls if c[c.index("-p") + 1] == "web"],
                         [[*["docker", "compose"], "-p", "web", "--project-directory", str(self.workdir),
                           "-f", str(self.workdir / "compose.yaml"),
                           "-f", str(self.workdir / "vigil.edge.override.yml"), "up", "-d"]])
        self.assertEqual(out.data["dns_entries"], 2)

    def test_changed_content_recreates_edge_before_the_load(self):
        self.env_path.write_text("OLD_TOKEN=gone\n")
        edge._edge_apply(self._params(
            dns={"ZE_TOKEN": TOKEN}, edge=self._edge_param(),
            services=[{"project": "web", "service": "api", "alias": "web-api"}]), _CFG)
        ups = self._edge_ups()
        self.assertEqual(len(ups), 1)
        cmd = ups[0]
        self.assertEqual(cmd, [*["docker", "compose"], "-p", "vigil-edge",
                               "--project-directory", str(self.workdir),
                               "-f", str(self.workdir / "compose.yaml"), "up", "-d"])
        run_at = [i for i, e in enumerate(self.order) if e[0] == "run"]
        load_at = [i for i, e in enumerate(self.order) if e[0] == "load"]
        self.assertEqual(self.order[run_at[0]][1][self.order[run_at[0]][1].index("-p") + 1], "web")
        self.assertEqual(self.order[run_at[-1]][1][self.order[run_at[-1]][1].index("-p") + 1],
                         "vigil-edge")
        self.assertLess(max(run_at), min(load_at),
                        "the edge container must be recreated before the config loads")
        self.assertEqual(self.env_path.read_text(), f"ZE_TOKEN={TOKEN}\n")
        self.assertEqual(self._mode(), 0o600)

    def test_empty_dict_truncates_a_non_empty_file_and_needs_edge(self):
        self.env_path.write_text(f"ZE_TOKEN={TOKEN}\n")
        with self.assertRaises(ValueError) as caught:
            edge._edge_apply(self._params(dns="{}"), _CFG)
        self.assertIn("working_dir", str(caught.exception))
        self.assertIn("compose_file", str(caught.exception))
        out = edge._edge_apply(self._params(dns="{}", edge=self._edge_param()), _CFG)
        self.assertEqual(self.env_path.read_text(), "")
        self.assertEqual(self._mode(), 0o600)
        self.assertEqual(len(self._edge_ups()), 1)
        self.assertEqual(out.data["dns_entries"], 0)

    def test_new_entries_require_the_edge_param(self):
        with self.assertRaises(ValueError):
            edge._edge_apply(self._params(dns={"ZE_TOKEN": TOKEN}), _CFG)

    # ── never through a link ────────────────────────────────────────────

    def test_a_symlink_at_the_env_path_is_replaced_not_followed(self):
        target = self.workdir / "elsewhere.env"
        target.write_text("TARGET=keepme\n")
        self.env_path.symlink_to(target)
        edge._edge_apply(self._params(dns={"ZE_TOKEN": TOKEN}, edge=self._edge_param()), _CFG)
        self.assertFalse(self.env_path.is_symlink())
        self.assertTrue(self.env_path.is_file())
        self.assertEqual(self.env_path.read_text(), f"ZE_TOKEN={TOKEN}\n")
        self.assertEqual(self._mode(), 0o600)
        self.assertEqual(target.read_text(), "TARGET=keepme\n")

    # ── tokens stay out of every observable ─────────────────────────────

    def test_token_never_appears_in_logs_summary_or_data(self):
        with self.assertLogs("vigil_agent", "DEBUG") as captured:
            out = edge._edge_apply(self._params(dns={"ZE_TOKEN": TOKEN},
                                                edge=self._edge_param()), _CFG)
        blob = repr(out) + str(out) + repr(out.data) + repr(captured.output) + repr(self.calls)
        self.assertNotIn(TOKEN, blob)
        self.assertEqual(out.data["dns_entries"], 1)

    # ── validation names keys, never values ─────────────────────────────

    def test_invalid_dns_entries_raise_naming_the_key_not_the_value(self):
        cases = [
            ("lower_case", "secret-lower-VALUE"),
            ("1LEADING", "secret-leading-VALUE"),
            ("A" * 65, "secret-longkey-VALUE"),
            ("GOOD_ONE", 12345),
            ("GOOD_TWO", ""),
            ("GOOD_THREE", "secret-multi-VALUE\nsecond line"),
            ("GOOD_FOUR", "secret-cr-VALUE\r\nnext"),
            ("GOOD_FIVE", "secret-longval-VALUE" + "y" * 4097),
        ]
        for key, value in cases:
            with self.subTest(key=key), self.assertRaises(ValueError) as caught:
                edge._edge_apply(self._params(dns={key: value},
                                              edge=self._edge_param()), _CFG)
            message = str(caught.exception)
            if key:
                self.assertIn(key if len(key) < 40 else key[:20], message)
            self.assertNotIn("secret-", message)
            self.assertNotIn("12345", message)

    def test_dns_must_be_an_object(self):
        for bad in ("[]", '"token"', "5", "null"):
            with self.subTest(dns=bad), self.assertRaises(ValueError):
                edge._edge_apply(self._params(dns=bad, edge=self._edge_param()), _CFG)

    def test_invalid_edge_param_raises_the_edge_error(self):
        self.env_path.write_text("OLD=1\n")
        bad_edges = [
            {"working_dir": "relative/x", "compose_file": "compose.yaml"},
            {"working_dir": "/opt/../vigil-edge", "compose_file": "compose.yaml"},
            {"working_dir": "/opt/vigil-edge", "compose_file": "not-a-file.txt"},
            {"working_dir": "/opt/vigil-edge", "compose_file": "sub/dir.yaml"},
            {"compose_file": "compose.yaml"},
            {"working_dir": "/opt/vigil-edge"},
            "definitely not json",
            "[1, 2]",
        ]
        for bad in bad_edges:
            with self.subTest(edge=bad), self.assertRaises(ValueError) as caught:
                edge._edge_apply(self._params(dns={"ZE_TOKEN": TOKEN}, edge=bad), _CFG)
            self.assertIn("working_dir", str(caught.exception))
            self.assertIn("compose_file", str(caught.exception))
            self.assertNotIn(TOKEN, str(caught.exception))

    # ── dom.1 stays exactly as it was ───────────────────────────────────

    def test_no_dns_param_writes_no_file_and_needs_no_edge(self):
        self.env_path.write_text("STALE=yes\n")
        before = os.stat(self.env_path)
        out = edge._edge_apply(self._params(), _CFG)
        after = os.stat(self.env_path)
        self.assertEqual(before.st_ino, after.st_ino)
        self.assertEqual(self.env_path.read_text(), "STALE=yes\n")
        self.assertEqual(self.calls, [])
        self.assertEqual(out.data["dns_entries"], 0)
        self.assertNotIn("DNS", str(out))
        self.assertTrue(out.data["loaded"])

    def test_edge_failure_propagates_before_the_load(self):
        def boom(cmd, timeout=600, extra_env=None):
            self.calls.append(list(cmd))
            if "-p" in cmd and cmd[cmd.index("-p") + 1] == "vigil-edge":
                raise RuntimeError("compose up failed")
            return "up"

        with patch.object(executor, "_run", side_effect=boom), \
                self.assertRaises(RuntimeError):
            edge._edge_apply(self._params(dns={"ZE_TOKEN": TOKEN},
                                          edge=self._edge_param()), _CFG)
        self.assertEqual([e for e in self.order if e[0] == "load"], [])


class EdgeDnsRegistrationTests(unittest.TestCase):
    def test_the_agent_advertises_the_dns_feature(self):
        self.assertIn("edge_dns", features.FEATURES)
        self.assertIn("edge_proxy", features.FEATURES)

    def test_the_action_is_registered_unchanged(self):
        self.assertIs(executor._HANDLERS["edge_apply"], edge._edge_apply)

    def test_the_env_path_constant_is_the_host_path(self):
        self.assertEqual(edge.EDGE_DNS_ENV, "/var/lib/vigil-edge/dns.env")


if __name__ == "__main__":
    unittest.main()
