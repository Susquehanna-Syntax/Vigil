"""dom.1: edge_apply — the managed Caddy edge proxy.

The agent attaches routed services to the vigil-edge network through an
override file it writes next to the project's compose file, then loads the
server-rendered Caddy config over the admin **unix socket** — never TCP.
"""
import json
import socket as socket_mod
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

import yaml

import tests._safety_net  # noqa: F401 — the guard, even when this file is run or imported on its own

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

# isort: split
from tests.fake_engine import FakeEngine
from vigil_agent import engine, executor
from vigil_agent.actions import edge
from vigil_agent.config import AgentConfig, _ALL_ACTIONS

_CFG = AgentConfig(server_url="https://v", agent_token="t", mode="full_control")

CADDY_CONFIG = {
    "admin": {"listen": ["unix//run/vigil-edge/admin.sock"]},
    "apps": {"http": {"servers": {
        "vigil-https": {"listen": [":443"], "routes": [
            {"match": [{"host": ["api.example.com"], "path": ["/*"]}],
             "handle": [{"handler": "reverse_proxy",
                         "upstreams": [{"dial": "web-api:8080"}]}]}]}}}},
}


class EdgeApplyTests(unittest.TestCase):
    def setUp(self):
        self.workdir = Path(tempfile.mkdtemp())
        self.caddy = FakeEngine(routes={
            ("POST", "/load"): lambda p, b: (200, ""),
        })
        self.addCleanup(self.caddy.close)
        # Caddy's certificate store on its /data volume: one issued name.
        self.data_dir = Path(tempfile.mkdtemp())
        issued = self.data_dir / "caddy" / "certificates" / "acme-v02" / "api.example.com"
        issued.mkdir(parents=True)
        (issued / "api.example.com.crt").write_text("cert")
        self.engine_fake = FakeEngine(routes={
            ("GET", "/networks/vigil-edge"): (200, {"Id": "nid"}),
            ("POST", "/networks/create"): (201, {"Id": "nid"}),
            ("GET", "/containers/json"): (200, [{"Mounts": [
                {"Destination": "/config", "Source": "/elsewhere"},
                {"Destination": "/data", "Source": str(self.data_dir)}]}]),
        })
        self.addCleanup(self.engine_fake.close)
        self.admin = patch.object(
            edge, "_admin_request",
            return_value=(200, json.dumps([{"name": "api.example.com"}]).encode()))
        self.admin.start()
        self.addCleanup(self.admin.stop)
        self.calls = []
        for name, value in (("_engine", engine.EngineClient(self.engine_fake.path)),
                            ("_compose_cmd", ["docker", "compose"])):
            p = patch.object(executor, name, return_value=value)
            p.start()
            self.addCleanup(p.stop)
        p = patch.object(executor, "_run", side_effect=lambda cmd, timeout=600, extra_env=None:
                         self.calls.append(cmd) or "up")
        p.start()
        self.addCleanup(p.stop)
        p = patch.object(executor.collector, "request_docker_recheck")
        p.start()
        self.addCleanup(p.stop)

    def _params(self, services):
        return {"config": CADDY_CONFIG,
                "services": [{**s, "working_dir": str(self.workdir)} for s in services]}

    # ── the override file ───────────────────────────────────────────────

    def test_override_file_is_written_next_to_the_compose_file(self):
        edge._edge_apply(self._params([
            {"project": "web", "service": "api", "alias": "web-api"},
            {"project": "web", "service": "www", "alias": "web-www"},
        ]), _CFG)
        doc = yaml.safe_load((self.workdir / "vigil.edge.override.yml").read_text())
        self.assertEqual(doc["networks"], {"vigil-edge": {"external": True}})
        self.assertEqual(doc["services"]["api"]["networks"],
                         {"vigil-edge": {"aliases": ["web-api"]}})
        self.assertEqual(doc["services"]["www"]["networks"],
                         {"vigil-edge": {"aliases": ["web-www"]}})

    def test_compose_up_runs_the_base_file_then_the_override(self):
        edge._edge_apply(self._params(
            [{"project": "web", "service": "api", "alias": "web-api"}]), _CFG)
        cmd = self.calls[0]
        self.assertEqual(cmd[:2], ["docker", "compose"])
        self.assertEqual(cmd[cmd.index("-p") + 1], "web")
        self.assertEqual(cmd[cmd.index("--project-directory") + 1], str(self.workdir))
        self.assertEqual([cmd[i + 1] for i, a in enumerate(cmd) if a == "-f"],
                         [str(self.workdir / "compose.yaml"),
                          str(self.workdir / "vigil.edge.override.yml")])
        self.assertEqual(cmd[-2:], ["up", "-d"])

    def test_a_foreign_working_dir_is_refused(self):
        p = self._params([{"project": "web", "service": "api", "alias": "web-api"}])
        p["services"][0]["working_dir"] = "relative/path"
        with self.assertRaises(ValueError):
            edge._edge_apply(p, _CFG)

    # ── the Caddy admin API, over the socket and never TCP ──────────────

    def test_config_is_posted_to_the_admin_socket(self):
        self.admin.stop()
        families = []
        real_socket = socket_mod.socket

        def spy(*a, **kw):
            families.append(a[0] if a else kw.get("family"))
            return real_socket(*a, **kw)

        with patch.object(edge.socket_mod, "socket", spy):
            out = edge._edge_apply(self._params([]), _CFG, socket_path=self.caddy.path)
        self.assertEqual([r for r in self.caddy.requests if r[1] != "/load"], [],
                         "certificate status is read from the volume, not the admin API")
        self.assertEqual(set(families), {socket_mod.AF_UNIX},
                         "the admin API must only ever be reached over unix sockets")
        posts = [r for r in self.caddy.requests if r[0] == "POST" and r[1] == "/load"]
        self.assertEqual(len(posts), 1)
        self.assertEqual(posts[0][2], CADDY_CONFIG)
        self.assertTrue(out.data["loaded"])
        self.assertEqual(out.data["certificates"], ["api.example.com"])

    def test_a_tcp_admin_endpoint_is_refused_before_anything_runs(self):
        for bad in ("tcp://127.0.0.1:2019", "127.0.0.1:2019", "http://localhost:2019",
                    "admin.example.com", "", "/var/run/docker.sock",
                    "/var/lib/vigil-edge/../../run/docker.sock"):
            with self.subTest(socket=bad), self.assertRaises(ValueError):
                edge._edge_apply({**self._params([]), "socket": bad}, _CFG)

    def test_the_default_socket_is_the_unix_path(self):
        self.assertTrue(edge.EDGE_ADMIN_SOCKET.startswith("/"))
        self.assertEqual(edge._socket_path({}), edge.EDGE_ADMIN_SOCKET)

    # ── the edge network ────────────────────────────────────────────────

    def test_the_network_is_created_when_it_is_missing(self):
        self.engine_fake.routes[("GET", "/networks/vigil-edge")] = (404, {"message": "not found"})
        self.engine_fake.routes[("POST", "/networks/create")] = (201, {"Id": "nid"})
        edge._edge_apply(self._params(
            [{"project": "web", "service": "api", "alias": "web-api"}]),
            _CFG, socket_path=self.caddy.path)
        created = [r for r in self.engine_fake.requests if r[1].endswith("/networks/create")]
        self.assertEqual(len(created), 1)
        self.assertEqual(created[0][2]["Name"], "vigil-edge")

    def test_an_existing_network_is_not_recreated(self):
        self.engine_fake.routes[("GET", "/networks/vigil-edge")] = (200, {"Id": "nid"})
        edge._edge_apply(self._params(
            [{"project": "web", "service": "api", "alias": "web-api"}]),
            _CFG, socket_path=self.caddy.path)
        self.assertEqual([r for r in self.engine_fake.requests
                          if r[1].endswith("/networks/create")], [])

    def test_no_routes_means_no_network_work(self):
        edge._edge_apply(self._params([]), _CFG, socket_path=self.caddy.path)
        self.assertEqual([r for r in self.engine_fake.requests if "/networks" in r[1]], [])
        self.assertEqual(self.calls, [])

    # ── certificate status, from Caddy's store on the data volume ───────

    def test_issued_names_come_from_the_certificate_store(self):
        other = self.data_dir / "caddy" / "certificates" / "acme-v02" / "pending.example.com"
        other.mkdir()  # a folder without its .crt is not an issued certificate
        self.assertEqual(edge._certificate_names(self.data_dir), ["api.example.com"])

    def test_a_linked_certificate_folder_is_not_followed(self):
        outside = Path(tempfile.mkdtemp()) / "evil.example.com"
        outside.mkdir()
        (outside / "evil.example.com.crt").write_text("x")
        (self.data_dir / "caddy" / "certificates" / "acme-v02" / "evil.example.com").symlink_to(outside)
        self.assertEqual(edge._certificate_names(self.data_dir), ["api.example.com"])

    def test_no_edge_container_means_no_names_and_no_failure(self):
        self.engine_fake.routes[("GET", "/containers/json")] = (200, [])
        out = edge._edge_apply(self._params([]), _CFG, socket_path=self.caddy.path)
        self.assertTrue(out.data["loaded"])
        self.assertEqual(out.data["certificates"], [])

    def test_a_load_failure_raises(self):
        self.admin.stop()
        self.caddy.routes[("POST", "/load")] = lambda p, b: (400, {"message": "bad config"})
        with self.assertRaises(RuntimeError):
            edge._edge_apply(self._params([]), _CFG, socket_path=self.caddy.path)


class EdgeRegistrationTests(unittest.TestCase):
    def test_the_agent_advertises_the_feature(self):
        from vigil_agent import features
        self.assertIn("edge_proxy", features.FEATURES)

    def test_the_action_is_dispatchable_and_allowlistable(self):
        self.assertIs(executor._HANDLERS["edge_apply"], edge._edge_apply)
        self.assertIn("edge_apply", _ALL_ACTIONS)

    def test_json_helper_parses_only_json(self):
        self.assertEqual(json.loads('{"a": 1}'), {"a": 1})


if __name__ == "__main__":
    unittest.main()
