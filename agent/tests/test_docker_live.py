"""dx.1: the agent side of the live docker session."""

import base64
import contextlib
import json
import queue
import secrets
import sys
import tempfile
import threading
import time
import unittest
from pathlib import Path
from unittest import mock

import tests._safety_net  # noqa: F401

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from nacl.signing import SigningKey
from tests.fake_engine import FakeEngine as SocketEngine
from vigil_agent import client as agent_client
from vigil_agent import docker_live, engine, engine_probe, executor, features, sessions, verify
from vigil_agent.config import AgentConfig

TOKEN = "agent-token-dx1"
SID = "sid-1"
SERVER = SigningKey.generate()
RING = verify.KeyRing(base64.b64encode(bytes(SERVER.verify_key)).decode())


def _wait(cond, seconds=3.0):
    end = time.monotonic() + seconds
    while time.monotonic() < end:
        if cond():
            return True
        time.sleep(0.01)
    return cond()


class FakeResp:
    def __init__(self, chunks, hold: threading.Event | None = None):
        self._chunks = list(chunks)
        self._hold = hold

    def ready(self, seconds):
        """Something to read: a chunk, or the end once the hold is let go."""
        return bool(self._chunks) or self._hold is None or self._hold.wait(seconds)

    def read(self, _n):
        if self._chunks:
            return self._chunks.pop(0)
        if self._hold is not None:
            self._hold.wait(5)
        return b""


class FakeEngine:
    def __init__(self):
        self.calls = []
        self.streams = {}
        self.hold = threading.Event()

    def get(self, path, query=None, **_kw):
        self.calls.append(("GET", path, query))
        if path == "/containers/json":
            return [{"Id": "a" * 64, "Names": ["/web"], "Image": "nginx:1", "State": "running",
                     "Status": "Up 2 minutes (healthy)", "Created": 1,
                     "Ports": [{"PrivatePort": 80, "PublicPort": 8080, "Type": "tcp"}],
                     "Labels": {"com.docker.compose.project": "shop",
                                "com.docker.compose.service": "web"}}]
        if path == "/containers/web/json":
            return {"Id": "a" * 64, "Name": "/web", "Config": {"Env": ["DB_PASS=hunter2", "MODE=prod"],
                                                               "Image": "nginx:1"},
                    "State": {"Status": "running"}}
        if path.startswith("/networks"):
            return [] if path == "/networks" else {}
        return []

    @contextlib.contextmanager
    def stream(self, method, path, query=None, timeout=None):
        self.calls.append((method, path, query))
        yield self.streams.get(path.split("?")[0], FakeResp([], self.hold))


class ResourceEngine(FakeEngine):
    """Engine replies for the image, volume and network dashboard reads."""

    def __init__(self):
        super().__init__()
        self.replies = {}

    def get(self, path, query=None, **_kw):
        self.calls.append(("GET", path, query))
        return self.replies.get(path, {})


class FleetEngine(FakeEngine):
    """A fake engine that also answers the fleet ``stats`` calls: one
    non-streaming sample per container, and the running list to round."""

    def __init__(self):
        super().__init__()
        self.running = []          # /containers/json rows
        self.samples = {}          # container id -> sample dict, or exception to raise
        self.inflight = 0
        self.max_inflight = 0
        self._tally = threading.Lock()

    def get(self, path, query=None, **kw):
        if path == "/containers/json":
            self.calls.append(("GET", path, query))
            return list(self.running)
        if path.endswith("/stats"):
            self.calls.append(("GET", path, query))
            container_id = path.split("/")[2]
            with self._tally:
                self.inflight += 1
                self.max_inflight = max(self.max_inflight, self.inflight)
            try:
                time.sleep(0.02)    # the interval a one-shot sample costs the engine
                outcome = self.samples.get(container_id, RuntimeError("no such container"))
                if isinstance(outcome, BaseException):
                    raise outcome
                return dict(outcome)
            finally:
                with self._tally:
                    self.inflight -= 1
        return super().get(path, query=query, **kw)


class FakeWs:
    def __init__(self, frames=()):
        self.sent = []
        self.frames = list(frames)
        self.closed = False

    def send(self, text):
        self.sent.append(json.loads(text))

    def recv(self):
        if self.frames:
            return self.frames.pop(0)
        raise ConnectionError("closed")

    def close(self):
        self.closed = True

    def reply(self, rid):
        return next((f for f in self.sent if f.get("id") == rid), None)


def _config(mode="full_control", allowlist=(), allow_live_docker=True, data_dir=None, **over):
    return AgentConfig(server_url="http://server", agent_token=TOKEN, mode=mode,
                       allowlist=set(allowlist), allow_live_docker=allow_live_docker,
                       data_dir=Path(data_dir or tempfile.mkdtemp()), **over)


def _auth(op, args, ts=None, nonce=None, key=SERVER, sid=SID):
    ts = int(time.time()) if ts is None else ts
    nonce = nonce or secrets.token_hex(16)
    payload = docker_live.auth_payload(sid, TOKEN, op, args, ts, nonce)
    return {"ts": ts, "nonce": nonce, "sig": base64.b64encode(key.sign(payload).signature).decode()}


class _Live(unittest.TestCase):
    mode = "full_control"
    allowlist = ()

    def setUp(self):
        self.engine = FakeEngine()
        self.ws = FakeWs()
        self.config = _config(self.mode, self.allowlist)
        self.live = docker_live.DockerLive(self.config, {"sid": SID, "kind": "docker"}, self.ws,
                                           get_verify_key=lambda: RING, engine=self.engine)
        self.addCleanup(self.live.close)
        self.addCleanup(self.engine.hold.set)

    def ask(self, rid, op, **fields):
        self.live.handle(json.dumps({"id": rid, "op": op, **fields}))
        return self.ws.reply(rid)


class ReadTests(_Live):
    def test_list_shape(self):
        row = self.ask(1, "list")["data"][0]
        self.assertEqual((row["name"], row["state"], row["health"], row["stack"], row["service"]),
                         ("web", "running", "healthy", "shop", "web"))
        self.assertEqual(row["ports"], [{"private": 80, "type": "tcp", "public": 8080}])

    def test_inspect_masks_env_by_default(self):
        data = self.ask(1, "inspect", kind="container", ref="web")["data"]
        self.assertEqual(data["env"], [{"name": "DB_PASS", "value": "•••"},
                                       {"name": "MODE", "value": "•••"}])
        # Nowhere in the reply, including the raw engine object.
        self.assertNotIn("hunter2", json.dumps(self.ws.sent, ensure_ascii=False))
        self.assertEqual(data["spec"]["Config"]["Env"], ["DB_PASS=•••", "MODE=•••"])

    def test_reveal_env_needs_a_valid_signature(self):
        args = {"kind": "container", "ref": "web"}
        for auth in (None, _auth("reveal_env", args, key=SigningKey.generate()),
                     _auth("reveal_env", {"kind": "container", "ref": "db"}),
                     _auth("reveal_env", args, sid="other")):
            with self.subTest(auth=bool(auth)):
                data = self.ask(1, "inspect", kind="container", ref="web", reveal_env=True,
                                auth=auth)["data"]
                self.assertEqual(data["env"][0]["value"], "•••")
                self.ws.sent.clear()
        self.assertNotIn("hunter2", json.dumps(self.ws.sent, ensure_ascii=False))
        data = self.ask(2, "inspect", kind="container", ref="web", reveal_env=True,
                        auth=_auth("reveal_env", args))["data"]
        self.assertEqual(data["env"][0]["value"], "hunter2")
        self.assertEqual(data["spec"]["Config"]["Env"][0], "DB_PASS=hunter2")

    def test_names_that_could_walk_the_engine_url_are_refused_without_a_call(self):
        for ref in ("../../secrets", "web/../../configs", "a b", "", "/etc"):
            with self.subTest(ref=ref):
                self.engine.calls.clear()
                reply = self.ask(1, "inspect", kind="container", ref=ref)
                self.assertFalse(reply["ok"])
                self.assertEqual(self.engine.calls, [])
                self.ws.sent.clear()

    def test_an_image_ref_may_have_a_registry_path(self):
        self.ask(1, "inspect", kind="image", ref="ghcr.io/acme/app:1.2")
        self.assertIn(("GET", "/images/ghcr.io/acme/app:1.2/json", None), self.engine.calls)
        self.assertFalse(self.ask(2, "inspect", kind="image", ref="ghcr.io/../x")["ok"])

    def test_unknown_inspect_kind_is_refused(self):
        self.assertFalse(self.ask(1, "inspect", kind="secret", ref="x")["ok"])


class ResourceReadTests(_Live):
    def setUp(self):
        super().setUp()
        self.engine = ResourceEngine()
        self.live._engine = self.engine
        self.addCleanup(self.engine.hold.set)
        image_id = "sha256:" + "a" * 64
        container_id = "c" * 64
        self.engine.replies = {
            "/images/json": [
                {"Id": image_id, "RepoTags": ["nginx:1.25"],
                 "RepoDigests": ["nginx@sha256:" + "d" * 64],
                 "Size": 1234, "SharedSize": 234, "Created": 1700000000},
                {"Id": "sha256:" + "b" * 64, "RepoTags": ["<none>:<none>"],
                 "Size": 50, "Created": 1700000001},
            ],
            "/containers/json": [{
                "Id": container_id, "Names": ["/web"], "Image": "nginx:1.25",
                "ImageID": image_id, "State": "running",
                "Mounts": [{"Type": "volume", "Name": "data",
                            "Destination": "/var/lib/data", "RW": False}],
                "NetworkSettings": {"Networks": {"shop_default": {
                    "IPAddress": "172.18.0.2"}}},
            }],
            "/containers/web/json": {
                "Id": container_id, "Name": "/web", "Image": image_id,
                "Config": {"Image": "nginx:1.25"}, "State": {"Status": "running"},
                "Mounts": [{"Type": "volume", "Name": "data",
                            "Destination": "/var/lib/data", "RW": False}],
                "NetworkSettings": {"Networks": {"shop_default": {
                    "IPAddress": "172.18.0.2"}}},
            },
            "/volumes": {"Volumes": [{
                "Name": "data", "Driver": "local", "CreatedAt": "2023-11-14T22:13:20Z",
                "Mountpoint": "/var/lib/docker/volumes/data/_data",
                "Labels": {"com.docker.compose.project": "shop"},
            }]},
            "/system/df": {"Volumes": [{
                "Name": "data", "UsageData": {"Size": 700, "RefCount": 1},
            }]},
            "/networks": [{
                "Id": "n1", "Name": "shop_default", "Driver": "bridge", "Scope": "local",
                "Internal": False, "IPAM": {"Config": [{"Subnet": "172.18.0.0/16"}]},
                "Labels": {"com.docker.compose.project": "shop"},
            }],
            "/networks/shop_default": {"Containers": {container_id: {
                "Name": "web", "IPv4Address": "172.18.0.2/16"}}},
        }

    def test_images_are_dashboard_rows_with_container_usage(self):
        rows = self.ask(1, "images")["data"]
        self.assertEqual(rows[0]["short_id"], "a" * 12)
        self.assertEqual(rows[0]["tags"], ["nginx:1.25"])
        self.assertEqual(rows[0]["digests"], ["nginx@sha256:" + "d" * 64])
        self.assertEqual(rows[0]["size"], 1234)
        self.assertEqual(rows[0]["shared_size"], 234)
        self.assertEqual(rows[0]["created"], "2023-11-14T22:13:20+00:00")
        self.assertEqual(rows[0]["used_by"], ["web"])
        self.assertFalse(rows[0]["dangling"])
        self.assertEqual(rows[1]["tags"], [])
        self.assertEqual(rows[1]["used_by"], [])
        self.assertTrue(rows[1]["dangling"])

    def test_a_moved_tag_is_not_in_use_by_the_old_container(self):
        old, new = self.engine.replies["/images/json"]
        old["RepoTags"], new["RepoTags"] = [], ["nginx:1.25"]
        rows = self.ask(1, "images")["data"]
        self.assertEqual([row["used_by"] for row in rows], [["web"], []])

    def test_volumes_and_networks_are_dashboard_rows_with_usage(self):
        volume = self.ask(1, "volumes")["data"][0]
        self.assertEqual(volume["name"], "data")
        self.assertEqual(volume["driver"], "local")
        self.assertEqual(volume["stack"], "shop")
        self.assertIsNone(volume["size"], "a list never waits for the engine to measure")
        self.assertNotIn("/system/df", [call[1] for call in self.engine.calls])
        self.assertEqual(volume["used_by"], [{
            "container": "web", "destination": "/var/lib/data", "rw": False,
        }])

        network = self.ask(2, "networks")["data"][0]
        self.assertEqual(network["id"], "n1")
        self.assertEqual(network["name"], "shop_default")
        self.assertEqual(network["driver"], "bridge")
        self.assertEqual(network["scope"], "local")
        self.assertEqual(network["subnets"], ["172.18.0.0/16"])
        self.assertEqual(network["stack"], "shop")
        self.assertFalse(network["builtin"])
        self.assertEqual(network["containers"], [{
            "container": "web", "ip": "172.18.0.2", "state": "running",
        }])


class MutationTests(_Live):
    def run_op(self, op, args, auth="valid", rid=1):
        if auth == "valid":
            auth = _auth(op, args)
        with mock.patch.object(executor, "execute_action", return_value="done") as act:
            reply = self.ask(rid, op, args=args, auth=auth)
        return reply, act

    def test_valid_auth_runs_the_task_path_action(self):
        reply, act = self.run_op("restart", {"container_name": "web"})
        self.assertTrue(reply["ok"], reply)
        act.assert_called_once_with("restart_container", {"container_name": "web"}, self.config)

    def test_refusals_never_reach_the_action(self):
        args = {"container_name": "web"}
        cases = {
            "no auth": None,
            "other key": _auth("restart", args, key=SigningKey.generate()),
            "stale": _auth("restart", args, ts=int(time.time()) - 61),
            # Well past the limit: a slow run must not bring it into range.
            "future": _auth("restart", args, ts=int(time.time()) + 600),
            "other op": _auth("stop", args),
            "other args": _auth("restart", {"container_name": "db"}),
            "other session": _auth("restart", args, sid="sid-2"),
            "float ts": {**_auth("restart", args), "ts": time.time()},
            "bad base64": {**_auth("restart", args), "sig": "!!!"},
        }
        for name, auth in cases.items():
            with self.subTest(name):
                self.ws.sent.clear()
                reply, act = self.run_op("restart", args, auth=auth)
                self.assertFalse(reply["ok"], reply)
                act.assert_not_called()

    def test_a_replayed_nonce_is_refused(self):
        args = {"container_name": "web"}
        auth = _auth("restart", args)
        self.assertTrue(self.run_op("restart", args, auth=auth)[0]["ok"])
        reply, act = self.run_op("restart", args, auth=auth, rid=2)
        self.assertFalse(reply["ok"])
        act.assert_not_called()

    def test_a_forged_request_does_not_spend_a_nonce(self):
        args = {"container_name": "web"}
        good = _auth("restart", args)
        forged = {**good, "sig": _auth("restart", args, key=SigningKey.generate())["sig"]}
        self.assertFalse(self.run_op("restart", args, auth=forged)[0]["ok"])
        self.assertTrue(self.run_op("restart", args, auth=good, rid=2)[0]["ok"])

    def test_engine_verbs_without_a_task_action_use_the_lifecycle_helper(self):
        args = {"container_name": "web"}
        with mock.patch.object(docker_live, "_lifecycle", return_value="ok") as life:
            reply = self.ask(1, "kill", args=args, auth=_auth("kill", args))
        self.assertTrue(reply["ok"], reply)
        life.assert_called_once_with(args, "kill")

    def test_prune_maps_to_the_kind_action(self):
        args = {"kind": "volumes"}
        _reply, act = self.run_op("prune", args)
        self.assertEqual(act.call_args[0][0], "volume_prune")

    def test_resource_remove_ops_use_the_task_path(self):
        cases = (
            ("remove_image", {"image": "nginx:1.25"}, "image_remove"),
            ("remove_volume", {"volume": "data"}, "volume_remove"),
            ("remove_network", {"network": "shop_default"}, "network_remove"),
        )
        for rid, (op, args, action) in enumerate(cases, start=1):
            with self.subTest(op=op):
                reply, act = self.run_op(op, args, rid=rid)
                self.assertTrue(reply["ok"], reply)
                act.assert_called_once_with(action, args, self.config)

    def test_build_cache_prune_maps_to_the_kind_action(self):
        args = {"kind": "build_cache"}
        reply, act = self.run_op("prune", args)
        self.assertTrue(reply["ok"], reply)
        act.assert_called_once_with("build_cache_prune", args, self.config)


class AllowlistTests(_Live):
    mode = "managed"
    allowlist = ("restart_container",)

    def test_the_allowlist_gates_live_ops_by_task_action_name(self):
        args = {"container_name": "web"}
        with mock.patch.object(executor, "_HANDLERS", {"restart_container": lambda p, c: "ok",
                                                       "stop_container": lambda p, c: "ok"}):
            self.assertTrue(self.ask(1, "restart", args=args, auth=_auth("restart", args))["ok"])
            self.assertFalse(self.ask(2, "stop", args=args, auth=_auth("stop", args))["ok"])
        with mock.patch.object(docker_live, "_lifecycle") as life:
            # kill and pause leave the container stopped: gated as stop_container,
            # which this allowlist does not grant.
            for i, op in enumerate(("kill", "pause", "unpause"), start=3):
                self.assertFalse(self.ask(i, op, args=args, auth=_auth(op, args))["ok"])
            life.assert_not_called()

    def test_logs_and_df_need_their_task_actions(self):
        with mock.patch("vigil_agent.actions.logs.fetch", return_value=["x"]) as fetch:
            self.assertFalse(self.ask(1, "logs", target="web", tail=10)["ok"])
            self.assertFalse(self.ask(2, "df")["ok"])
        fetch.assert_not_called()

    def test_resource_removals_need_their_own_allowlist_entries(self):
        args = {"image": "nginx:1.25"}
        with mock.patch.object(executor, "execute_action", return_value="ok") as act:
            reply = self.ask(3, "remove_image", args=args, auth=_auth("remove_image", args))
        self.assertFalse(reply["ok"], reply)
        act.assert_not_called()


class StopAllowlistTests(_Live):
    mode = "managed"
    allowlist = ("stop_container", "start_container", "container_logs")

    def test_kill_pause_follow_stop_and_unpause_follows_start(self):
        args = {"container_name": "web"}
        with mock.patch.object(docker_live, "_lifecycle", return_value="ok") as life:
            for i, op in enumerate(("kill", "pause", "unpause"), start=1):
                self.assertTrue(self.ask(i, op, args=args, auth=_auth(op, args))["ok"])
        self.assertEqual(life.call_count, 3)

    def test_logs_with_container_logs_allowed(self):
        with mock.patch("vigil_agent.actions.logs.fetch", return_value=["line"]):
            self.assertEqual(self.ask(1, "logs", target="web", tail=10)["data"], {"lines": ["line"]})


class MonitorModeTests(_Live):
    mode = "monitor"

    def test_reads_work_and_mutations_are_refused(self):
        self.assertTrue(self.ask(1, "list")["ok"])
        # Logs and disk usage are task actions, which monitor mode refuses.
        self.assertFalse(self.ask(10, "logs", target="web", tail=10)["ok"])
        self.assertFalse(self.ask(11, "df")["ok"])
        args = {"container_name": "web"}
        with mock.patch.object(executor, "execute_action") as act, \
                mock.patch.object(docker_live, "_lifecycle") as life:
            for i, op in enumerate(("restart", "kill"), start=2):
                self.assertFalse(self.ask(i, op, args=args, auth=_auth(op, args))["ok"])
        act.assert_not_called()
        life.assert_not_called()


class StreamTests(_Live):
    def events(self):
        return [f for f in self.ws.sent if "event" in f]

    def test_events_stream_emits_and_stops_on_cancel(self):
        lines = [json.dumps({"Type": "container", "Action": "start", "Actor": {"ID": "a" * 64,
                 "Attributes": {"name": "web"}}, "time": 1}).encode() + b"\n",
                 json.dumps({"Type": "daemon", "Action": "reload"}).encode() + b"\n"]
        self.engine.streams["/events"] = FakeResp(lines, self.engine.hold)
        stream = self.ask(1, "events")["stream"]
        self.assertTrue(_wait(lambda: len(self.events()) == 1))
        self.assertEqual(self.events()[0]["event"]["action"], "start")
        self.assertEqual(self.ask(2, "cancel", stream=stream)["data"], {"cancelled": True})
        self.engine.hold.set()
        self.assertTrue(_wait(lambda: stream not in self.live._streams))

    def test_stats_stream_computes_a_sample(self):
        sample = {"cpu_stats": {"cpu_usage": {"total_usage": 200}, "system_cpu_usage": 2000,
                                "online_cpus": 2},
                  "precpu_stats": {"cpu_usage": {"total_usage": 100}, "system_cpu_usage": 1000},
                  "memory_stats": {"usage": 300, "limit": 1000, "stats": {"inactive_file": 100}}}
        self.engine.streams["/containers/web/stats"] = FakeResp(
            [json.dumps(sample).encode() + b"\n"], self.engine.hold)
        self.ask(1, "stats", target="web")
        self.assertTrue(_wait(lambda: self.events()))
        event = self.events()[0]["event"]
        self.assertEqual((event["cpu_percent"], event["mem_usage_bytes"], event["mem_percent"]),
                         (20.0, 200, 20.0))

    def test_events_and_logs_over_a_real_socket(self):
        said = queue.Queue()
        log = b"\x01\x00\x00\x00\x00\x00\x00\x06ready\n"
        fake = SocketEngine(routes={
            ("GET", "/events"): lambda *_: (200, iter(said.get, None)),
            ("GET", "/containers/web/logs"): (200, log)})
        self.addCleanup(fake.close)
        self.addCleanup(said.put, None)
        self.live._engine = engine.EngineClient(fake.path)
        before = threading.enumerate()
        stream = self.ask(1, "events")["stream"]
        said.put(json.dumps({"Type": "container", "Action": "die", "Actor": {}}).encode() + b"\n")
        self.assertTrue(_wait(lambda: [f["event"]["action"] for f in self.events()] == ["die"]))
        self.ask(2, "logs", target="web", follow=True, tail=10)
        self.assertTrue(_wait(lambda: self.events()[-1]["event"] == {"line": "ready"}))
        # The engine says nothing more, and the cancel still ends the stream.
        reader = next(t for t in threading.enumerate() if t not in before and t.name.endswith(stream))
        self.ask(3, "cancel", stream=stream)
        self.assertTrue(_wait(lambda: not reader.is_alive()))

    def test_a_ninth_stream_is_refused(self):
        for i in range(docker_live.MAX_STREAMS):
            self.assertIn("stream", self.ask(i + 1, "events"))
        reply = self.ask(99, "events")
        self.assertFalse(reply["ok"])

    def test_closing_the_session_stops_every_stream(self):
        for i in range(3):
            self.ask(i + 1, "events")
        self.live.close()
        self.engine.hold.set()
        self.assertTrue(_wait(lambda: not self.live._streams))

    def test_log_follow_is_rate_capped_with_a_dropped_marker(self):
        line = b"x" * 1000 + b"\n"
        self.engine.streams["/containers/web/logs"] = FakeResp([line * 2000], self.engine.hold)
        self.ask(1, "logs", target="web", follow=True, tail=10)
        self.assertTrue(_wait(lambda: any("dropped" in f["event"] for f in self.events())))
        sent = sum(len(f["event"].get("line", "")) for f in self.events())
        self.assertLessEqual(sent, docker_live.LOG_BYTES_PER_SECOND)

    def test_tail_above_the_cap_is_refused(self):
        self.assertFalse(self.ask(1, "logs", target="web", tail=docker_live.MAX_TAIL + 1)["ok"])


WEB_ID, DB_ID = "a" * 64, "b" * 64


def _running(container_id, name):
    return {"Id": container_id, "Names": ["/" + name], "Image": "nginx:1",
            "State": "running", "Status": "Up 1 minute", "Created": 1,
            "Ports": [], "Labels": {}}


def _sample(total_usage):
    return {"cpu_stats": {"cpu_usage": {"total_usage": total_usage},
                          "system_cpu_usage": 2000, "online_cpus": 2},
            "precpu_stats": {"cpu_usage": {"total_usage": 0}, "system_cpu_usage": 1000},
            "memory_stats": {"usage": 500, "limit": 1000, "stats": {"inactive_file": 100}}}


class FleetStatsTests(_Live):
    """dx.3b: ``stats`` with no target covers every running container on one stream."""

    def setUp(self):
        self.engine = FleetEngine()
        self.ws = FakeWs()
        self.config = _config(self.mode, self.allowlist)
        self.live = docker_live.DockerLive(self.config, {"sid": SID, "kind": "docker"}, self.ws,
                                           get_verify_key=lambda: RING, engine=self.engine,
                                           stats_seconds=0.05, poll_seconds=0.02)
        self.addCleanup(self.live.close)
        self.addCleanup(self.engine.hold.set)

    def events(self):
        return [f for f in self.ws.sent if "event" in f]

    def test_no_target_samples_every_running_container_on_one_stream(self):
        self.engine.running = [_running(WEB_ID, "web"), _running(DB_ID, "db")]
        self.engine.samples = {WEB_ID: _sample(200), DB_ID: _sample(400)}
        reply = self.ask(1, "stats")
        self.assertIn("stream", reply)
        self.assertTrue(_wait(lambda: len(self.events()) >= 2))
        rows = {f["event"]["id"]: f["event"] for f in self.events()}
        self.assertEqual(set(rows), {WEB_ID, DB_ID})
        self.assertEqual(rows[WEB_ID]["name"], "web")
        self.assertEqual((rows[WEB_ID]["cpu_percent"], rows[WEB_ID]["mem_usage_bytes"],
                          rows[WEB_ID]["mem_percent"]), (40.0, 400, 40.0))
        # The fleet reads one non-streaming sample per container per round and
        # re-lists each round: no connection per container held open forever.
        self.assertIn(("GET", "/containers/json", {"all": "0"}), self.engine.calls)
        for call in self.engine.calls:
            if call[1].endswith("/stats"):
                self.assertEqual(call[2], {"stream": "false", "one-shot": "true"})
                self.assertNotIn("stream", (self.engine.streams or {}))

    def test_cpu_is_the_change_since_the_round_before(self):
        self.engine.running = [_running(WEB_ID, "web")]
        first = _sample(200)
        first["precpu_stats"] = {"cpu_usage": {"total_usage": 0}}   # what one-shot answers
        self.engine.samples = {WEB_ID: first}
        self.ask(1, "stats")
        self.assertTrue(_wait(lambda: self.events()))
        self.assertNotIn("cpu_percent", self.events()[0]["event"])
        later = {**first, "cpu_stats": {"cpu_usage": {"total_usage": 700},
                                        "system_cpu_usage": 4000, "online_cpus": 2}}
        self.engine.samples = {WEB_ID: later}
        self.assertTrue(_wait(lambda: any("cpu_percent" in f["event"] for f in self.events())))
        self.assertEqual(next(f["event"]["cpu_percent"] for f in self.events()
                              if "cpu_percent" in f["event"]), 50.0)

    def test_a_container_that_vanishes_mid_round_skips_only_itself(self):
        self.engine.running = [_running(WEB_ID, "web"), _running(DB_ID, "db")]
        self.engine.samples = {WEB_ID: _sample(200), DB_ID: RuntimeError("removed")}
        stream = self.ask(1, "stats")["stream"]
        self.assertTrue(_wait(lambda: any(f["event"]["id"] == WEB_ID for f in self.events())))
        self.assertEqual([f for f in self.ws.sent if f.get("ok") is False and "stream" in f], [])
        self.assertIn(stream, self.live._streams)
        # The stream goes on sampling the container that is still there.
        self.assertTrue(_wait(lambda: sum(1 for f in self.events()
                                          if f["event"]["id"] == WEB_ID) > 1))

    def test_a_container_that_starts_after_the_stream_opened_appears(self):
        self.engine.running = [_running(WEB_ID, "web")]
        self.engine.samples = {WEB_ID: _sample(200)}
        self.ask(1, "stats")
        self.assertTrue(_wait(lambda: self.events()))
        self.engine.running.append(_running(DB_ID, "db"))
        self.engine.samples[DB_ID] = _sample(400)
        self.assertTrue(_wait(lambda: any(f["event"]["id"] == DB_ID for f in self.events())))

    def test_cancel_stops_the_round_frees_the_slot_and_leaves_no_thread(self):
        self.engine.running = [_running(WEB_ID, "web")]
        self.engine.samples = {WEB_ID: _sample(200)}
        stream = self.ask(1, "stats")["stream"]
        self.assertTrue(_wait(lambda: bool(self.events())))
        self.assertEqual(self.ask(2, "cancel", stream=stream)["data"], {"cancelled": True})
        self.assertTrue(_wait(lambda: stream not in self.live._streams))
        self.assertTrue(_wait(lambda: not any(t.name == f"vigil-docker-{stream}"
                                              for t in threading.enumerate())))
        seen = len(self.events())
        time.sleep(0.2)    # several rounds would have gone by
        self.assertEqual(len(self.events()), seen)

    def test_it_counts_as_one_stream_for_the_session_limit(self):
        fleet = self.ask(1, "stats")["stream"]
        for i in range(docker_live.MAX_STREAMS - 1):
            self.assertIn("stream", self.ask(i + 2, "events"))
        self.assertFalse(self.ask(99, "stats")["ok"])
        self.assertTrue(self.ask(100, "cancel", stream=fleet)["data"]["cancelled"])

    def test_the_round_reads_at_most_four_containers_at_once(self):
        ids = [f"{n:064x}" for n in range(1, 11)]
        self.engine.running = [_running(c, f"c{n}") for n, c in enumerate(ids)]
        self.engine.samples = {c: _sample(200) for c in ids}
        self.ask(1, "stats")
        self.assertTrue(_wait(lambda: len({f["event"]["id"] for f in self.events()}) == len(ids)))
        self.assertLessEqual(self.engine.max_inflight, 4)

    def test_a_target_still_uses_the_single_container_stream(self):
        self.engine.running = [_running(WEB_ID, "web"), _running(DB_ID, "db")]
        self.engine.samples = {WEB_ID: _sample(200)}
        self.engine.streams["/containers/web/stats"] = FakeResp(
            [json.dumps(_sample(200)).encode() + b"\n"], self.engine.hold)
        stream = self.ask(1, "stats", target="web")["stream"]
        self.assertTrue(_wait(lambda: self.events()))
        event = self.events()[0]["event"]
        self.assertEqual((stream, event["id"], event["name"], event["cpu_percent"]),
                         (self.ws.reply(1)["stream"], WEB_ID, "web", 40.0))
        self.assertNotIn(("GET", "/containers/json", {"all": "0"}), self.engine.calls)
        self.assertEqual([c for c in self.engine.calls if c[1].endswith("/stats")],
                         [("GET", "/containers/web/stats", {})])


class SessionTests(unittest.TestCase):
    def test_docker_kind_is_allowed_only_with_allow_live_docker(self):
        self.assertTrue(sessions.allowed(_config(), "docker"))
        self.assertFalse(sessions.allowed(_config(allow_live_docker=False), "docker"))
        self.assertTrue(sessions.allowed(_config(mode="monitor"), "docker"))

    def test_wake_loop_polls_with_only_docker_allowed(self):
        config = _config()
        self.assertFalse(config.remote_shell_allowed or config.remote_desktop_allowed)
        stop = threading.Event()
        wake = sessions.WakeThread(config, lambda: RING, stop.is_set)
        wake.idle_poll_seconds = 0.01
        engine_probe.remember(True)
        self.addCleanup(engine_probe.remember, False, float("-inf"))
        with mock.patch.object(wake, "_poll_once", side_effect=lambda: stop.set() or 0) as poll:
            wake._loop()
        poll.assert_called_once()

    def test_wake_loop_stays_silent_on_a_host_without_an_engine(self):
        calls = []
        wake = sessions.WakeThread(_config(log_ship=False), lambda: RING, lambda: len(calls) > 0)
        wake.idle_poll_seconds = 0.01
        engine_probe.remember(False)
        self.addCleanup(engine_probe.remember, False, float("-inf"))
        with mock.patch.object(wake, "_poll_once") as poll, \
                mock.patch.object(wake, "_sleep", side_effect=lambda s: calls.append(s) or False):
            wake._loop()
        poll.assert_not_called()

    def test_a_docker_session_answers_on_its_socket(self):
        ws = FakeWs([json.dumps({"id": 7, "op": "list"})])
        engine = FakeEngine()
        thread = sessions.SessionThread(_config(), {"sid": SID, "kind": "docker"},
                                        ws_factory=lambda url, token: ws,
                                        get_verify_key=lambda: RING)
        with mock.patch.object(executor, "_engine", return_value=engine):
            thread.run()
        self.assertEqual(ws.reply(7)["data"][0]["name"], "web")
        self.assertTrue(ws.closed)


class FeatureTests(unittest.TestCase):
    def test_docker_live_is_advertised_only_when_allowed_and_the_engine_pings(self):
        engine_probe.remember(True)
        self.addCleanup(engine_probe.remember, False, float("-inf"))
        self.assertIn("docker_live", features.advertised(_config()))
        self.assertNotIn("docker_live", features.advertised(_config(allow_live_docker=False)))
        engine_probe.remember(False)
        self.assertNotIn("docker_live", features.advertised(_config()))

    def test_the_checkin_sends_the_advertised_features(self):
        sent = {}

        def post(url, json=None, **_kw):
            sent.update(json)
            return mock.MagicMock(json=dict, status_code=200)

        engine_probe.remember(True)
        self.addCleanup(engine_probe.remember, False, float("-inf"))
        with mock.patch.object(agent_client.requests, "post", side_effect=post), \
                mock.patch.object(agent_client, "_system_info", return_value={}):
            agent_client.checkin(_config(), [])
        self.assertIn("docker_live", sent["features"] + sent.get("features_more", []))

    def test_the_probe_is_cached_and_bounded(self):
        engine_probe.remember(False, float("-inf"))
        with mock.patch.object(engine_probe, "_probe", return_value=True) as probe:
            self.assertTrue(engine_probe.available(now=1000.0))
            self.assertTrue(engine_probe.available(now=1000.0 + engine_probe.TTL_SECONDS - 1))
        probe.assert_called_once()
        engine_probe.remember(False, float("-inf"))
        with mock.patch.object(engine_probe, "_probe", side_effect=lambda: time.sleep(5)), \
                mock.patch.object(engine_probe, "PROBE_TIMEOUT", 0.1):
            started = time.monotonic()
            self.assertFalse(engine_probe.available())
            self.assertLess(time.monotonic() - started, 1.0)


class ConfigTests(unittest.TestCase):
    def test_allow_live_docker_defaults_on_and_only_explicit_false_turns_it_off(self):
        from vigil_agent import config as cfg

        for value, expected in ((True, True), ("yes", True), (None, False), (False, False),
                                ("false", False), ("off", False), (0, False)):
            with self.subTest(value=value):
                self.assertEqual(cfg._live_docker_on(value), expected)
        self.assertFalse(_config(mode="monitor").live_docker_mutations)
        self.assertTrue(_config().live_docker_mutations)


if __name__ == "__main__":
    unittest.main()
