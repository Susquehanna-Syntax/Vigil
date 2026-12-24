"""End-to-end tests over the relay's HTTP surface, with a fake dashboard link."""

import asyncio
import base64
import hashlib
import json
import os
import shutil
import tempfile
import unittest

from aiohttp import WSMsgType, web
from aiohttp.client_exceptions import WSServerHandshakeError
from aiohttp.test_utils import AioHTTPTestCase, unittest_run_loop
from vigil_relay import app as relay_uplink
from vigil_relay.app import _Gate, make_app
from vigil_relay.config import Config

KEY1 = "k1"
KEY2 = "k2"


def _sha(key: str) -> str:
    return hashlib.sha256(key.encode()).hexdigest()


def _res(rid: str, status: int = 201, body: bytes = b'{"ok":1}', ctype: str = "application/json") -> dict:
    return {"t": "res", "id": rid, "status": status, "headers": {"Content-Type": ctype},
            "body": base64.b64encode(body).decode()}


class RelayAppTest(AioHTTPTestCase):
    key = KEY1
    request_timeout = 5.0

    async def get_application(self) -> web.Application:
        self.tmp = tempfile.mkdtemp(prefix="vigil-relay-test-")
        self.addAsyncCleanup(self._cleanup_tmp)
        cfg = Config(
            tenants={"default": _sha(self.key)},
            queue_dir=self.tmp,
            request_timeout=self.request_timeout,
        )
        return make_app(cfg)

    async def _cleanup_tmp(self) -> None:
        shutil.rmtree(self.tmp, ignore_errors=True)

    # ------------------------------------------------------------ fake link

    async def connect_uplink(self, key: str | None = None, path: str = "/relay/uplink"):
        ws = await self.client.ws_connect(path, headers={"Authorization": f"Bearer {key or self.key}"})
        return ws

    async def answer_requests(self, ws, reply=_res, times: int = 1):
        """Fake link: for each ``req`` frame received, send back a matching ``res``."""
        seen = []
        for _ in range(times):
            msg = await ws.receive_json()
            self.assertEqual(msg["t"], "req")
            seen.append(msg)
            await ws.send_json(reply(msg["id"]))
        return seen

    async def refuse_uplink(self, key: str | None = None, path: str = "/relay/uplink") -> int:
        """A rejected uplink is refused before the upgrade. The client sees either a
        response (plain GET) or a handshake error carrying the status (real probe)."""
        headers = {"Authorization": f"Bearer {key}"} if key is not None else {}
        try:
            resp = await self.client.request("GET", path, headers=headers)
            return resp.status
        except WSServerHandshakeError as exc:
            return exc.status

    async def probe_uplink(self, key: str | None = None, path: str = "/relay/uplink") -> int:
        """The 401 the fake link (a real WebSocket client) would see."""
        headers = {"Authorization": f"Bearer {key}"} if key is not None else {}
        try:
            await self.client.ws_connect(path, headers=headers)
        except WSServerHandshakeError as exc:
            return exc.status
        self.fail("uplink upgraded despite a bad key")

    async def offline_checkin(self) -> dict:
        """A check-in the relay had to buffer because no uplink was up."""
        resp = await self.client.post("/api/v1/checkin", json={"host": "h1"},
                                      headers={"Authorization": "Bearer " + "a" * 32})
        self.assertEqual(resp.status, 200)
        self.assertEqual(await resp.json(), {"status": "queued", "tasks": []})
        queue = self.client.app[relay_uplink.QUEUES]["default"]
        self.assertEqual(len(queue.items()), 1)
        return queue.load(queue.items()[0])

    async def reply(self, uplink, frame) -> None:
        """Fake link's answer to a replayed frame — its body goes to nobody."""
        await uplink.send_json(_res(frame["id"]))

    async def wait_for_queue_empty(self) -> None:
        queue = self.client.app[relay_uplink.QUEUES]["default"]
        for _ in range(50):
            if not queue.items():
                break
            await asyncio.sleep(0.05)
        self.assertEqual(queue.items(), [])

    # ------------------------------------------------------------- health/UI

    @unittest_run_loop
    async def test_health_is_local(self) -> None:
        resp = await self.client.request("GET", "/api/v1/health/")
        self.assertEqual(resp.status, 200)
        self.assertEqual(await resp.json(), {"status": "ok", "relay": True})

    @unittest_run_loop
    async def test_ui_paths_404(self) -> None:
        for path in ("/", "/api/v1/hosts/", "/login/"):
            resp = await self.client.request("GET", path)
            self.assertEqual(resp.status, 404, path)
            self.assertEqual(await resp.json(), {"error": "not found"}, path)

    @unittest_run_loop
    async def test_bad_key_401(self) -> None:
        self.assertEqual(await self.probe_uplink("nope"), 401)
        self.assertEqual(await self.refuse_uplink("nope"), 401)

    @unittest_run_loop
    async def test_missing_authorization_401(self) -> None:
        self.assertEqual(await self.probe_uplink(), 401)

    # ----------------------------------------------------------- forwarding

    @unittest_run_loop
    async def test_forward_roundtrip(self) -> None:
        uplink = await self.connect_uplink()

        async def agent_posts():
            resp = await self.client.post(
                "/api/v1/checkin",
                json={"host": "h1"},
                headers={"Authorization": "Bearer agent-token", "X-Vigil-Link": "link-forgery",
                         "X-Forwarded-For": "203.0.113.9"},
            )
            return resp

        agent = asyncio.ensure_future(agent_posts())
        frames = await self.answer_requests(uplink)
        resp = await agent

        self.assertEqual(resp.status, 201)
        self.assertEqual(await resp.json(), {"ok": 1})
        self.assertEqual(resp.headers["Content-Type"], "application/json")

        frame = frames[0]
        self.assertEqual(frame["method"], "POST")
        self.assertEqual(frame["path"], "/api/v1/checkin")
        self.assertEqual(json.loads(base64.b64decode(frame["body"])), {"host": "h1"})
        header_names = {k.lower(): v for k, v in frame["headers"].items()}
        self.assertEqual(header_names["authorization"], "Bearer agent-token")
        self.assertNotIn("x-vigil-link", header_names)
        self.assertNotIn("x-forwarded-for", header_names)
        self.assertNotIn("host", header_names)
        self.assertNotIn("content-length", header_names)
        self.assertEqual(frame["ip"], "127.0.0.1")
        # A live request was never buffered, so it carries no replay marker: a
        # frame written by an older relay and one sent today look the same here.
        self.assertNotIn("replayed", frame)
        await uplink.close()


class RelayAuthTest(AioHTTPTestCase):
    key = KEY1
    request_timeout = 5.0

    async def get_application(self) -> web.Application:
        self.tmp = tempfile.mkdtemp(prefix="vigil-relay-test-")
        self.addAsyncCleanup(self._cleanup_tmp)
        cfg = Config(
            tenants={"default": _sha(self.key), "acme": _sha(KEY2)},
            queue_dir=self.tmp,
            request_timeout=self.request_timeout,
        )
        return make_app(cfg)

    async def _cleanup_tmp(self) -> None:
        shutil.rmtree(self.tmp, ignore_errors=True)

    refuse_uplink = RelayAppTest.refuse_uplink
    probe_uplink = RelayAppTest.probe_uplink

    @unittest_run_loop
    async def test_bad_key_401(self) -> None:
        self.assertEqual(await self.probe_uplink("nope"), 401)
        self.assertEqual(await self.refuse_uplink("nope"), 401)

    @unittest_run_loop
    async def test_missing_authorization_401(self) -> None:
        self.assertEqual(await self.probe_uplink(), 401)

    @unittest_run_loop
    async def test_unscoped_uplink_is_ambiguous_with_several_tenants(self) -> None:
        self.assertEqual(await self.probe_uplink(KEY2), 401)

    @unittest_run_loop
    async def test_key_selects_its_own_scoped_tenant(self) -> None:
        uplink = await self.client.ws_connect("/t/acme/relay/uplink", headers={"Authorization": f"Bearer {KEY2}"})
        self.assertFalse(uplink.closed)
        self.assertEqual(await self.probe_uplink(KEY2, "/t/default/relay/uplink"), 401)
        agent = asyncio.ensure_future(self.client.post("/t/acme/api/v1/checkin", json={}))
        frame = await asyncio.wait_for(uplink.receive_json(), 5)
        await uplink.send_json(_res(frame["id"]))
        self.assertEqual((await agent).status, 201)
        await uplink.close()


class TenantAppTest(AioHTTPTestCase):
    """A relay hosting one non-default tenant: every URL is scoped by /t/<slug>."""

    async def get_application(self) -> web.Application:
        self.tmp = tempfile.mkdtemp(prefix="vigil-relay-test-")
        self.addAsyncCleanup(self._cleanup_tmp)
        return make_app(Config(tenants={"acme": _sha(KEY2)}, queue_dir=self.tmp))

    async def _cleanup_tmp(self) -> None:
        shutil.rmtree(self.tmp, ignore_errors=True)

    refuse_uplink = RelayAppTest.refuse_uplink
    connect_uplink = RelayAppTest.connect_uplink

    @unittest_run_loop
    async def test_tenant_prefix(self) -> None:
        resp = await self.client.request("GET", "/api/v1/health/")
        self.assertEqual(resp.status, 404)
        resp = await self.client.request("GET", "/t/acme/api/v1/checkin")
        self.assertEqual(resp.status, 503)

    @unittest_run_loop
    async def test_uplink_without_a_slug_is_refused(self) -> None:
        self.assertEqual(await self.refuse_uplink(KEY2), 401)

    @unittest_run_loop
    async def test_wrong_key_for_the_slug_401(self) -> None:
        self.assertEqual(await self.refuse_uplink(KEY1, "/t/acme/relay/uplink"), 401)

    @unittest_run_loop
    async def test_tenant_scoped_health_and_uplink(self) -> None:
        resp = await self.client.request("GET", "/t/acme/api/v1/health/")
        self.assertEqual(resp.status, 200)
        self.assertEqual(await resp.json(), {"status": "ok", "relay": True})

        uplink = await self.client.ws_connect("/t/acme/relay/uplink", headers={"Authorization": f"Bearer {KEY2}"})
        self.assertFalse(uplink.closed)
        agent = asyncio.ensure_future(self.client.post("/t/acme/api/v1/checkin", json={}))
        frame = await asyncio.wait_for(uplink.receive_json(), 5)
        self.assertEqual(frame["path"], "/api/v1/checkin")
        self.assertEqual(self.client.app[relay_uplink.UPLINKS]["acme"].slug, "acme")
        await uplink.send_json(_res(frame["id"]))
        resp = await agent
        self.assertEqual(resp.status, 201)
        await uplink.close()


class TimeoutTest(RelayAppTest):
    request_timeout = 0.5

    @unittest_run_loop
    async def test_timeout_504(self) -> None:
        uplink = await self.connect_uplink()

        agent = asyncio.ensure_future(self.client.post("/api/v1/checkin", json={}))
        msg = await uplink.receive_json()
        self.assertEqual(msg["t"], "req")
        resp = await agent
        self.assertEqual(resp.status, 504)
        self.assertEqual(await resp.json(), {"error": "Vigil did not answer in time"})
        app_uplink = self.client.app[relay_uplink.UPLINKS]["default"]
        self.assertEqual(app_uplink.pending, {})
        await uplink.close()

    # -------------------------------------------------------------- offline

    @unittest_run_loop
    async def test_offline_checkins_are_queued_only_when_they_name_an_agent(self) -> None:
        sig = f'v1 kid="{"a" * 16}" ts="1700000000" nonce="{"b" * 32}" sig="{"c" * 86}=="'
        signed = {"Vigil-Agent-Id": "d" * 64, "Vigil-Agent-Signature": sig}
        for headers, status in ((signed, 200),
                                ({"Vigil-Agent-Id": "d" * 64}, 503),
                                ({"Vigil-Agent-Signature": sig}, 503),
                                ({**signed, "Vigil-Agent-Id": "nobody"}, 503),
                                ({**signed, "Vigil-Agent-Signature": "v1 junk"}, 503),
                                ({**signed, "Authorization": "Bearer short"}, 503)):
            with self.subTest(headers=headers):
                resp = await self.client.post("/api/v1/checkin", data=b"{}", headers=headers)
                self.assertEqual(resp.status, status)

    @unittest_run_loop
    async def test_offline_checkin_is_queued_then_replayed(self) -> None:
        # Without a well-formed agent token there is nothing worth queueing.
        resp = await self.client.post("/api/v1/checkin", json={"host": "h1"})
        self.assertEqual(resp.status, 503)
        resp = await self.client.post("/api/v1/checkin", json={"host": "h1"},
                                      headers={"Authorization": "Bearer " + "a" * 32})
        self.assertEqual(resp.status, 200)
        self.assertEqual(await resp.json(), {"status": "queued", "tasks": []})

        resp = await self.client.post("/api/v1/tasks/result/", json={"task": 1})
        self.assertEqual(resp.status, 503)
        self.assertEqual(await resp.json(), {"error": "Vigil is unreachable from this relay"})

        queue = self.client.app[relay_uplink.QUEUES]["default"]
        queued = queue.items()
        self.assertEqual(len(queued), 1)
        frame = queue.load(queued[0])
        self.assertEqual((frame["t"], frame["method"], frame["path"]), ("req", "POST", "/api/v1/checkin"))

        uplink = await self.connect_uplink()
        msg = await asyncio.wait_for(uplink.receive_json(), 5)
        self.assertEqual(msg["t"], "req")
        self.assertEqual(msg["path"], "/api/v1/checkin")
        # The server cannot tell a replay from a live check-in by its shape, so
        # the relay says so; the queue itself keeps the frame as an older relay
        # would have written it.
        self.assertIs(msg["replayed"], True)
        self.assertIn("id", msg)
        await uplink.send_json(_res(msg["id"], status=200, body=b'{"tasks":[]}'))

        for _ in range(50):
            if not queue.items():
                break
            await asyncio.sleep(0.05)
        self.assertEqual(queue.items(), [])
        await uplink.close()

    @unittest_run_loop
    async def test_replay_marks_frames_replayed(self) -> None:
        """The buffered check-in arrives at the dashboard marked as a replay, so
        the server records its metrics without treating it as live."""
        frame = await self.offline_checkin()
        self.assertNotIn("replayed", frame)

        uplink = await self.connect_uplink()
        msg = await asyncio.wait_for(uplink.receive_json(), 5)
        self.assertEqual(msg["t"], "req")
        self.assertIs(msg["replayed"], True)

        await self.reply(uplink, msg)
        await self.wait_for_queue_empty()

    async def test_newest_uplink_wins(self) -> None:
        first = await self.connect_uplink()
        second = await self.connect_uplink()

        msg = await asyncio.wait_for(first.receive(timeout=5), 5)
        self.assertTrue(first.closed or msg.type == WSMsgType.CLOSE, msg)
        self.assertFalse(second.closed)

        agent = asyncio.ensure_future(self.client.post("/api/v1/checkin", json={}))
        frame = await asyncio.wait_for(second.receive_json(), 5)
        await second.send_json(_res(frame["id"]))
        resp = await agent
        self.assertEqual(resp.status, 201)
        await second.close()

    # ----------------------------------------------------------------- pipe

    @unittest_run_loop
    async def test_pipe(self) -> None:
        uplink = await self.connect_uplink()
        agent = await self.client.ws_connect("/ws/agent/session/abc/", headers={"X-Vigil-Link": "nope"})

        open_frame = await asyncio.wait_for(uplink.receive_json(), 5)
        self.assertEqual(open_frame["t"], "ws_open")
        self.assertEqual(open_frame["path"], "/ws/agent/session/abc/")
        self.assertNotIn("x-vigil-link", {k.lower() for k in open_frame["headers"]})
        pid = open_frame["id"]

        await agent.send_str("hi")
        data = await asyncio.wait_for(uplink.receive_json(), 5)
        self.assertEqual(data, {"t": "ws_data", "id": pid, "data": "hi", "bin": False})

        await uplink.send_json({"t": "ws_data", "id": pid, "data": "yo", "bin": False})
        self.assertEqual((await agent.receive()).data, "yo")

        await uplink.send_json({"t": "ws_close", "id": pid})
        for _ in range(50):
            msg = await asyncio.wait_for(agent.receive(timeout=5), 5)
            if msg.type == WSMsgType.CLOSE:
                break
        self.assertTrue(agent.closed)
        self.assertEqual(self.client.app[relay_uplink.UPLINKS]["default"].pipes, {})
        await uplink.close()

    @unittest_run_loop
    @unittest_run_loop
    async def test_pipe_without_uplink_is_503(self) -> None:
        resp = await self.client.get("/ws/agent/session/abc/",
                                     headers={"Connection": "Upgrade", "Upgrade": "websocket"})
        self.assertEqual(resp.status, 503)


if __name__ == "__main__":
    unittest.main()


class TrustProxyTest(RelayAppTest):
    """Behind the operator's own proxy the agent's address is the entry that
    proxy appended, the rightmost, never one the agent wrote itself."""

    async def get_application(self) -> web.Application:
        self.tmp = tempfile.mkdtemp(prefix="vigil-relay-test-")
        self.addAsyncCleanup(self._cleanup_tmp)
        return make_app(Config(tenants={"default": _sha(self.key)}, queue_dir=self.tmp,
                               request_timeout=self.request_timeout, trust_proxy=True))

    @unittest_run_loop
    async def test_rightmost_forwarded_for_wins(self) -> None:
        uplink = await self.connect_uplink()
        agent = asyncio.ensure_future(self.client.post(
            "/api/v1/checkin", json={},
            headers={"X-Forwarded-For": "198.51.100.66, 203.0.113.9"}))
        frames = await self.answer_requests(uplink)
        await agent
        self.assertEqual(frames[0]["ip"], "203.0.113.9")


# The budgets that replaced the single 2000-slot gate, sized so each test can fill
# exactly the one it is about. _SHARE is each address's share of the ordinary and
# body-read budgets.
_SHARE = 3
_REQUEST_SLOTS = 5
_STALLED_BODIES = 3
_POLL_SLOTS = 2
_PIPE_SLOTS = 9
BODY_TIMEOUT = 0.4


class BusyGateTest(RelayAppTest):
    """The gate was one 2000-slot semaphore over every route, and it was taken
    before the body was read. The issue reproduced with it shrunk to five slots:
    that many clients sending their headers and never a body took them all, and
    everything after — the health check included — was refused 503. Each test here
    checks one part of what replaced it: a body read ahead of any slot and under a
    deadline, a share per address, budgets split by the kind of work, and health
    and the dashboard's own link outside all of them.

    These connect directly rather than through the test client, because a budget
    counts client addresses and the test client always presents the same one."""

    request_timeout = 5.0
    # The ordinary budget the app is built with. Most of these tests want it big
    # enough that stalled bodies and one agent's own requests cannot fill it; the
    # poll-budget test wants one so small that a wake long-poll runs out of it.
    ordinary_slots = _REQUEST_SLOTS + _STALLED_BODIES

    async def get_application(self) -> web.Application:
        self.tmp = tempfile.mkdtemp(prefix="vigil-relay-test-")
        self.addAsyncCleanup(self._cleanup_tmp)
        return make_app(Config(tenants={"default": _sha(self.key)}, queue_dir=self.tmp,
                               request_timeout=self.request_timeout, trust_proxy=True,
                               max_requests=self.ordinary_slots, max_per_ip=_SHARE,
                               max_polls=_POLL_SLOTS,
                               max_pipes=_PIPE_SLOTS, body_timeout=BODY_TIMEOUT))

    def _endpoint(self) -> tuple[str, int]:
        """Where to open a raw socket on the app under test."""
        url = self.client.make_url("/")
        return url.raw_host, url.port or 80

    async def _open(self, method: str, path: str, peer: str) -> asyncio.StreamReader:
        """One complete request on a socket of its own, kept open for its reply."""
        reader, writer = await self._connect(f"{method} {path} HTTP/1.1", peer)
        writer.write(b"Content-Length: 2\r\nConnection: keep-alive\r\n\r\n{}")
        await writer.drain()
        return reader

    async def _open_upgrade(self, peer: str) -> asyncio.StreamReader:
        """A WebSocket handshake, ended but never answered by an upgraded socket."""
        reader, writer = await self._connect(
            "GET /ws/agent/session/abc/ HTTP/1.1", peer,
            extra=("Connection: Upgrade", "Upgrade: websocket", "Sec-WebSocket-Version: 13"))
        writer.write(b"\r\n")
        await writer.drain()
        return reader

    async def _connect(self, request_line: str, peer: str,
                       extra: tuple[str, ...] = ()
                       ) -> tuple[asyncio.StreamReader, asyncio.StreamWriter]:
        """One request on a socket of its own, from an address we choose. The test
        client always presents the same one and the budgets count by address; this
        connects directly, with ``X-Forwarded-For`` naming the agent on the other
        side — read only because these tests set ``trust_proxy``, as one of the
        ``TrustProxyTest`` cases pins."""
        reader, writer = await asyncio.open_connection(*self._endpoint())
        self.addAsyncCleanup(self._drop_socket, writer)
        lines = [request_line, "Host: relay", f"X-Forwarded-For: {peer}", *extra]
        if extra:
            # A WebSocket handshake is no handshake at all without its key.
            lines.append(f"Sec-WebSocket-Key: {base64.b64encode(os.urandom(16)).decode()}")
        writer.write(("\r\n".join(lines) + "\r\n").encode())
        await writer.drain()
        return reader, writer

    @staticmethod
    async def _drop_socket(writer: asyncio.StreamWriter) -> None:
        writer.close()

    async def _status(self, reader: asyncio.StreamReader, timeout: float = 5.0) -> int:
        """The status of the response this socket is owed — waiting for it if need
        be. The whole message is read: aiohttp does not look at a connection's next
        request until the current one has been answered."""
        head = await asyncio.wait_for(reader.readuntil(b"\r\n\r\n"), timeout)
        fields = {}
        for line in head.split(b"\r\n")[1:]:
            name, _, value = line.decode().partition(":")
            fields[name.strip().lower()] = value.strip()
        if "chunked" in fields.get("transfer-encoding", ""):
            while True:
                size = await asyncio.wait_for(reader.readuntil(b"\r\n"), timeout)
                if int(size, 16) == 0:
                    break
                await asyncio.wait_for(reader.readuntil(b"\r\n"), timeout)
            await asyncio.wait_for(reader.readuntil(b"\r\n"), timeout)
        elif fields.get("content-length"):
            await asyncio.wait_for(reader.readexactly(int(fields["content-length"])), timeout)
        return int(head.split(b" ")[1])

    @unittest_run_loop
    async def test_stalled_bodies_hold_no_slot_and_expire(self) -> None:
        # The issue's repro. Clients that send headers and never a body hold no
        # slot at all — on the old gate these few took every slot there was, and
        # everything after them, health check included, was refused.
        gate = self.app[relay_uplink.GATE]
        readers = []
        for n in range(_STALLED_BODIES):
            reader, writer = await self._connect("POST /api/v1/checkin HTTP/1.1",
                                                 f"203.0.113.{n}")
            # A body the client promised and will never send.
            writer.write(b"Content-Length: 100\r\nX-N: " + str(n).encode() + b"\r\n\r\n")
            await writer.drain()
            readers.append(reader)

        # The body deadline has not come due yet, and nothing is being held for
        # those bodies — so a probe from anywhere else is answered.
        self.assertEqual(gate.request.held(), 0)
        resp = await self.client.get("/api/v1/health/")
        self.assertEqual(resp.status, 200)
        self.assertEqual(await resp.json(), {"status": "ok", "relay": True})

        # Each stalled request expires on its own deadline with a 408: the wait
        # for a body that never arrives is bounded.
        statuses = [await self._status(reader, BODY_TIMEOUT + 5) for reader in readers]
        self.assertEqual(statuses, [408] * _STALLED_BODIES)

    @unittest_run_loop
    async def test_full_request_budget_answers_busy(self) -> None:
        # The ordinary budget is for requests in flight to the dashboard, and it
        # refuses outright rather than parking a new one until a slot comes free.
        gate = self.app[relay_uplink.GATE]
        held = [gate.request.try_acquire(f"198.51.100.{n}") for n in range(self.ordinary_slots - 1)]
        uplink = await self.connect_uplink()

        # One slot is left, and this request takes it — holding that slot open for
        # as long as the link takes to answer, which is what a budget counts.
        reader = await self._open("POST", "/api/v1/checkin", "203.0.113.1")
        frame = await asyncio.wait_for(uplink.receive_json(), 5)
        self.assertEqual(gate.request.held(), self.ordinary_slots)

        # Full, so the next agent to arrive is refused outright rather than parked
        # on the budget waiting for a slot to come free.
        busy = await self._open("POST", "/api/v1/checkin", "203.0.113.90")
        self.assertEqual(await self._status(busy), 503)

        await uplink.send_json(_res(frame["id"]))
        self.assertEqual(await self._status(reader), 201)
        self.assertEqual(gate.request.held(), self.ordinary_slots - 1)

        # Refused at the door and nothing queued: the room it gives back is usable
        # the moment the answer arrives.
        again = await self._open("POST", "/api/v1/checkin", "203.0.113.2")
        frame = await asyncio.wait_for(uplink.receive_json(), 5)
        await uplink.send_json(_res(frame["id"]))
        self.assertEqual(await self._status(again), 201)
        for slot in held:
            slot()
        await uplink.close()

    @unittest_run_loop
    async def test_health_is_answered_with_every_slot_held(self) -> None:
        gate = self.app[relay_uplink.GATE]
        held = [gate.request.try_acquire(f"198.51.100.{n}") for n in range(self.ordinary_slots)]
        try:
            probe = await self._open("GET", "/api/v1/health/", "203.0.113.9")
            self.assertEqual(await self._status(probe), 200)
            resp = await self.client.get("/api/v1/health/")
            self.assertEqual(resp.status, 200)
            self.assertEqual(await resp.json(), {"status": "ok", "relay": True})
        finally:
            for slot in held:
                slot()

    @unittest_run_loop
    async def test_uplink_needs_no_slot(self) -> None:
        # The operator's link is how a full relay recovers, so it competes for no
        # agent slot of any kind. Here all but one ordinary slot is held and the
        # whole pipe budget too: opening the link still works, and answers an agent request.
        gate = self.app[relay_uplink.GATE]
        # One ordinary slot is left, for the check-in that proves the link works.
        held = [gate.request.try_acquire(f"198.51.100.{n}")
                for n in range(self.ordinary_slots - 1)]
        held += [gate.pipe.try_acquire(f"198.51.101.{n}") for n in range(_PIPE_SLOTS)]
        try:
            refused = await self.client.get("/ws/agent/session/abc/",
                                            headers={"Connection": "Upgrade",
                                                     "Upgrade": "websocket"})
            self.assertEqual(refused.status, 503)
            uplink = await self.connect_uplink()
            agent = asyncio.ensure_future(self.client.post("/api/v1/checkin", json={}))
            frame = await asyncio.wait_for(uplink.receive_json(), 5)
            await uplink.send_json(_res(frame["id"]))
            self.assertEqual((await agent).status, 201)
        finally:
            for slot in held:
                slot()

    @unittest_run_loop
    async def test_wake_polls_draw_on_a_budget_of_their_own(self) -> None:
        # A wake long-poll is held up to 25 s and every agent keeps one open, so
        # polls never touch the ordinary budget: a full poll budget refuses the
        # next poll and a check-in still goes through. Each poll comes from its
        # own address, since one address may hold at most a quarter of a budget.
        gate = self.app[relay_uplink.GATE]
        uplink = await self.connect_uplink()

        readers = []
        ids = []
        for n in range(_POLL_SLOTS):
            reader = await self._open("GET", "/api/v1/agent/wake", f"203.0.113.{n}")
            frame = await asyncio.wait_for(uplink.receive_json(), 5)
            self.assertEqual(frame["path"], "/api/v1/agent/wake")
            readers.append(reader)
            ids.append(frame["id"])
        self.assertEqual(gate.poll.held(), _POLL_SLOTS)
        self.assertEqual(gate.request.held(), 0)

        busy = await self._open("GET", "/api/v1/agent/wake", "203.0.113.90")
        self.assertEqual(await self._status(busy), 503)

        checkin = await self._open("POST", "/api/v1/checkin", "203.0.113.91")
        frame = await asyncio.wait_for(uplink.receive_json(), 5)
        self.assertEqual(frame["path"], "/api/v1/checkin")
        await uplink.send_json(_res(frame["id"]))
        self.assertEqual(await self._status(checkin), 201)

        for reader, rid in zip(readers, ids, strict=True):
            await uplink.send_json(_res(rid, status=200, body=b'{"sessions":[]}'))
            self.assertEqual(await self._status(reader), 200)
        self.assertEqual(gate.poll.held(), 0)
        await uplink.close()

    @unittest_run_loop
    async def test_one_address_cannot_hold_every_body_read(self) -> None:
        # The issue's attack from a single client: it may stall its own share of
        # bodies, and the next one it opens is refused at once, while another
        # agent's check-in still goes through.
        gate = self.app[relay_uplink.GATE]
        share = gate.read.per_ip
        for _ in range(share):
            _reader, writer = await self._connect("POST /api/v1/checkin HTTP/1.1", "203.0.113.66")
            writer.write(b"Content-Length: 100\r\n\r\n")
            await writer.drain()
        for _ in range(50):
            if gate.read.held() == share:
                break
            await asyncio.sleep(0.02)
        self.assertEqual(gate.read.held(), share)

        extra, writer = await self._connect("POST /api/v1/checkin HTTP/1.1", "203.0.113.66")
        writer.write(b"Content-Length: 100\r\n\r\n")
        await writer.drain()
        self.assertEqual(await self._status(extra, BODY_TIMEOUT / 2), 503)

        uplink = await self.connect_uplink()
        checkin = await self._open("POST", "/api/v1/checkin", "198.51.100.7")
        frame = await asyncio.wait_for(uplink.receive_json(), 5)
        await uplink.send_json(_res(frame["id"]))
        self.assertEqual(await self._status(checkin), 201)
        await uplink.close()

    def test_only_the_wake_path_uses_the_poll_budget(self) -> None:
        gate = _Gate(Config(tenants={"default": _sha(KEY1)}, queue_dir="/tmp"))
        self.assertIs(gate.budget_for("/api/v1/agent/wake"), gate.poll)
        self.assertIs(gate.budget_for("/api/v1/checkin"), gate.request)
        self.assertEqual(gate.request.per_ip, 256)
        self.assertEqual(gate.read.per_ip, 256)
        # Four times the ordinary share, but never more than a quarter of the
        # budget: 4000 polls allow 1000 per address, 512 pipes allow 128.
        self.assertEqual(gate.poll.per_ip, 1000)
        self.assertEqual(gate.pipe.per_ip, 128)

    def test_one_address_cannot_fill_the_pipe_budget(self) -> None:
        gate = _Gate(Config(tenants={"default": _sha(KEY1)}, queue_dir="/tmp", max_pipes=100,
                            max_per_ip=2))
        held = [gate.pipe.try_acquire("203.0.113.9") for _ in range(20)]
        self.assertEqual(sum(1 for slot in held if slot), 8)

    def test_no_address_may_hold_more_than_a_quarter_of_a_budget(self) -> None:
        gate = _Gate(Config(tenants={"default": _sha(KEY1)}, queue_dir="/tmp", max_requests=40,
                            max_pipes=8, max_polls=12, max_per_ip=256))
        self.assertEqual((gate.request.per_ip, gate.pipe.per_ip, gate.poll.per_ip), (10, 2, 3))
        self.assertIsNotNone(gate.pipe.try_acquire("198.51.100.4"))

    def test_one_address_cannot_fill_a_budget(self) -> None:
        # One client, however many sockets it opens, cannot be the reason another
        # agent is refused.
        gate = _Gate(Config(tenants={"default": _sha(KEY1)}, queue_dir="/tmp", max_requests=50,
                            max_per_ip=_SHARE))
        held = [gate.request.try_acquire("203.0.113.9") for _ in range(_SHARE + 5)]
        self.assertEqual(sum(1 for slot in held if slot), _SHARE)
        # The address at its share does not stop another one, and gets nothing
        # more back until it gives a slot away.
        other = gate.request.try_acquire("198.51.100.4")
        self.assertIsNotNone(other)
        self.assertIsNone(gate.request.try_acquire("203.0.113.9"))
        held[0]()
        again = gate.request.try_acquire("203.0.113.9")
        self.assertIsNotNone(again)
        for slot in held + [other, again]:
            if slot is not None:
                slot()
        self.assertEqual(gate.request.held(), 0)

    def test_a_v6_subnet_shares_one_share_of_the_budget(self) -> None:
        # A host is handed a whole /64, so another address inside it must not buy
        # another share. The relay counts the subnet, not the address.
        gate = _Gate(Config(tenants={"default": _sha(KEY1)}, queue_dir="/tmp", max_requests=50,
                            max_per_ip=_SHARE))
        held = [gate.request.try_acquire(f"2001:db8:1234:567a::{n}")
                for n in range(_SHARE + 2)]
        self.assertEqual(sum(1 for slot in held if slot), _SHARE)
        for slot in held:
            if slot is not None:
                slot()

    @unittest_run_loop
    async def test_pipes_draw_on_a_budget_of_their_own(self) -> None:
        # A live session holds its slot for as long as the session runs, which is
        # what the pipe budget is sized for. It must not be why a check-in is
        # refused — and a relay out of pipe slots says so before it pays for an
        # upgrade.
        gate = self.app[relay_uplink.GATE]
        uplink = await self.connect_uplink()

        sockets = []
        for n in range(_PIPE_SLOTS):
            sock = await self.client.ws_connect("/ws/agent/session/abc/",
                                                headers={"X-Forwarded-For": f"198.51.102.{n}"})
            opened = await asyncio.wait_for(uplink.receive_json(), 5)
            self.assertEqual(opened["t"], "ws_open")
            sockets.append(sock)
        self.assertEqual(gate.pipe.held(), _PIPE_SLOTS)
        self.assertEqual(gate.request.held(), 0)

        # The pipe budget is full, and it is the only one that is: a further
        # upgrade from another address is refused before it is paid for, and a
        # check-in goes through anyway.
        refused = await self._open_upgrade("203.0.113.7")
        self.assertEqual(await self._status(refused), 503)
        self.assertEqual(gate.pipe.held(), _PIPE_SLOTS)

        agent = asyncio.ensure_future(self.client.post("/api/v1/checkin", json={}))
        frame = await asyncio.wait_for(uplink.receive_json(), 5)
        await uplink.send_json(_res(frame["id"]))
        self.assertEqual((await agent).status, 201)
        for sock in sockets:
            await sock.close()
        for _ in range(50):
            if gate.pipe.held() == 0:
                break
            await asyncio.sleep(0.05)
        self.assertEqual(gate.pipe.held(), 0)
        await uplink.close()


# The classes above reuse RelayAppTest's fixtures; run only their own tests.
for _name in [n for n in dir(RelayAppTest) if n.startswith("test_")]:
    for _cls in (TrustProxyTest, BusyGateTest):
        if _name not in _cls.__dict__:
            setattr(_cls, _name, None)
