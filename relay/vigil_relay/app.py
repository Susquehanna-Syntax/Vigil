"""Relay HTTP surface. The relay is dumb on purpose: it knows paths, a key hash and
a queue directory, nothing else — no database, no config file, no request logging."""

import asyncio
import base64
import hashlib
import hmac
import ipaddress
import json
import re
import time
import uuid

from aiohttp import web

from . import paths
from .config import Config
from .queue import DiskQueue
from .uplink import Uplink, UplinkDown

HOP_BY_HOP = frozenset((
    "connection", "keep-alive", "proxy-authenticate", "proxy-authorization", "te", "trailers",
    "transfer-encoding", "upgrade", "host", "content-length",
))
CLIENT_IP_HEADERS = frozenset(("x-forwarded-for", "forwarded", "x-real-ip"))
#: Headers some frameworks read to change the method, the URL or the host a
#: request is treated as. Nothing an agent sends needs them, and forwarding
#: them would let a caller of the relay try to reshape its request.
REWRITE_HEADERS = frozenset((
    "x-http-method-override", "x-method-override", "x-http-method", "x-original-url",
    "x-rewrite-url", "x-forwarded-host", "x-forwarded-proto", "x-forwarded-prefix",
    "x-forwarded-port", "x-forwarded-server",
))
#: Response headers that belong to the dashboard's own domain, never to the
#: relay's: a cookie set here would be handed to anyone who asks the relay.
RESPONSE_DROP = frozenset(("set-cookie", "set-cookie2"))

UPBEAT = 20.0
PONG_TIMEOUT = 60.0

#: The agent's wake long-poll: the server holds it up to 25 s waiting for a
#: session ticket, and every agent with remote sessions keeps one open.
WAKE_PATH = "/api/v1/agent/wake"
#: Polls and pipes are held per agent rather than per request, so one address
#: (a whole site behind NAT) may hold this many times RELAY_MAX_PER_IP of them.
NAT_FACTOR = 4


class _Budget:
    """Slots that are refused rather than waited for: waiting would park an
    agent's request on the relay long after the agent had given up on it. A plain
    counter rather than a semaphore: taking a slot is one test and one increment
    with no suspension point between them, so a request is never turned away
    while a slot still sits free.

    ``per_ip`` caps how many slots one address (one IPv6 /64) may hold at once;
    None means no cap."""

    def __init__(self, slots: int, per_ip: int | None = None) -> None:
        self.slots = slots
        self.per_ip = per_ip
        self._held = 0
        self._by_ip: dict[str, int] = {}

    def held(self) -> int:
        return self._held

    def try_acquire(self, ip: str) -> "_Slot | None":
        """Take a slot now for this address, or None if there is none to take."""
        if self._held >= self.slots:
            return None
        bucket = _bucket(ip) if self.per_ip is not None else None
        if bucket is not None and self._by_ip.get(bucket, 0) >= self.per_ip:
            return None
        self._held += 1
        if bucket is not None:
            self._by_ip[bucket] = self._by_ip.get(bucket, 0) + 1
        return _Slot(self, bucket)

    def _release(self, bucket: str | None) -> None:
        self._held -= 1
        if bucket is None:
            return
        left = self._by_ip.get(bucket, 0) - 1
        if left <= 0:
            self._by_ip.pop(bucket, None)
        else:
            self._by_ip[bucket] = left


class _Slot:
    """A held slot; calling it gives it back, once."""

    def __init__(self, budget: _Budget, bucket: str | None) -> None:
        self._budget = budget
        self._bucket = bucket
        self._done = False

    def __call__(self) -> None:
        if not self._done:
            self._done = True
            self._budget._release(self._bucket)


class _Gate:
    """The budgets agent traffic draws on. Health and the uplink take none.

    - ``read``: requests whose body is still arriving. Capped per address, so
      one client sending headers and never a body cannot hold them all.
    - ``request``: ordinary requests in flight to the dashboard, capped per
      address the same way.
    - ``poll``: wake long-polls, one per agent, held ~25 s.
    - ``pipe``: live session sockets, held for the session.

    The last two allow one address four times the share (a site behind one NAT
    address opens a poll per agent), and they are separate budgets, so filling
    them can never refuse a check-in. No address may hold more than a quarter of
    any budget."""

    def __init__(self, cfg: Config) -> None:
        self.read = _Budget(cfg.max_requests, _share(cfg.max_requests, cfg.max_per_ip))
        self.request = _Budget(cfg.max_requests, _share(cfg.max_requests, cfg.max_per_ip))
        self.poll = _Budget(cfg.max_polls, _share(cfg.max_polls, cfg.max_per_ip * NAT_FACTOR))
        self.pipe = _Budget(cfg.max_pipes, _share(cfg.max_pipes, cfg.max_per_ip * NAT_FACTOR))

    def budget_for(self, path: str) -> _Budget:
        return self.poll if path == WAKE_PATH else self.request


def _share(slots: int, wanted: int) -> int:
    """One address's share of a budget: what was asked for, but never more than
    a quarter of the budget, so no single address can fill it."""
    return max(1, min(wanted, slots // 4))


def _bucket(ip: str) -> str:
    """The bucket an address counts against. A v6 host is handed a whole subnet,
    so one /64 is one bucket; anything unparseable is bucketed by its own text
    rather than let through uncapped."""
    raw = (ip or "").strip()
    if not raw:
        return "?"
    try:
        addr = ipaddress.ip_address(raw)
    except ValueError:
        return raw[:64]
    if addr.version == 4:
        return str(addr)
    return str(ipaddress.IPv6Address(addr.packed[:8] + bytes(8)))


def _busy() -> web.Response:
    """A fresh response each time: one Response object cannot be sent twice."""
    return web.json_response({"error": "relay busy"}, status=503)


CFG = web.AppKey("cfg", Config)
UPLINKS = web.AppKey("uplinks", dict)
QUEUES = web.AppKey("queues", dict)
GATE = web.AppKey("gate", _Gate)
REPLAY_GATE = web.AppKey("replay_gate", object)


def make_app(cfg: Config) -> web.Application:
    app = web.Application(client_max_size=cfg.max_body, middlewares=[_gate_middleware])
    app[CFG] = cfg
    app[UPLINKS] = {slug: Uplink(slug) for slug in cfg.tenants}
    app[QUEUES] = {
        slug: DiskQueue(f"{cfg.queue_dir}/{slug}", cfg.queue_max_bytes, cfg.queue_max_items)
        for slug in cfg.tenants
    }
    app[GATE] = _Gate(cfg)
    app[REPLAY_GATE] = asyncio.Semaphore(1)

    app.router.add_get("/relay/uplink", _uplink_handler)
    app.router.add_get("/t/{slug}/relay/uplink", _uplink_handler)
    app.router.add_route("*", "/{tail:.*}", _agent_handler)
    return app


def tenant_for_key(cfg: Config, header: str | None) -> str | None:
    """The tenant whose stored hash matches the presented key. Every tenant is
    compared; none of the comparisons short-circuit on a mismatched prefix."""
    if not header or not header.startswith("Bearer "):
        return None
    digest = hashlib.sha256(header[len("Bearer "):].encode()).hexdigest()
    match = None
    for slug, want in cfg.tenants.items():
        if hmac.compare_digest(digest, want.lower()):
            match = slug
    return match


async def _agent_handler(request: web.Request) -> web.Response | web.WebSocketResponse:
    """Everything an agent sends. Unknown paths are 404 so the dashboard UI behind the
    link is never reachable through the relay."""
    cfg: Config = request.app[CFG]
    tenant, path = paths.split_tenant(request.path, cfg.tenants)
    if tenant is None:
        return web.json_response({"error": "not found"}, status=404)
    uplink: Uplink = request.app[UPLINKS][tenant]

    if request.method in ("GET", "HEAD") and path == "/api/v1/health/":
        # A probe has to be answerable when the relay is at its limits — that is
        # the whole reason it exists. It holds no slot and forwards nothing.
        return web.json_response({"status": "ok", "relay": True})

    if _is_upgrade(request) and paths.ws_allowed(path):
        return await _pipe(request, uplink, path)

    if not paths.allowed(request.method, path):
        return web.json_response({"error": "not found"}, status=404)

    ip = _client_ip(request)
    gate: _Gate = request.app[GATE]

    # The body is read before any forwarding slot is taken, under a deadline,
    # and only while this address is under its share of reads: a client that
    # sends headers and never a body costs its own share and the deadline, never
    # a slot another agent needs. 408 rather than 400 on a timeout because aiohttp
    # drops keep-alive once a body has stalled.
    reading = gate.read.try_acquire(ip)
    if reading is None:
        return _busy()
    try:
        async with asyncio.timeout(cfg.body_timeout):
            body = await request.read()
    except TimeoutError:
        return web.json_response({"error": "body did not arrive"}, status=408)
    except ConnectionResetError:
        return web.json_response({"error": "the client stopped sending"}, status=499)
    finally:
        reading()

    slot = gate.budget_for(path).try_acquire(ip)
    if slot is None:
        return _busy()
    try:
        return await _forward(request, uplink, cfg, tenant, path, body, ip)
    finally:
        slot()


async def _forward(request: web.Request, uplink: Uplink, cfg: Config, tenant: str,
                   path: str, body: bytes, ip: str) -> web.Response:
    """One agent request over the uplink, holding its caller's slot for the trip."""
    frame = {
        "t": "req",
        "method": request.method,
        "path": path,
        "query": request.query_string,
        "headers": _filtered_headers(request),
        "body": base64.b64encode(body).decode(),
        "ip": ip,
    }

    if uplink.connected:
        try:
            res = await uplink.request(frame, cfg.request_timeout)
        except TimeoutError:
            return web.json_response({"error": "Vigil did not answer in time"}, status=504)
        except UplinkDown:
            return _unreachable(request.app, tenant, frame, path)
        return _response_from(res)

    return _unreachable(request.app, tenant, frame, path)


async def _uplink_handler(request: web.Request) -> web.WebSocketResponse | web.Response:
    """The dashboard link's outbound WebSocket: one per tenant, newest wins.

    Frames from the link are dispatched to ``Uplink.handle``; malformed JSON is
    ignored rather than dropping the link. On exit every in-flight request fails and
    every agent pipe closes, so nothing waits for a link that has gone. The uplink
    is the operator's own link and holds no agent slot.
    """
    cfg: Config = request.app[CFG]
    keyed = tenant_for_key(cfg, request.headers.get("Authorization", ""))

    slug = request.match_info.get("slug") or ("default" if "default" in cfg.tenants else None)
    unscoped = request.match_info.get("slug") is None and slug is not None
    # The key always authenticates its own tenant; the unscoped URL may name the
    # tenant implicitly only when there is exactly one to choose from. A wrong or
    # missing key is refused before any WebSocket upgrade is attempted.
    if keyed is None or keyed != slug or (unscoped and len(cfg.tenants) > 1):
        return _bad_key(request)

    slug = keyed
    uplink = request.app[UPLINKS][slug]
    ws = web.WebSocketResponse(heartbeat=None,
                               max_msg_size=max(cfg.link_max_msg, cfg.max_body * 2))
    await ws.prepare(request)

    previous = uplink.ws
    if previous is not None and not previous.closed:
        await previous.close()
    uplink.ws = ws
    uplink.last_pong = time.monotonic()

    ping_task = asyncio.create_task(_ping_loop(uplink, ws))
    replay_task = asyncio.create_task(_replay(request.app, uplink))
    try:
        async for msg in ws:
            if msg.type != web.WSMsgType.TEXT:
                break
            try:
                frame = json.loads(msg.data)
            except ValueError:
                continue
            if isinstance(frame, dict):
                await uplink.handle(frame)
    finally:
        ping_task.cancel()
        replay_task.cancel()
        if uplink.ws is ws:
            uplink.ws = None
            uplink.fail_pending(UplinkDown(f"uplink for {slug} dropped"))
            for pipe in uplink.pipes.values():
                if not pipe.closed:
                    await pipe.close()
            uplink.pipes.clear()
    return ws


async def _pipe(request: web.Request, uplink: Uplink, path: str) -> web.WebSocketResponse:
    """Bridge one agent WebSocket to the uplink. Frames are tagged with a relay-side
    pipe id; the link's ``ws_data``/``ws_close`` finds the agent socket by it.

    A pipe lives as long as its session does, so it holds a slot of the pipe budget
    for that whole life — which is what that budget is sized for — and a full pipe
    budget says so before the socket is upgraded."""
    if not uplink.connected:
        return web.json_response({"error": "Vigil is unreachable from this relay"}, status=503)

    slot = request.app[GATE].pipe.try_acquire(_client_ip(request))
    if slot is None:
        return _busy()
    try:
        return await _bridge(request, uplink, path)
    finally:
        slot()


async def _bridge(request: web.Request, uplink: Uplink, path: str) -> web.WebSocketResponse:
    ws = web.WebSocketResponse(heartbeat=None, max_msg_size=request.app[CFG].max_body * 2)
    await ws.prepare(request)

    pid = uuid.uuid4().hex
    uplink.pipes[pid] = ws
    try:
        await uplink.send({
            "t": "ws_open",
            "id": pid,
            "path": path,
            "query": request.query_string,
            "headers": _filtered_headers(request),
            "ip": _client_ip(request),
        })
    except UplinkDown:
        uplink.pipes.pop(pid, None)
        await ws.close()
        return ws

    try:
        async for msg in ws:
            if msg.type == web.WSMsgType.TEXT:
                await uplink.send({"t": "ws_data", "id": pid, "data": msg.data, "bin": False})
            elif msg.type == web.WSMsgType.BINARY:
                await uplink.send({
                    "t": "ws_data", "id": pid,
                    "data": base64.b64encode(msg.data).decode(), "bin": True,
                })
            else:
                break
    finally:
        uplink.pipes.pop(pid, None)
        if uplink.connected:
            try:
                await uplink.send({"t": "ws_close", "id": pid})
            except UplinkDown:
                pass
    return ws


async def _ping_loop(uplink: Uplink, ws: web.WebSocketResponse) -> None:
    try:
        while not ws.closed:
            await asyncio.sleep(UPBEAT)
            if time.monotonic() - uplink.last_pong > PONG_TIMEOUT:
                await ws.close()
                return
            await ws.send_json({"t": "ping"})
    except (asyncio.CancelledError, ConnectionResetError):
        return


async def _replay(app: web.Application, uplink: Uplink) -> None:
    """Drain this tenant's offline buffer, oldest first, once the uplink is up.
    Only one tenant replays at a time; anything after the first failure stays queued."""
    cfg: Config = app[CFG]
    queue = app[QUEUES][uplink.slug]
    async with app[REPLAY_GATE]:
        while True:
            queued = queue.items()
            if not queued:
                return
            path = queued[0]
            try:
                frame = queue.load(path)
            except (OSError, ValueError):
                queue.drop(path)
                continue
            try:
                # The queue holds the frame exactly as an older relay would have
                # written it, so the replay marker is added here and not on put:
                # a buffered check-in must tell the dashboard it is not live.
                await uplink.request({**frame, "replayed": True}, cfg.request_timeout)
            except (UplinkDown, asyncio.TimeoutError):
                return
            queue.drop(path)


_AGENT_TOKEN = re.compile(r"Bearer [A-Za-z0-9_-]{16,128}")
_AGENT_ID = re.compile(r"[0-9a-f]{64}")
_AGENT_SIGNATURE = re.compile(r'v1( [a-z]+="[A-Za-z0-9+/=]{1,100}"){4}')


def _names_an_agent(headers: dict) -> bool:
    """A check-in worth queueing carries a well-formed agent token, or an agent
    id with a signature. The relay cannot check either is a real one; the
    dashboard does that on replay."""
    sent = {name.lower(): value for name, value in headers.items()}
    if "authorization" in sent:
        return bool(_AGENT_TOKEN.fullmatch(sent["authorization"]))
    return bool(_AGENT_ID.fullmatch(sent.get("vigil-agent-id", ""))
                and _AGENT_SIGNATURE.fullmatch(sent.get("vigil-agent-signature", "")))


def _unreachable(app: web.Application, tenant: str, frame: dict, path: str) -> web.Response:
    """An agent's checkin is the one request worth buffering: it carries no answer the
    agent needs right now, and replaying it is what makes an offline host show up."""
    buffered = (frame["method"] == "POST" and path == "/api/v1/checkin"
                and _names_an_agent(frame["headers"]))
    # Each sender gets a share of the queue, so one address cannot push every
    # other agent's check-ins out of it.
    if buffered and app[QUEUES][tenant].put(frame, owner=frame.get("ip", "")):
        return web.json_response({"status": "queued", "tasks": []})
    return web.json_response({"error": "Vigil is unreachable from this relay"}, status=503)


def _response_from(res: dict) -> web.Response:
    raw = res.get("body") or ""
    try:
        body = base64.b64decode(raw) if isinstance(raw, str) else bytes(raw)
    except (ValueError, TypeError):
        body = b""
    headers = {}
    for name, value in (res.get("headers") or {}).items():
        if name.lower() in HOP_BY_HOP or name.lower() in RESPONSE_DROP:
            continue
        headers[name] = str(value)
    return web.Response(status=int(res.get("status", 502)), body=body, headers=headers)


def _filtered_headers(request: web.Request) -> dict[str, str]:
    """Headers to forward. ``X-Vigil-*`` is the dashboard's own attestation space — a
    relay must not be able to inject it — and client-IP headers are replaced by ``ip``."""
    out = {}
    for name, value in request.headers.items():
        low = name.lower()
        if (low in HOP_BY_HOP or low.startswith("x-vigil-") or low in CLIENT_IP_HEADERS
                or low in REWRITE_HEADERS):
            continue
        out[name] = value
    return out


def _client_ip(request: web.Request) -> str:
    """The address to count against. A forwarded header is read only with
    ``trust_proxy`` on, and then only the entry the operator's proxy appended —
    never one the client wrote itself."""
    cfg: Config = request.app[CFG]
    if cfg.trust_proxy:
        # The rightmost entry is the one the proxy in front of us appended; every
        # entry left of it came from the client and proves nothing.
        joined = ",".join(request.headers.getall("X-Forwarded-For", []))
        parts = [p.strip() for p in joined.split(",") if p.strip()]
        if parts:
            try:
                return str(ipaddress.ip_address(parts[-1]))
            except ValueError:
                pass
    return request.remote or ""


def _is_upgrade(request: web.Request) -> bool:
    if not request.headers.get("Upgrade", "").lower().startswith("websocket"):
        return False
    return "upgrade" in request.headers.get("Connection", "").lower()


def _bad_key(request: web.Request) -> web.Response:
    """401 ahead of the upgrade. A real upgrade probe gets a bare 401 (the client's
    handshake error carries the status); anything else sees the JSON error."""
    if _is_upgrade(request):
        return web.Response(status=401)
    return web.json_response({"error": "bad relay key"}, status=401)


@web.middleware
async def _gate_middleware(request: web.Request, handler) -> web.Response:
    # Nothing is taken here any more. An agent request takes its slot only once
    # the body has been read, health answers with no slot at all, and the uplink
    # is the operator's own link and holds none. The hook stays as the one place
    # that says so: a route added later is not implicitly gated by anything else.
    return await handler(request)
