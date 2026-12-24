"""The browser's live docker socket: one docker session per host, shared.

``/ws/docker/<host_id>/`` reuses everything the shell sockets established — the
same origin and cookie rules (imported from ``ws``, not copied), the same
bus keys, the same agent attach path. What is specific to docker is decided
per frame: a read goes through on visibility alone, except logs, which need an
admin of the host on an unlocked socket, a mutation needs the
task-run permission and a socket its user has unlocked with a second factor,
and carries a fresh server signature, and an environment
reveal needs an admin with a TOTP confirmation that never leaves the server.
The agent verifies every privileged frame itself, so a forged or replayed one
fails at the far end even if this file had a bug.

Every browser looking at one host shares that host's session (dx.2c):
requests are re-tagged so replies find the browser that asked, streams belong
to whoever opened them, and once nobody is looking the session closes after a
grace period. Privileged frames are rate limited per user, and every one —
forwarded or refused — leaves a line in the audit trail.
"""

import asyncio
import collections
import json
import logging
import secrets
import time
import uuid

from asgiref.sync import sync_to_async

from apps.hosts.docker_views import docker_live_state
from apps.hosts.models import Host
from vigil import scoping

from . import bus
from .models import RemoteSession
from .tickets import make_ticket, sign_docker_op
from .ws import (
    Closed,
    SIGNIN_CHECK_SECONDS,
    _close_quietly,
    _cookie_from_scope,
    _decode_frame,
    _finish,
    _mark_open,
    _origin_allowed,
    _send_json,
    _touch,
    _user_from_cookie,
)

logger = logging.getLogger(__name__)

#: How long the agent gets to attach to the session this socket just woke it
#: for. The wake is queued, so an agent idle between polls still makes it.
AGENT_OPEN_SECONDS = 15.0

#: The agent's vocabulary (agent/vigil_agent/docker_live.py). Names are
#: duplicated here on purpose: the server refuses by name before anything
#: crosses the wire, so it must not import the agent's package.
READS = frozenset({"list", "inspect", "logs", "images", "volumes", "networks", "df"})
STREAMS = frozenset({"events", "stats"})
MUTATIONS = frozenset({
    "start", "stop", "restart", "update", "recreate", "pull", "remove",
    "remove_image", "remove_volume", "remove_network", "prune",
    "compose_up", "compose_down", "kill", "pause", "unpause",
})
FORWARDED_OPS = READS | STREAMS | MUTATIONS | {"cancel"}

#: Mutations that are high-risk actions (apps/tasks/registry.py). As a task one
#: is held for a minute before a host may collect it, which nothing here can
#: do, so they stay tasks. Pruning volumes is one too: see _is_held.
HELD_OPS = frozenset({"remove", "remove_volume"})

#: How long one second-factor code lets this socket make changes. A task asks
#: for a code each time; here one covers a spell of work on one host.
UNLOCK_SECONDS = 15 * 60

#: How long the session waits for another viewer after the last browser
#: leaves: long enough that a page reload does not re-wake the agent, short
#: enough that nobody watches an open channel on a host in the dark.
GRACE_SECONDS = 60.0

#: The same hard cap every remote-session kind carries.
MAX_SESSION_SECONDS = 8 * 60 * 60

#: Mutations one user may push through their docker sockets per window.
RATE_LIMIT_MUTATIONS = 20
RATE_LIMIT_WINDOW_SECONDS = 10.0

#: Requests one browser may have unanswered, streams it may have open, and
#: frames it may leave unread before it is let go: what one page needs is far
#: below each, and the host and this process are shared.
MAX_UNANSWERED = 64
MAX_STREAMS_EACH = 8
MAX_UNREAD = 1000
MAX_UNREAD_BYTES = 16 * 1024 * 1024

#: Audit args never carry these keys, whatever a client puts under them: the
#: trail records identity, never authority or secret values.
_SECRET_ARG_KEYS = frozenset({"totp", "auth", "env"})


class LiveRefused(Exception):
    """The host is not live; the reason goes into the socket's close message."""

    def __init__(self, reason: str):
        super().__init__(reason)
        self.reason = reason


class _ProcessState:
    """Hubs and mutation budgets, per process. With several workers each has
    its own set, which is acceptable for this phase: the hub is an efficiency
    and fairness device, not a security boundary (the agent checks every
    privileged frame on its own)."""

    def __init__(self):
        self.hubs: dict[str, _Hub] = {}
        self.lock = asyncio.Lock()
        self.rate: dict[str, collections.deque] = {}
        self.rate_lock = asyncio.Lock()


_STATE = _ProcessState()


def reset_for_tests() -> None:
    """Forget every hub and mutation budget. Tests call this between cases;
    any socket still connected belongs to a test that has finished."""
    for hub in _STATE.hubs.values():
        hub.dead = True
    _STATE.hubs.clear()
    _STATE.rate.clear()


async def docker_socket(scope, receive, send, host_id):
    message = await receive()
    if message["type"] != "websocket.connect":
        return
    try:
        user = await _authorize_browser_user(scope)
    except Closed as exc:
        await _close_quietly(send, exc.code)
        return
    browser = _Browser(send, user, _cookie_from_scope(scope))
    try:
        hub = await _attach(user, host_id, browser, _client_ip(scope))
    except Closed as exc:
        await _close_quietly(send, exc.code)
        return
    except LiveRefused as exc:
        await _close_with_reason(send, 4403, exc.reason)
        return

    code, tasks = 1000, []
    try:
        await send({"type": "websocket.accept"})
        tasks = [asyncio.create_task(_browser_reader(hub, browser, receive)),
                 asyncio.create_task(_browser_writer(browser, send)),
                 asyncio.create_task(_watch_access(hub, browser)),
                 # Its writer may be stuck in a send, so it cannot say this.
                 asyncio.create_task(browser.stuck.wait())]
        done, _pending = await asyncio.wait(tasks, return_when=asyncio.FIRST_COMPLETED)
        for task in done:
            if task.exception() is not None:
                logger.error("docker socket for session %s broke: %r",
                             hub.session.id, task.exception())
            else:
                result = task.result()
                code = result if type(result) is int else code
    finally:
        for task in tasks:
            task.cancel()
        await asyncio.gather(*tasks, return_exceptions=True)
        await hub.leave(browser)
    try:
        await asyncio.wait_for(_close_quietly(send, code), 5)
    except TimeoutError:
        logger.debug("a docker socket would not take its close")


async def _watch_access(hub, browser) -> int:
    """Ask again, as the shell sockets do, whether this browser is still signed
    in and may still see this host. Returns the code to close with once not."""
    while True:
        await asyncio.sleep(SIGNIN_CHECK_SECONDS)
        try:
            await sync_to_async(_access_now, thread_sensitive=True)(browser, hub.host)
        except Closed as exc:
            return exc.code


def _access_now(browser, host):
    """The user and the host as they are now, not as they were when the socket
    opened: a sign-out, a changed role and a moved host all count at once."""
    user = _user_from_cookie(browser.cookie)
    if user.pk != browser.user.pk:
        raise Closed(4401)
    host = Host.objects.filter(pk=host.pk).first()
    if host is None or not scoping.host_in_scope(user, host):
        raise Closed(4404)
    return user, host


async def _attach(user, host_id, browser, client_ip) -> "_Hub":
    """Join this host's hub, creating the session if nobody is looking yet.

    The live check runs on every attach: a host that has gone quiet must not
    keep a session (or a watcher) alive behind a hub that already exists."""
    host = await sync_to_async(_lookup_host, thread_sensitive=True)(user, host_id)
    key = str(host.id)
    for _ in range(3):
        async with _STATE.lock:
            hub = _STATE.hubs.get(key)
            if hub is None or hub.dead:
                session = await sync_to_async(_create_session_row, thread_sensitive=True)(
                    host, user, client_ip)
                hub = _Hub(host, session)
                _STATE.hubs[key] = hub
                hub.start()
            joined = hub.join(browser)
        if joined:
            return hub
        # A teardown won the race against this join; loop and sit on a fresh
        # session instead of a hub that is already being closed.
    raise Closed(4409)


async def _authorize_browser_user(scope):
    """Origin and cookie, exactly the shell socket's rules and codes."""
    from django.contrib.auth.models import AnonymousUser

    if not _origin_allowed(scope):
        raise Closed(4403)
    user = await sync_to_async(_user_from_cookie, thread_sensitive=True)(
        _cookie_from_scope(scope))
    if isinstance(user, AnonymousUser):
        raise Closed(4401)
    return user


def _client_ip(scope) -> str | None:
    client = scope.get("client") or ()
    return (client[0] or None) if client else None


def _lookup_host(user, host_id):
    """See the host and the host is live — or refuse.

    One sync call so the lookup and the scope check sit on one database
    connection; a half-checked refusal is a row nobody owns."""
    host = _lookup_visible(user, host_id)
    state = docker_live_state(host)
    if not state["live"]:
        raise LiveRefused(state["reason"])
    return host


def _lookup_visible(user, host_id):
    try:
        host = Host.objects.filter(pk=uuid.UUID(str(host_id))).first()
    except (ValueError, TypeError):
        raise Closed(4404)
    if host is None or not scoping.host_in_scope(user, host):
        raise Closed(4404)
    return host


def _create_session_row(host, user, client_ip, kind=RemoteSession.Kind.DOCKER):
    """Open a session for this host and wake its agent."""
    session = RemoteSession.objects.create(
        host=host, user=user, username=user.username,
        kind=kind, state=RemoteSession.State.PENDING,
        nonce=secrets.token_hex(16), client_ip=client_ip)
    bus.push_sync(bus.WAKE_KEY.format(host_id=host.id), make_ticket(session))
    return session


class _Browser:
    """One browser socket looking at a hub; its writer drains ``out``."""

    def __init__(self, send, user, cookie=""):
        self.send = send
        self.user = user
        self.cookie = cookie
        self.over_rate = False
        self.unlocked_until = 0.0   # time.monotonic(); see _process_unlock
        self.out: asyncio.Queue = asyncio.Queue()
        self.unread_bytes = 0
        self.stuck = asyncio.Event()

    def put(self, payload) -> None:
        """Queue a frame; one that has stopped reading is let go instead, and
        its page connects again."""
        if self.stuck.is_set():
            return
        text = None if payload is None else json.dumps(payload)
        size = len(text or "")
        if self.out.qsize() >= MAX_UNREAD or (
                self.unread_bytes and self.unread_bytes + size > MAX_UNREAD_BYTES):
            while not self.out.empty():
                self.out.get_nowait()
            self.stuck.set()
            return
        self.unread_bytes += size
        self.out.put_nowait(text)

    async def next(self) -> str | None:
        text = await self.out.get()
        self.unread_bytes -= len(text or "")
        return text


class _Hub:
    """One docker session and every browser currently watching that host."""

    def __init__(self, host, session):
        self.host = host
        self.session = session
        self.key = str(host.id)
        sid = str(session.id)
        self.a2b = bus.A2B_KEY.format(sid=sid)
        self.b2a = bus.B2A_KEY.format(sid=sid)
        self.browsers: set[_Browser] = set()
        # forwarded id -> (asking browser or None once it left, its original
        # id) / (user, op)
        self.pending: dict[int, tuple[_Browser | None, int]] = {}
        self.privileged: dict[int, tuple] = {}
        # forwarded ids whose answer will open a stream: each holds a place in
        # its browser's share from the moment it is asked for
        self.opening: set[int] = set()
        # agent stream id -> the browser that opened it
        self.streams: dict[str, _Browser] = {}
        self.preopen: list[dict] = []
        self.opened = asyncio.Event()
        self.dead = False
        self.fanout = None
        self.grace = None
        self.cap = None
        self.ending = None
        self.next_id = 0
        self.touched = 0.0

    def start(self) -> None:
        self.fanout = asyncio.create_task(self._fanout())
        self.cap = asyncio.get_running_loop().call_later(
            MAX_SESSION_SECONDS, lambda: self._later(self.teardown("time limit")))

    def _later(self, work) -> None:
        # The loop holds tasks only weakly; this one must live to the end.
        self.ending = asyncio.ensure_future(work)

    def join(self, browser) -> bool:
        if self.dead:
            return False
        self.browsers.add(browser)
        if self.grace is not None:
            self.grace.cancel()      # someone is watching again
            self.grace = None
        return True

    async def leave(self, browser) -> None:
        """Cancel the streams this browser owned; mark its unanswered requests
        as nobody's; if it was the last watcher, arm the grace."""
        if self.dead:
            return
        for stream in [s for s, owner in self.streams.items() if owner is browser]:
            self.streams.pop(stream, None)
            await bus.push(self.b2a, {"op": "cancel", "stream": stream})
        # The forwarded ids stay reserved: an answer already on its way must
        # be dropped on arrival, never handed to whoever reuses the number.
        for fwd in [f for f, (owner, _orig) in self.pending.items() if owner is browser]:
            _owner, requested = self.pending[fwd]
            self.pending[fwd] = (None, requested)
        self.browsers.discard(browser)
        if not self.browsers:
            self.grace = asyncio.get_running_loop().call_later(
                GRACE_SECONDS, lambda: self._later(self.grace_expired()))

    async def grace_expired(self) -> None:
        if self.dead or self.browsers:
            return
        await self.teardown("browser closed")

    async def teardown(self, reason: str) -> None:
        await self._close(reason, expire=False)

    async def no_agent(self) -> None:
        """The agent never came: say so, then let the session expire."""
        if self.dead:
            return
        for browser in self.browsers:
            browser.put({"op": "error", "error": "agent did not connect"})
        await self._close("the agent did not connect", expire=True)

    async def _close(self, reason: str, *, expire: bool) -> None:
        if self.dead:
            return
        self.dead = True
        for handle in (self.grace, self.cap):
            if handle is not None:
                handle.cancel()
        if _STATE.hubs.get(self.key) is self:
            _STATE.hubs.pop(self.key, None)
        # The row closes once, by whichever end gets here first (see _finish).
        await sync_to_async(_finish, thread_sensitive=True)(
            self.session,
            RemoteSession.State.EXPIRED if expire else RemoteSession.State.CLOSED,
            reason[:120])
        if not expire:
            await bus.push(self.b2a, {"t": "close", "reason": reason[:120]})
        for browser in self.browsers:
            browser.put(None)
        self.browsers.clear()
        current = asyncio.current_task()
        if self.fanout is not None and self.fanout is not current:
            self.fanout.cancel()

    async def forward(self, browser, frame, privileged=None) -> None:
        requested = frame["id"]
        fwd = self._assign(requested)
        out = dict(frame)
        out["id"] = fwd
        self.pending[fwd] = (browser, requested)
        if _opens_stream(frame):
            self.opening.add(fwd)
        if privileged is not None:
            self.privileged[fwd] = privileged
        if self.opened.is_set():
            await bus.push(self.b2a, out)
        else:
            self.preopen.append(out)

    def _assign(self, requested: int) -> int:
        """Each browser picks its own ids, so one id means nothing across a
        shared session. Free ids ride unchanged (the wire is byte-for-byte
        what a solo browser sent); a colliding one gets the next free id and
        the reply is turned back into the original on delivery."""
        if requested not in self.pending:
            return requested
        while True:
            self.next_id += 1
            if self.next_id not in self.pending:
                return self.next_id

    def busy(self, browser, frame) -> str | None:
        """Why this browser may not ask for more just now, if it may not."""
        asked = [fwd for fwd, (owner, _) in self.pending.items() if owner is browser]
        if len(asked) >= MAX_UNANSWERED:
            return "too many requests at once"
        held = (sum(owner is browser for owner in self.streams.values())
                + sum(fwd in self.opening for fwd in asked))
        if _opens_stream(frame) and held >= MAX_STREAMS_EACH:
            return f"at most {MAX_STREAMS_EACH} streams at once"
        return None

    async def admit_rate(self, user) -> bool:
        """Reserve one privileged slot for this user, across all their sockets."""
        async with _STATE.rate_lock:
            bucket = _STATE.rate.setdefault(str(user.pk), collections.deque())
            cutoff = time.monotonic() - RATE_LIMIT_WINDOW_SECONDS
            while bucket and bucket[0] <= cutoff:
                bucket.popleft()
            if len(bucket) >= RATE_LIMIT_MUTATIONS:
                return False
            bucket.append(time.monotonic())
            return True

    async def _fanout(self) -> None:
        try:
            await self._pump()
        except asyncio.CancelledError:
            raise
        except Exception:
            logger.exception("docker hub for session %s died", self.session.id)
            await self.teardown("server error")

    async def _pump(self) -> None:
        """The hub's one agent reader: open, close, replies, stream events."""
        loop = asyncio.get_running_loop()
        open_deadline = loop.time() + AGENT_OPEN_SECONDS
        while True:
            item = await bus.pop(self.a2b, 1.0)
            if self.dead:
                return
            # Beat's sweep closes OPEN rows whose heartbeat went stale
            # (apps/remote/tasks.py). The shell's watchdog writes last_seen;
            # for a docker session the hub is the one still attached.
            if self.opened.is_set() and loop.time() - self.touched >= SIGNIN_CHECK_SECONDS:
                self.touched = loop.time()
                await sync_to_async(_touch, thread_sensitive=True)(self.session)
            if item is None:
                if not self.opened.is_set() and loop.time() >= open_deadline:
                    await self.no_agent()
                    return
                continue
            t = item.get("t")
            if t == "open":
                await sync_to_async(_mark_open, thread_sensitive=True)(self.session)
                # Set first, then drain: a forward() that still saw the session
                # closed has already appended (check and append are one step,
                # with nothing to await between), and any that sees it open
                # pushes straight on. Frames may cross, none may vanish.
                self.opened.set()
                while self.preopen:
                    await bus.push(self.b2a, self.preopen.pop(0))
            elif t == "close":
                await self.teardown(
                    str(item.get("reason") or "the agent disconnected"))
                return
            else:
                await self._deliver(item)

    async def _deliver(self, item) -> None:
        """Route one agent frame: a reply to its browser (with its own id
        restored), or a stream event to the browser that opened that stream."""
        fwd = item.get("id")
        if isinstance(fwd, int) and not isinstance(fwd, bool):
            entry = self.pending.pop(fwd, None)
            self.opening.discard(fwd)
            if entry is None:
                logger.debug("session %s dropped a reply to %r", self.session.id, fwd)
                return
            browser, requested = entry
            payload = dict(item)
            payload["id"] = requested
            stream = payload.get("stream")
            opened = payload.get("ok") is True and isinstance(stream, str)
            ctx = self.privileged.pop(fwd, None)
            if ctx is not None:
                user, op = ctx
                detail = {"op": op, "ok": bool(payload.get("ok"))}
                if not payload.get("ok"):
                    detail["error"] = str(payload.get("error") or "")
                await sync_to_async(self._audit, thread_sensitive=True)(
                    "remote.docker_op_result", user, **detail)
            if browser is None:
                # The asking browser left while the agent worked: the answer
                # is nobody's, but a stream its request opened must not be
                # left running with no one to read it.
                if opened:
                    await bus.push(self.b2a, {"op": "cancel", "stream": stream})
                return
            if opened:
                self.streams[stream] = browser
            browser.put(payload)
            return
        stream = item.get("stream")
        if isinstance(stream, str):
            browser = self.streams.get(stream)
            if item.get("ok") is False:
                self.streams.pop(stream, None)  # the agent's last word on it
            if browser is not None:
                browser.put(item)
                return
        logger.debug("session %s dropped a frame nothing asked for", self.session.id)

    async def audit_op(self, user, op, args) -> None:
        await sync_to_async(self._audit, thread_sensitive=True)(
            "remote.docker_op", user, op=op, args=_safe_args(args))

    async def audit_refused(self, user, op, args, reason) -> None:
        await sync_to_async(self._audit, thread_sensitive=True)(
            "remote.docker_op_refused", user, op=op, args=_safe_args(args),
            reason=reason)

    def _audit(self, action, user, **detail) -> None:
        """Audits go through the remote app's one helper; imported lazily so
        importing this module never drags in the REST stack."""
        from .views import _audit

        _audit(user, action, self.host.hostname, session=str(self.session.id),
               **detail)


def _safe_args(args):
    """The args as they may be written down: identity, never authority."""
    if isinstance(args, dict):
        return {key: _safe_args(value) for key, value in args.items()
                if str(key).lower() not in _SECRET_ARG_KEYS}
    if isinstance(args, (list, tuple)):
        return [_safe_args(value) for value in args]
    return args


async def _browser_reader(hub, browser, receive):
    """Validate, permit, throttle and sign this browser's frames; a refusal
    never forwards, and nothing a browser sends carries its own authority."""
    while True:
        message = await receive()
        kind = message.get("type")
        if kind == "websocket.disconnect":
            return
        if kind != "websocket.receive":
            continue
        frame = _decode_frame(message.get("text"))
        frame_id = frame.get("id") if isinstance(frame, dict) else None
        if (not isinstance(frame, dict) or not isinstance(frame_id, int)
                or isinstance(frame_id, bool)):
            echoed = frame_id if isinstance(frame_id, (int, str)) else None
            await _send_json(browser.send, {"id": echoed, "ok": False,
                                            "error": "bad frame"})
            continue
        op = frame.get("op")
        if not isinstance(op, str) or (op not in FORWARDED_OPS and op != "unlock"):
            await _send_json(browser.send, {"id": frame_id, "ok": False,
                                            "error": "unknown op"})
            continue

        frame = dict(frame)
        # "t" is the bus's own control vocabulary (open/close): a browser frame
        # carrying one could close the agent's side, so it never rides along.
        frame.pop("t", None)
        if "args" in frame and not isinstance(frame["args"], dict):
            privileged = (op in MUTATIONS
                          or (op == "inspect" and frame.get("reveal_env")))
            if privileged:
                await _refuse(hub, browser, frame, frame_id, "bad frame")
            else:
                await _send_json(browser.send, {"id": frame_id, "ok": False,
                                                "error": "bad frame"})
            continue
        # The browser can never supply authority: a reveal is decided while its
        # TOTP is still in the frame, and neither that nor a forged auth goes on.
        frame.pop("auth", None)
        totp = str(frame.pop("totp", None) or "")
        if op == "unlock":
            await _process_unlock(hub, browser, frame, frame_id, totp)
            continue
        if op != "cancel" and (busy := hub.busy(browser, frame)):
            await _send_json(browser.send, {"id": frame_id, "ok": False, "error": busy})
            continue
        if op in MUTATIONS:
            await _process_mutation(hub, browser, frame, frame_id)
        elif op == "inspect" and frame.get("reveal_env"):
            await _process_reveal(hub, browser, frame, frame_id, totp)
        elif op == "logs":
            await _process_logs(hub, browser, frame, frame_id)
        elif op == "cancel":
            await _process_cancel(hub, browser, frame, frame_id)
        else:
            await hub.forward(browser, frame)


def _opens_stream(frame) -> bool:
    """A log that is followed is a stream too, whatever its op says."""
    return frame["op"] in STREAMS or (frame["op"] == "logs" and bool(frame.get("follow")))


def _audited_op(frame):
    """(op, args) as the audit records a privileged frame. A reveal is its own
    op with its signed shape, not an inspect with a flag."""
    if frame["op"] == "inspect" and frame.get("reveal_env"):
        return "reveal_env", {"kind": frame.get("kind") or "container",
                              "ref": frame.get("ref")}
    if frame["op"] == "logs":
        return "logs", {key: frame[key] for key in ("target", "container", "tail", "follow") if key in frame}
    return frame["op"], frame.get("args") or {}


async def _refuse(hub, browser, frame, frame_id, error) -> None:
    """Answer a privileged frame here instead of forwarding it; the refusal,
    like everything privileged, is written down."""
    op, args = _audited_op(frame)
    await hub.audit_refused(browser.user, op, args, error)
    await _send_json(browser.send, {"id": frame_id, "ok": False, "error": error})


async def _process_mutation(hub, browser, frame, frame_id) -> None:
    if not await _within_rate(hub, browser, frame, frame_id):
        return
    if not await sync_to_async(_may_mutate, thread_sensitive=True)(
            browser, hub.host):
        await _refuse(hub, browser, frame, frame_id, "forbidden")
        return
    args = frame.get("args") or {}
    if _is_held(frame["op"], args):
        await _refuse(hub, browser, frame, frame_id, "needs a task")
        return
    if time.monotonic() >= browser.unlocked_until:
        await _refuse(hub, browser, frame, frame_id, "locked")
        return
    frame["args"] = args
    # TODO(sec-pq): sig_pq arrives with the post-quantum batch
    #   (context ``vigil-docker-op-v1``); sign_docker_op is the one signer.
    frame["auth"] = await sync_to_async(sign_docker_op, thread_sensitive=True)(
        hub.session, frame["op"], args)
    await hub.audit_op(browser.user, frame["op"], args)
    await hub.forward(browser, frame, privileged=(browser.user, frame["op"]))


def _is_held(op, args) -> bool:
    return op in HELD_OPS or (op == "prune" and args.get("kind") == "volumes")


async def _process_unlock(hub, browser, frame, frame_id, totp) -> None:
    """Let this socket make changes for a while, for one second-factor code: a
    sign-in alone is not enough to run a task, so it is not enough here."""
    if not await _within_rate(hub, browser, frame, frame_id):
        return
    error = await sync_to_async(_unlock_refusal, thread_sensitive=True)(browser, hub.host, totp)
    if error is not None:
        await _refuse(hub, browser, frame, frame_id, error)
        return
    browser.unlocked_until = time.monotonic() + UNLOCK_SECONDS
    await hub.audit_op(browser.user, "unlock", {})
    await _send_json(browser.send, {"id": frame_id, "ok": True, "data": {"seconds": UNLOCK_SECONDS}})


def _unlock_refusal(browser, host, totp) -> str | None:
    from apps.accounts.totp import require_totp_confirmation

    if not _may_mutate(browser, host):
        return "forbidden"
    return require_totp_confirmation(browser.user, {"totp": totp})


async def _within_rate(hub, browser, frame, frame_id) -> bool:
    """Spend one slot, whether the frame will be allowed or not: every answer
    to a privileged frame writes to the audit trail."""
    if await hub.admit_rate(browser.user):
        browser.over_rate = False
        return True
    if browser.over_rate:  # the first one over the limit is already written down
        await _send_json(browser.send, {"id": frame_id, "ok": False, "error": "rate limited"})
    else:
        browser.over_rate = True
        await _refuse(hub, browser, frame, frame_id, "rate limited")
    return False


async def _process_reveal(hub, browser, frame, frame_id, totp) -> None:
    if not await _within_rate(hub, browser, frame, frame_id):
        return
    if not await sync_to_async(_may_reveal, thread_sensitive=True)(
            browser, hub.host, {"totp": totp}):
        await _refuse(hub, browser, frame, frame_id, "forbidden")
        return
    op, args = _audited_op(frame)
    frame["auth"] = await sync_to_async(sign_docker_op, thread_sensitive=True)(
        hub.session, op, args)
    await hub.audit_op(browser.user, op, args)
    await hub.forward(browser, frame, privileged=(browser.user, op))


async def _process_logs(hub, browser, frame, frame_id) -> None:
    """Logs hold whatever a container printed, so they ask for what the task
    path asks (apps/hosts/logtail.py): an admin of the host and a code."""
    if not await _within_rate(hub, browser, frame, frame_id):
        return
    error = await sync_to_async(_logs_refusal, thread_sensitive=True)(browser, hub.host)
    if error is not None:
        await _refuse(hub, browser, frame, frame_id, error)
        return
    op, args = _audited_op(frame)
    await hub.audit_op(browser.user, op, args)
    await hub.forward(browser, frame, privileged=(browser.user, op))


def _logs_refusal(browser, host) -> str | None:
    from apps.accounts.permissions import is_admin_of

    try:
        user, host = _access_now(browser, host)
    except Closed:
        return "forbidden"
    if not is_admin_of(user, host):
        return "forbidden"
    return None if time.monotonic() < browser.unlocked_until else "locked"


async def _process_cancel(hub, browser, frame, frame_id) -> None:
    stream = frame.get("stream")
    if not isinstance(stream, str) or hub.streams.get(stream) is not browser:
        # Cancelling is not a shared power: one browser cannot silence
        # another's stream.
        await _send_json(browser.send, {"id": frame_id, "ok": False,
                                        "error": "unknown stream"})
        return
    hub.streams.pop(stream, None)
    await hub.forward(browser, frame)


def _may_mutate(browser, host) -> bool:
    """Exactly the permission the task path demands for a mutation."""
    from apps.tasks.authz import _can_run

    try:
        user, host = _access_now(browser, host)
    except Closed:
        return False
    return _can_run(user, host)


def _may_reveal(browser, host, frame) -> bool:
    """Env values are for an admin (or owner) of the host's site, and cost a
    live TOTP confirmation."""
    from apps.accounts.models import Role
    from apps.accounts.permissions import OWNER, role_of
    from apps.accounts.totp import require_totp_confirmation

    try:
        user, host = _access_now(browser, host)
    except Closed:
        return False
    if role_of(user, scoping.scope_of(host)) not in (Role.ADMIN, OWNER):
        return False
    return require_totp_confirmation(user, frame) is None


async def _browser_writer(browser, send):
    """Everything addressed to this browser, in order; None ends the socket."""
    while True:
        text = await browser.next()
        if text is None:
            await _close_quietly(send, 1000)
            return
        await send({"type": "websocket.send", "text": text})


async def _close_with_reason(send, code: int, reason: str) -> None:
    """A close that fails means the peer is already gone (see _close_quietly)."""
    try:
        await send({"type": "websocket.close", "code": code, "reason": reason[:120]})
    except Exception:  # noqa: BLE001 — nothing left to negotiate with.
        logger.debug("socket already gone while closing %s (%s)", code, reason)
