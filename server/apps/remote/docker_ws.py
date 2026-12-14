"""The browser's live docker socket: one browser, one host, one docker session.

``/ws/docker/<host_id>/`` reuses everything the shell sockets established — the
same origin and cookie rules (imported from ``ws``, not copied), the same
bus keys, the same agent attach path. What is specific to docker is decided
per frame: a read goes through on visibility alone, a mutation needs the
task-run permission and carries a fresh server signature, and an environment
reveal needs an admin with a TOTP confirmation that never leaves the server.
The agent verifies every privileged frame itself, so a forged or replayed one
fails at the far end even if this file had a bug.

Multi-browser sharing, grace close, rate limits and per-op audits are dx.2c.
"""

import asyncio
import logging
import secrets
import uuid

from asgiref.sync import sync_to_async

from apps.hosts.docker_views import docker_live_state
from apps.hosts.models import Host
from vigil import scoping

from . import bus
from .models import RemoteSession
from .tickets import make_ticket, sign_docker_op
from .ws import (Closed, _close_quietly, _cookie_from_scope, _decode_frame,
                 _finish, _mark_open, _origin_allowed, _send_json,
                 _user_from_cookie)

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


class LiveRefused(Exception):
    """The host is not live; the reason goes into the socket's close message."""

    def __init__(self, reason: str):
        super().__init__(reason)
        self.reason = reason


async def docker_socket(scope, receive, send, host_id):
    message = await receive()
    if message["type"] != "websocket.connect":
        return
    try:
        user = await _authorize_browser_user(scope)
        host, session = await sync_to_async(_start_session, thread_sensitive=True)(
            user, host_id, _client_ip(scope))
    except Closed as exc:
        await _close_quietly(send, exc.code)
        return
    except LiveRefused as exc:
        await _close_with_reason(send, 4403, exc.reason)
        return

    await send({"type": "websocket.accept"})
    a2b = bus.A2B_KEY.format(sid=str(session.id))
    b2a = bus.B2A_KEY.format(sid=str(session.id))

    early, reason = await _wait_for_agent(a2b, session)
    if early is None:
        await _send_json(send, {"op": "error", "error": "agent did not connect"})
        await sync_to_async(_finish, thread_sensitive=True)(
            session, RemoteSession.State.EXPIRED, "the agent did not connect")
        await _close_quietly(send, 1000)
        return

    reason = "closed"
    try:
        reason = await _relay(receive, send, session, user, host, a2b, b2a, early)
    except Exception:  # noqa: BLE001 — a dying socket must still close its row.
        logger.exception("docker socket for session %s died", session.id)
        reason = "server error"
    finally:
        # The agent stops its streams on this frame; the row closes once, by
        # whichever of the two ends gets here first.
        await bus.push(b2a, {"t": "close", "reason": reason})
        await sync_to_async(_finish, thread_sensitive=True)(
            session, RemoteSession.State.CLOSED, reason)
    await _close_quietly(send, 1000)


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


def _start_session(user, host_id, client_ip):
    """See the host, the host is live, wake an agent for it — or refuse.

    One sync call so the lookup, the scope check and the row sit on one
    database connection; a half-checked refusal is a row nobody owns."""
    try:
        host = Host.objects.filter(pk=uuid.UUID(str(host_id))).first()
    except (ValueError, TypeError):
        raise Closed(4404)
    if host is None or not scoping.host_in_scope(user, host):
        raise Closed(4404)
    state = docker_live_state(host)
    if not state["live"]:
        raise LiveRefused(state["reason"])

    session = RemoteSession.objects.create(
        host=host, user=user, username=user.username,
        kind=RemoteSession.Kind.DOCKER, state=RemoteSession.State.PENDING,
        nonce=secrets.token_hex(16), client_ip=client_ip)
    bus.push_sync(bus.WAKE_KEY.format(host_id=host.id), make_ticket(session))
    return host, session


async def _wait_for_agent(a2b, session):
    """Until the agent attaches: (frame-after-open, None) or (None, failure).

    Anything the agent pushed before we noticed it opened (it cannot answer a
    request yet, but be defensive cheaply) comes back for the relay to pass on."""
    loop = asyncio.get_running_loop()
    deadline = loop.time() + AGENT_OPEN_SECONDS
    early: list[dict] = []
    while True:
        remaining = deadline - loop.time()
        if remaining <= 0:
            return None, "the agent did not connect"
        item = await bus.pop(a2b, min(0.25, remaining))
        if item is None:
            continue
        t = item.get("t")
        if t == "open":
            await sync_to_async(_mark_open, thread_sensitive=True)(session)
            return early, None
        if t == "close":
            return None, str(item.get("reason") or "the agent disconnected")
        if t is None:
            early.append(item)


async def _relay(receive, send, session, user, host, a2b, b2a, early):
    """Pump both directions until one side says enough; that side's reason."""
    tasks = [
        asyncio.create_task(_browser_reader(receive, send, session, user, host, b2a)),
        asyncio.create_task(_agent_writer(send, a2b, early)),
    ]
    try:
        done, _pending = await asyncio.wait(tasks, return_when=asyncio.FIRST_COMPLETED)
        for task in done:
            reason = task.result()
            if isinstance(reason, str):
                return reason
        return "closed"
    finally:
        for other in tasks:
            other.cancel()
        await asyncio.gather(*tasks, return_exceptions=True)


async def _browser_reader(receive, send, session, user, host, b2a):
    """Validate, permit and sign each browser frame; refusals never forward."""
    while True:
        message = await receive()
        kind = message.get("type")
        if kind == "websocket.disconnect":
            return "browser closed"
        if kind != "websocket.receive":
            continue
        frame = _decode_frame(message.get("text"))
        frame_id = frame.get("id") if isinstance(frame, dict) else None
        if (not isinstance(frame, dict) or not isinstance(frame_id, int)
                or isinstance(frame_id, bool)):
            echoed = frame_id if isinstance(frame_id, (int, str)) else None
            await _send_json(send, {"id": echoed, "ok": False, "error": "bad frame"})
            continue
        op = frame.get("op")
        if not isinstance(op, str) or op not in FORWARDED_OPS:
            await _send_json(send, {"id": frame_id, "ok": False, "error": "unknown op"})
            continue

        frame = dict(frame)
        # "t" is the bus's own control vocabulary (open/close): a browser frame
        # carrying one could close the agent's side, so it never rides along.
        frame.pop("t", None)
        if "args" in frame and not isinstance(frame["args"], dict):
            await _send_json(send, {"id": frame_id, "ok": False, "error": "bad frame"})
            continue
        # The browser can never supply authority: a reveal is decided while its
        # TOTP is still in the frame, and neither that nor a forged auth goes on.
        frame.pop("auth", None)
        totp = frame.pop("totp", None)
        if op in MUTATIONS:
            if not await sync_to_async(_may_mutate, thread_sensitive=True)(user, host):
                await _send_json(send, {"id": frame_id, "ok": False, "error": "forbidden"})
                continue
            # TODO(sec-pq): sig_pq arrives with the post-quantum batch
            #   (context ``vigil-docker-op-v1``); sign_docker_op is the one signer.
            args = frame.get("args") or {}
            frame["args"] = args
            frame["auth"] = await sync_to_async(sign_docker_op, thread_sensitive=True)(
                session, op, args)
        elif op == "inspect" and frame.get("reveal_env"):
            if not await sync_to_async(_may_reveal, thread_sensitive=True)(
                    user, host, {"totp": totp} if totp is not None else {}):
                await _send_json(send, {"id": frame_id, "ok": False, "error": "forbidden"})
                continue
            kind = frame.get("kind") or "container"
            ref = frame.get("ref")
            frame["auth"] = await sync_to_async(sign_docker_op, thread_sensitive=True)(
                session, "reveal_env", {"kind": kind, "ref": ref})
        await bus.push(b2a, frame)


def _may_mutate(user, host) -> bool:
    """Exactly the permission the task path demands for a mutation."""
    from apps.tasks.authz import _can_run

    return _can_run(user, host)


def _may_reveal(user, host, frame) -> bool:
    """Env values are for an admin (or owner) of the host's site, and cost a
    live TOTP confirmation."""
    from apps.accounts.models import Role
    from apps.accounts.permissions import OWNER, role_of
    from apps.accounts.totp import require_totp_confirmation

    if role_of(user, scoping.scope_of(host)) not in (Role.ADMIN, OWNER):
        return False
    return require_totp_confirmation(user, frame) is None


async def _agent_writer(send, a2b, early):
    """Replies and stream events, unchanged; the bus's close frame ends it."""
    for item in early:
        await _send_json(send, item)
    while True:
        item = await bus.pop(a2b, 1.0)
        if item is None:
            continue
        t = item.get("t")
        if t == "close":
            return str(item.get("reason") or "the agent disconnected")[:120]
        if t is None:
            await _send_json(send, item)


async def _close_with_reason(send, code: int, reason: str) -> None:
    """A close that fails means the peer is already gone (see _close_quietly)."""
    try:
        await send({"type": "websocket.close", "code": code, "reason": reason[:120]})
    except Exception:  # noqa: BLE001 — nothing left to negotiate with.
        logger.debug("socket already gone while closing %s (%s)", code, reason)
