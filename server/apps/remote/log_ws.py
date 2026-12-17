"""The browser's live log tail: one browser, one host, one log.

``/ws/logtail/<host_id>/`` follows the live Docker socket's rules — the same
origin and cookie checks, the same agent attach path, the same look again at
who is asking once a minute, the same end for a browser that stops reading —
and adds its own: following a log takes ``logs:tail`` at the host's own site,
since it shows more than the ship rules an admin chose let through.

The page's first frame says what to follow. Whatever ends the tail, the page is
told with one ``{"done": <code>}`` frame and puts it into words. Lines are
redacted exactly as stored ones are, and nothing is stored.
"""
import asyncio
import logging
import re
from datetime import timedelta

from asgiref.sync import sync_to_async
from django.db import transaction
from django.utils import timezone

from apps.accounts.permissions import can
from apps.hosts.models import Host
from vigil import scoping

from . import bus
from .docker_ws import (
    _access_now,
    _authorize_browser_user,
    _Browser,
    _browser_writer,
    _client_ip,
    _create_session_row,
    _lookup_visible,
)
from .models import RemoteSession
from .ws import (
    Closed,
    SIGNIN_CHECK_SECONDS,
    _close_quietly,
    _cookie_from_scope,
    _decode_frame,
    _finish,
    _mark_open,
    _send_json,
    _touch,
)

logger = logging.getLogger(__name__)

FEATURE = "log_tail"
MAX_PER_HOST = 5
MAX_PER_USER = 20
#: How long the page gets to say what it wants, and the agent to attach.
START_SECONDS = 15.0
AGENT_OPEN_SECONDS = 15.0
#: How long the last frames get to reach a page that is being let go.
FLUSH_SECONDS = 5.0
#: Every agent ends a tail after half an hour; one that does not is cut off.
MAX_SECONDS = 31 * 60

SOURCES = ("journald", "syslog", "eventlog", "container")
MAX_FILTER = 200
#: No agent sends more lines than this in one frame.
MAX_FRAME_LINES = 100
_CODE = re.compile(r"[a-z_]{1,40}")


class Done(Exception):
    """The tail is over; the code says why."""

    def __init__(self, code: str):
        super().__init__(code)
        self.code = code


async def logtail_socket(scope, receive, send, host_id):
    message = await receive()
    if message["type"] != "websocket.connect":
        return
    try:
        user = await _authorize_browser_user(scope)
        host = await sync_to_async(_lookup_visible, thread_sensitive=True)(user, host_id)
    except Closed as exc:
        await _close_quietly(send, exc.code)
        return
    await send({"type": "websocket.accept"})

    browser = _Browser(send, user, _cookie_from_scope(scope))
    session = None
    try:
        # Asked before the page is heard, so a host that cannot be tailed says
        # so at once, and again after it: the two can be seconds apart.
        await sync_to_async(_allowed, thread_sensitive=True)(user, host)
        wanted = await _wanted(receive)
        session = await sync_to_async(_open, thread_sensitive=True)(
            browser, host, wanted, _client_ip(scope))
        await _follow(browser, host, session, wanted, receive, send)
    except Done as done:
        if session is not None:
            await _end_session(session, done.code)
        if done.code != "left":
            await _say_goodbye(browser, send, done.code)
    except Exception:
        if session is not None:
            await _end_session(session, "server_error")
        raise


async def _wanted(receive) -> dict:
    """The page's start frame, rebuilt: nothing else it holds goes any further."""
    try:
        message = await asyncio.wait_for(receive(), START_SECONDS)
    except TimeoutError:
        raise Done("bad_request")
    if message.get("type") != "websocket.receive":
        raise Done("left")
    frame = _decode_frame(message.get("text")) or {}
    severity = frame.get("min_severity")
    stream, grep = frame.get("stream", ""), frame.get("grep", "")
    if (frame.get("op") != "start" or frame.get("source") not in SOURCES
            or not all(isinstance(v, str) and len(v) <= MAX_FILTER for v in (stream, grep))
            or not (severity is None or (type(severity) is int and 0 <= severity <= 7))):
        raise Done("bad_request")
    return {"op": "start", "source": frame["source"], "stream": stream,
            "min_severity": severity, "grep": grep}


def _allowed(user, host) -> None:
    if not can(user, scoping.scope_of(host), "logs", "tail"):
        raise Done("forbidden")
    if host.status != Host.Status.ONLINE:
        raise Done("offline")
    if FEATURE not in (host.agent_features or []):
        raise Done("agent_unsupported")


def _access(browser, host):
    """Who is asking and what they may see, as of now."""
    try:
        user, host = _access_now(browser, host)
    except Closed as exc:
        raise Done("signed_out" if exc.code == 4401 else "forbidden")
    _allowed(user, host)
    return user, host


def _open(browser, host, wanted, client_ip):
    """Take a place and wake the agent, or say why not. The rows are the count,
    so it holds across every worker; the agent keeps its own as well."""
    from .views import _audit

    user, host = _access(browser, host)
    with transaction.atomic():
        # One at a time per host, so two pages cannot both take the last place.
        Host.objects.select_for_update().only("pk").get(pk=host.pk)
        tails = RemoteSession.objects.filter(
            kind=RemoteSession.Kind.LOGTAIL,
            state__in=(RemoteSession.State.PENDING, RemoteSession.State.OPEN),
            created_at__gt=timezone.now() - timedelta(seconds=2 * MAX_SECONDS))
        if tails.filter(host=host).count() >= MAX_PER_HOST:
            raise Done("host_busy")
        if tails.filter(user=user).count() >= MAX_PER_USER:
            raise Done("user_busy")
        session = _create_session_row(host, user, client_ip, RemoteSession.Kind.LOGTAIL)
    _audit(user, "remote.log_tail", host.hostname, session=str(session.id),
           source=wanted["source"], stream=wanted["stream"])
    return session


async def _follow(browser, host, session, wanted, receive, send) -> None:
    """Run the tail until something ends it. Always raises ``Done``."""
    tasks = [asyncio.create_task(work) for work in (
        _from_agent(browser, session, wanted),
        _until_left(receive),
        _watch(browser, host, session),
        _browser_writer(browser, send),
        browser.stuck.wait())]
    try:
        done, _ = await asyncio.wait(tasks, timeout=MAX_SECONDS,
                                     return_when=asyncio.FIRST_COMPLETED)
        for task in done:
            task.result()
        raise Done("too_slow" if browser.stuck.is_set() else "time_limit")
    finally:
        for task in tasks:
            task.cancel()
        await asyncio.gather(*tasks, return_exceptions=True)


async def _until_left(receive) -> None:
    while (await receive()).get("type") != "websocket.disconnect":
        pass
    raise Done("left")


async def _watch(browser, host, session) -> None:
    while True:
        await asyncio.sleep(SIGNIN_CHECK_SECONDS)
        await sync_to_async(_access, thread_sensitive=True)(browser, host)
        await sync_to_async(_touch, thread_sensitive=True)(session)


async def _from_agent(browser, session, wanted) -> None:
    sid = str(session.id)
    loop = asyncio.get_running_loop()
    deadline, opened = loop.time() + AGENT_OPEN_SECONDS, False
    while True:
        item = await bus.pop(bus.A2B_KEY.format(sid=sid), 1.0)
        if item is None:
            if not opened and loop.time() >= deadline:
                raise Done("no_agent")
            continue
        if item.get("t") == "open":
            opened = True
            await sync_to_async(_mark_open, thread_sensitive=True)(session)
            await bus.push(bus.B2A_KEY.format(sid=sid), wanted)
        elif item.get("t") == "close":
            raise Done("agent_left")
        elif item.get("ok") is True:
            browser.put({"ok": True})
        elif item.get("ok") is False:
            raise Done(_code(item.get("error")))
        elif "done" in item:
            raise Done(_code(item["done"]))
        elif type(item.get("dropped")) is int:
            browser.put({"dropped": item["dropped"]})
        elif isinstance(item.get("lines"), list):
            # Redacting a screenful of long lines takes a while; not on the
            # loop every other socket shares.
            lines = await asyncio.to_thread(
                _clean, item["lines"][:MAX_FRAME_LINES], wanted["grep"])
            if lines:
                browser.put({"lines": lines})


def _code(value) -> str:
    return value if isinstance(value, str) and _CODE.fullmatch(value) else "agent_error"


def _clean(lines, grep="") -> list[dict]:
    """The lines as the store would keep them: cut, redacted, and only the
    parts the page shows.

    The agent matched *grep* against the line as it was written. It is matched
    again here, redacted, so a filter cannot be used to guess what was hidden."""
    from apps.logs.models import LogEntry, clean_text

    out = []
    for line in lines:
        if not isinstance(line, dict) or line.get("source") not in SOURCES:
            continue
        text = {key: value if isinstance(value := line.get(key), str) else ""
                for key in ("stream", "ts", "message")}
        entry = LogEntry(message=text["message"])
        entry.normalize_message()
        if grep.lower() not in entry.message.lower():
            continue
        out.append({"source": line["source"], "stream": clean_text(text["stream"])[:200],
                    "severity": LogEntry.normalize_severity(line.get("severity")),
                    "ts": clean_text(text["ts"])[:40] or None, "message": entry.message})
    return out


async def _end_session(session, code) -> None:
    state = RemoteSession.State.EXPIRED if code == "no_agent" else RemoteSession.State.CLOSED
    await sync_to_async(_finish, thread_sensitive=True)(session, state, code)
    await bus.push(bus.B2A_KEY.format(sid=str(session.id)), {"t": "close", "reason": code})


async def _say_goodbye(browser, send, code) -> None:
    """What is still queued, then why it ended, then the close. A page that
    would not read its lines will not read this either: it gets a moment."""
    async def last_words():
        while not browser.out.empty():
            await send({"type": "websocket.send", "text": await browser.next()})
        await _send_json(send, {"done": code})
        await _close_quietly(send, 1000)

    try:
        await asyncio.wait_for(last_words(), FLUSH_SECONDS)
    except Exception as exc:  # noqa: BLE001 - the page is already gone
        logger.debug("a log tail's page was gone before its last words: %r", exc)
