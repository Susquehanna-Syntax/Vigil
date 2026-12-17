"""The browser's live log tail socket (logs.3).

One browser, one host, one log: ``logs:tail`` at the host's own site, the
host's own word that it can tail, redaction on the way through, and nothing
kept. The page always hears why a tail ended.
"""
import asyncio
from unittest.mock import patch

from asgiref.sync import sync_to_async
from django.conf import settings
from django.contrib.auth import get_user_model
from django.test import TransactionTestCase, override_settings

from apps.accounts.models import Role, UserProfile
from apps.hosts.models import Host
from apps.logs.models import LogEntry
from vigil.testsupport import requires_business

from .. import bus, docker_ws, log_ws, ws
from ..models import RemoteSession
from .asgi_harness import connect

TOKEN = "h" * 64
START = {"op": "start", "source": "journald"}


def _user(name, role):
    user = get_user_model().objects.create_user(username=name, password="pw")
    UserProfile.objects.create(user=user, role=role)
    return user


def _line(message="Accepted publickey", **over):
    return {"source": "journald", "stream": "sshd.service", "severity": 6,
            "ts": "2026-12-16T12:00:00+00:00", "message": message, "fields": {"a": 1}, **over}


_db = sync_to_async


@override_settings(VIGIL_SESSION_BUS="memory")
class _TailCase(TransactionTestCase):
    def setUp(self):
        bus.reset()
        from django.apps import apps
        if apps.is_installed("apps_business.sites"):   # flushed by the case before
            apps.get_model("business_sites", "Site").objects.get_or_create(
                is_global=True, defaults={"name": "Global", "slug": "global"})
        self.user = _user("val", Role.OPERATOR)
        self.host = self.make_host("tail1", TOKEN)

    def make_host(self, name, token, **over):
        return Host.objects.create(**{
            "hostname": name, "agent_token": token, "status": Host.Status.ONLINE,
            "mode": Host.Mode.MONITOR, "agent_features": ["log_tail"], **over})

    def cookie(self, user) -> str:
        client = self.client_class()
        client.force_login(user)
        return f"{settings.SESSION_COOKIE_NAME}={client.cookies[settings.SESSION_COOKIE_NAME].value}"

    async def browser(self, user=None, host=None, start=START, **over):
        over.setdefault("cookie", await _db(self.cookie)(user or self.user))
        conn = await connect(ws.websocket_app, f"/ws/logtail/{(host or self.host).pk}/", **over)
        if start is not None:
            await conn.send_json(start)
        return conn

    async def session(self):
        for _ in range(100):
            row = await _db(RemoteSession.objects.filter(kind="logtail").first)()
            if row is not None:
                return row
            await asyncio.sleep(0.02)
        self.fail("no session was opened")

    async def tail(self, **start):
        """A running tail: the page, its agent and the row that joins them."""
        page = await self.browser(start={**START, **start})
        row = await self.session()
        agent = await connect(ws.websocket_app, f"/ws/agent/session/{row.pk}/", origin="",
                              headers=[(b"authorization", f"Bearer {TOKEN}".encode())])
        self.asked = await agent.receive_json()
        await agent.send_json({"ok": True})
        self.assertEqual(await page.receive_json(), {"ok": True})
        return page, agent, row

    async def refusal(self, **kwargs):
        page = await self.browser(**kwargs)
        self.assertTrue(await page.answered())
        frame = await page.receive_json()
        await page.settle()
        self.assertEqual(await _db(RemoteSession.objects.count)(), 0)
        return frame

    async def ended(self, row, reason, state="closed"):
        for _ in range(100):
            await _db(row.refresh_from_db)()
            if row.state not in ("pending", "open"):
                break
            await asyncio.sleep(0.02)
        self.assertEqual((row.state, row.close_reason), (state, reason))


class RefusalTests(_TailCase):
    async def test_a_host_that_cannot_be_tailed_says_why_without_being_asked(self):
        for over, code in (({"agent_features": ["log_ship"]}, "agent_unsupported"),
                           ({"status": Host.Status.OFFLINE}, "offline")):
            with self.subTest(code=code):
                host = await _db(self.make_host)(code, code[0] * 64, **over)
                self.assertEqual(await self.refusal(host=host, start=None), {"done": code})

    async def test_without_the_permission_nothing_starts(self):
        with patch.object(log_ws, "can", return_value=False) as asked:
            self.assertEqual(await self.refusal(), {"done": "forbidden"})
        self.assertEqual(asked.call_args.args[2:], ("logs", "tail"))

    async def test_a_viewer_reads_what_was_shipped_and_no_more(self):
        viewer = await _db(_user)("vera", Role.VIEWER)
        self.assertEqual(await self.refusal(user=viewer), {"done": "forbidden"})

    @requires_business
    async def test_the_permission_is_asked_at_the_hosts_own_site(self):
        from apps_business.sites.models import HostSiteAssignment, Site, UserSiteRole

        def build():
            east, west = (Site.objects.create(name=n, slug=n) for n in ("east", "west"))
            HostSiteAssignment.objects.create(host=self.host, site=east)
            user = get_user_model().objects.create_user("westie", password="pw")
            UserSiteRole.objects.create(user=user, site=west, role=Role.ADMIN)
            return user

        page = await self.browser(user=await _db(build)(), start=None)
        await page.settle()
        self.assertEqual((page.accepted, page.closed_code), (False, 4404))

    async def test_a_stranger_is_refused_before_the_socket_opens(self):
        for over, code in (({"origin": "http://evil.example"}, 4403), ({"cookie": ""}, 4401)):
            with self.subTest(code=code):
                page = await self.browser(start=None, **over)
                await page.settle()
                self.assertEqual((page.accepted, page.closed_code), (False, code))

    async def test_a_start_that_makes_no_sense_is_refused(self):
        for bad in ({"source": "file"}, {"source": "vigil"}, {"min_severity": 8},
                    {"min_severity": True}, {"stream": 3}, {"grep": "x" * 201}, {"op": "run"}):
            with self.subTest(bad=bad):
                self.assertEqual(await self.refusal(start={**START, **bad}), {"done": "bad_request"})

    async def test_a_page_that_asks_for_nothing_is_let_go(self):
        with patch.object(log_ws, "START_SECONDS", 0.05):
            self.assertEqual(await self.refusal(start=None), {"done": "bad_request"})

    async def test_an_agent_that_never_comes(self):
        with patch.object(log_ws, "AGENT_OPEN_SECONDS", 0.1):
            page = await self.browser()
            self.assertEqual(await page.receive_json(), {"done": "no_agent"})
        await self.ended(await self.session(), "no_agent", "expired")


class LimitTests(_TailCase):
    def held(self, count, **over):
        for _ in range(count):
            RemoteSession.objects.create(**{
                "host": self.host, "user": self.user, "kind": "logtail", "nonce": "n",
                "state": "open", **over})

    async def code(self):
        page = await self.browser()
        frame = await page.receive_json()
        await page.settle()
        return frame["done"]

    async def test_five_to_a_host(self):
        await _db(self.held)(5, user=None)
        self.assertEqual(await self.code(), "host_busy")

    async def test_twenty_to_a_user(self):
        other = await _db(self.make_host)("tail2", "i" * 64)
        await _db(self.held)(20, host=other)
        self.assertEqual(await self.code(), "user_busy")

    async def test_ended_tails_and_other_sessions_hold_no_place(self):
        await _db(self.held)(9, state="closed")
        await _db(self.held)(9, kind="shell")
        with patch.object(log_ws, "AGENT_OPEN_SECONDS", 0.1):
            self.assertEqual(await self.code(), "no_agent")


class FollowTests(_TailCase):
    async def test_the_agent_is_told_only_what_was_asked(self):
        page, agent, row = await self.tail(stream="sshd", min_severity=4, grep="denied", t="close")
        self.assertEqual(self.asked, {"op": "start", "source": "journald", "stream": "sshd",
                                      "min_severity": 4, "grep": "denied"})
        tickets = await _db(bus.peek)(bus.WAKE_KEY.format(host_id=self.host.pk))
        self.assertEqual([(t["kind"], t["sid"]) for t in tickets], [("logtail", str(row.pk))])
        await page.close()
        self.assertEqual((await agent.receive_json())["t"], "close")
        await self.ended(row, "left")
        await agent.close()

    async def test_lines_arrive_redacted_and_are_not_kept(self):
        page, agent, _ = await self.tail()
        await agent.send_json({"dropped": 3})
        await agent.send_json({"lines": [
            _line("login password=hunter2 ok"), _line("a\x00b", severity=99, ts=None),
            "nonsense", _line(source="vigil")]})
        self.assertEqual(await page.receive_json(), {"dropped": 3})
        first, second = (await page.receive_json())["lines"]
        self.assertEqual(first, {"source": "journald", "stream": "sshd.service", "severity": 6,
                                 "ts": "2026-12-16T12:00:00+00:00", "message": "login password=*** ok"})
        self.assertEqual((second["message"], second["severity"], second["ts"]), ("ab", 7, None))
        self.assertEqual(await _db(LogEntry.objects.exclude(source="vigil").count)(), 0)
        await page.close()
        await agent.close()

    async def test_a_filter_cannot_find_what_redaction_hid(self):
        page, agent, _ = await self.tail(grep="HUNTER")
        await agent.send_json({"lines": [_line("login password=hunter2")]})
        await agent.send_json({"lines": [_line("the hunter is here")]})
        self.assertEqual([e["message"] for e in (await page.receive_json())["lines"]],
                         ["the hunter is here"])
        await page.close()
        await agent.close()

    async def test_the_agents_reason_reaches_the_page(self):
        for said, code in (({"ok": False, "error": "no_journal"}, "no_journal"),
                           ({"done": "time_limit"}, "time_limit"),
                           ({"done": "<b>Anything else</b>"}, "agent_error")):
            with self.subTest(code=code):
                await _db(RemoteSession.objects.all().delete)()
                page, agent, row = await self.tail()
                await agent.send_json({"lines": [_line("last")]})
                await agent.send_json(said)
                self.assertEqual((await page.receive_json())["lines"][0]["message"], "last")
                self.assertEqual(await page.receive_json(), {"done": code})
                await page.settle()
                self.assertEqual(page.closed_code, 1000)
                await self.ended(row, code)
                await agent.close()

    async def test_an_agent_that_disappears(self):
        page, agent, row = await self.tail()
        await agent.close()
        self.assertEqual(await page.receive_json(), {"done": "agent_left"})
        await self.ended(row, "agent_left")

    async def test_a_page_that_stops_reading_is_let_go(self):
        with patch.object(docker_ws, "MAX_UNREAD", 0):
            page, agent, row = None, None, None
            page = await self.browser()
            row = await self.session()
            agent = await connect(ws.websocket_app, f"/ws/agent/session/{row.pk}/", origin="",
                                  headers=[(b"authorization", f"Bearer {TOKEN}".encode())])
            await agent.receive_json()
            await agent.send_json({"ok": True})
            self.assertEqual(await page.receive_json(), {"done": "too_slow"})
        await self.ended(row, "too_slow")
        await agent.close()


class AccessTests(_TailCase):
    async def test_a_lost_permission_ends_the_tail(self):
        with patch.object(log_ws, "SIGNIN_CHECK_SECONDS", 0.1):
            page, agent, row = await self.tail()
            with patch.object(log_ws, "can", return_value=False):
                self.assertEqual(await page.receive_json(), {"done": "forbidden"})
        await self.ended(row, "forbidden")
        await agent.close()

    async def test_a_sign_out_ends_the_tail(self):
        from django.contrib.sessions.models import Session

        with patch.object(log_ws, "SIGNIN_CHECK_SECONDS", 0.1):
            page, agent, row = await self.tail()
            await _db(Session.objects.all().delete)()
            self.assertEqual(await page.receive_json(), {"done": "signed_out"})
        await self.ended(row, "signed_out")
        await agent.close()

    def age(self, stamp, seconds):
        from importlib import import_module

        from django.contrib.sessions.models import Session

        store = import_module(settings.SESSION_ENGINE).SessionStore(Session.objects.get().session_key)
        store[stamp] -= seconds
        store.save()

    async def test_an_idle_or_over_long_sign_in_ends_the_tail_and_opens_no_other(self):
        for stamp in ("vigil_last_active", "vigil_login_at"):
            with self.subTest(stamp=stamp), patch.object(log_ws, "SIGNIN_CHECK_SECONDS", 0.1):
                await _db(RemoteSession.objects.all().delete)()
                cookie = await _db(self.cookie)(self.user)
                with patch.object(self, "cookie", return_value=cookie):
                    page, agent, row = await self.tail()
                    await _db(self.age)(stamp, 13 * 3600)
                    self.assertEqual(await page.receive_json(), {"done": "signed_out"})
                    await self.ended(row, "signed_out")
                    await agent.close()
                    again = await self.browser(start=None)
                    await again.settle()
                    self.assertEqual((again.accepted, again.closed_code), (False, 4401))
                from django.contrib.sessions.models import Session
                await _db(Session.objects.all().delete)()

    async def test_a_running_tail_keeps_its_heartbeat(self):
        with patch.object(log_ws, "SIGNIN_CHECK_SECONDS", 0.1):
            page, agent, row = await self.tail()
            await _db(row.refresh_from_db)()
            before = row.last_seen
            await asyncio.sleep(0.4)
            await _db(row.refresh_from_db)()
            self.assertGreater(row.last_seen, before)
        await page.close()
        await agent.close()
