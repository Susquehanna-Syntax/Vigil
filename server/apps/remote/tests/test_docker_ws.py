"""dx.2b: the browser's docker socket.

One browser, one host, one live docker session: auth copied from the shell
socket, a per-op permission check, a server signature on every privileged
frame, and nothing refused ever reaching the agent.
"""

from unittest.mock import patch

from django.conf import settings
from django.contrib.auth import get_user_model
from django.test import SimpleTestCase, TransactionTestCase, override_settings
from django.utils.timezone import now

from apps.accounts.models import Role, UserProfile
from apps.accounts.totp import generate_secret, generate_totp
from apps.hosts.models import Host
from vigil.testsupport import requires_business

from .. import bus, docker_ws
from ..models import RemoteSession
from ..tickets import verify_docker_op
from .asgi_harness import connect

HOST_TOKEN = "h" * 64


def _user(name, role):
    user = get_user_model().objects.create_user(username=name, password="pw")
    UserProfile.objects.create(user=user, role=role)
    return user


def _enroll_totp(user):
    secret = generate_secret()
    profile = user.profile
    profile.totp_secret = secret
    profile.totp_confirmed_at = now()
    profile.save(update_fields=["totp_secret_encrypted", "totp_confirmed_at"])
    return secret


@override_settings(VIGIL_SESSION_BUS="memory")
class _DockerSocketCase(TransactionTestCase):
    def setUp(self):
        bus.reset()
        _seed_global_site()   # TransactionTestCase flushes the seeded row.
        self.host = Host.objects.create(
            hostname="dock1", agent_token=HOST_TOKEN, status=Host.Status.ONLINE,
            mode=Host.Mode.MANAGED, agent_features=["docker_live"])

    def cookie_for(self, user) -> str:
        self.client.force_login(user)
        value = self.client.cookies[settings.SESSION_COOKIE_NAME].value
        return f"{settings.SESSION_COOKIE_NAME}={value}"

    async def browser(self, user, host=None, origin="http://testserver", cookie=None):
        if cookie is None:
            cookie = await _get(lambda: self.cookie_for(user))
        return await connect(ws_app(), f"/ws/docker/{(host or self.host).id}/",
                             cookie=cookie, origin=origin)

    async def agent(self, session, token=HOST_TOKEN):
        return await connect(ws_app(), f"/ws/agent/session/{session.id}/",
                             origin="",
                             headers=[(b"authorization", f"Bearer {token}".encode())])

    async def created_session(self):
        for _ in range(100):
            session = await _get(lambda: RemoteSession.objects.filter(
                kind=RemoteSession.Kind.DOCKER).first())
            if session is not None:
                return session
            await _sleep(0.05)
        self.fail("the docker socket never created a session")

    async def pair(self, user):
        """A browser socket and its agent, joined on the server's own row."""
        browser = await self.browser(user)
        self.assertTrue(await browser.answered())
        session = await self.created_session()
        agent = await self.agent(session)
        self.assertTrue(await agent.answered())
        return browser, agent, session


class BrowserRefusalTests(_DockerSocketCase):
    async def test_a_host_without_the_feature_is_refused_with_the_reason(self):
        host = await _get(lambda: Host.objects.create(
            hostname="dock2", agent_token="f" * 64, status=Host.Status.ONLINE,
            agent_features=["signed_v2"]))
        conn = await self.browser(await _get(lambda: _user("root", Role.ADMIN)), host=host)
        await conn.settle()
        self.assertEqual(conn.closed_code, 4403)
        self.assertFalse(conn.accepted)
        self.assertEqual(_close_reason(conn), "agent_unsupported")
        self.assertEqual(await _get(RemoteSession.objects.count), 0)

    async def test_an_offline_host_is_refused_with_the_reason(self):
        await _get(lambda: Host.objects.filter(pk=self.host.pk).update(
            status=Host.Status.OFFLINE))
        conn = await self.browser(await _get(lambda: _user("root", Role.ADMIN)))
        await conn.settle()
        self.assertEqual(conn.closed_code, 4403)
        self.assertEqual(_close_reason(conn), "offline")
        self.assertEqual(await _get(RemoteSession.objects.count), 0)

    async def test_an_unknown_host_is_not_found(self):
        conn = await self.browser(await _get(lambda: _user("root", Role.ADMIN)),
                                  host=_UnknownHost())
        await conn.settle()
        self.assertEqual(conn.closed_code, 4404)

    @requires_business
    async def test_an_out_of_scope_host_is_not_found(self):
        from apps_business.sites.models import HostSiteAssignment, Site, UserSiteRole

        elsewhere = await _get(lambda: Site.objects.create(name="Elsewhere", slug="elsewhere"))
        mine = await _get(lambda: Site.objects.create(name="Mine", slug="mine"))
        await _get(lambda: HostSiteAssignment.objects.create(host=self.host, site=elsewhere))
        scoped = await _get(lambda: _user("limited", Role.ADMIN))
        await _get(lambda: UserSiteRole.objects.create(user=scoped, site=mine, role=Role.ADMIN))
        conn = await self.browser(scoped)
        await conn.settle()
        self.assertEqual(conn.closed_code, 4404)
        self.assertEqual(await _get(RemoteSession.objects.count), 0)

    async def test_a_foreign_origin_is_refused(self):
        conn = await self.browser(await _get(lambda: _user("root", Role.ADMIN)),
                                  origin="http://evil.example")
        await conn.settle()
        self.assertEqual(conn.closed_code, 4403)

    async def test_no_login_is_refused(self):
        conn = await self.browser(await _get(lambda: _user("root", Role.ADMIN)), cookie="")
        await conn.settle()
        self.assertEqual(conn.closed_code, 4401)


class ReadTests(_DockerSocketCase):
    async def test_a_viewers_list_is_forwarded_and_the_reply_reaches_the_browser(self):
        viewer = await _get(lambda: _user("val", Role.VIEWER))
        browser, agent, session = await self.pair(viewer)

        tickets = await _get(lambda: bus.peek(bus.WAKE_KEY.format(host_id=str(self.host.id))))
        self.assertEqual([t["kind"] for t in tickets], ["docker"])
        self.assertEqual(str(session.id), tickets[0]["sid"])

        await browser.send_json({"id": 1, "op": "list"})
        self.assertEqual(await agent.receive_json(), {"id": 1, "op": "list"})
        await agent.send_json({"id": 1, "ok": True, "data": [{"name": "web"}]})
        self.assertEqual(await browser.receive_json(), {"id": 1, "ok": True,
                                                        "data": [{"name": "web"}]})

        await browser.close()
        self.assertEqual((await agent.receive_json())["t"], "close")
        await agent.close()
        row = await _get(lambda: RemoteSession.objects.get(pk=session.pk))
        self.assertEqual(row.state, RemoteSession.State.CLOSED)
        self.assertEqual(row.close_reason, "browser closed")

    async def test_stream_events_relay_back_unchanged(self):
        viewer = await _get(lambda: _user("val", Role.VIEWER))
        browser, agent, _ = await self.pair(viewer)
        await browser.send_json({"id": 2, "op": "stats", "target": "web"})
        self.assertEqual(await agent.receive_json(), {"id": 2, "op": "stats", "target": "web"})
        await agent.send_json({"id": 2, "ok": True, "stream": "s1"})
        await agent.send_json({"stream": "s1", "event": {"cpu": 3.2}})
        self.assertEqual(await browser.receive_json(), {"id": 2, "ok": True, "stream": "s1"})
        self.assertEqual(await browser.receive_json(), {"stream": "s1", "event": {"cpu": 3.2}})
        await browser.send_json({"op": "cancel", "id": 3, "stream": "s1"})
        self.assertEqual(await agent.receive_json(), {"op": "cancel", "id": 3, "stream": "s1"})
        await browser.close()
        await agent.close()


class PermissionTests(_DockerSocketCase):
    async def test_a_viewers_restart_is_forbidden_and_the_agent_hears_nothing(self):
        viewer = await _get(lambda: _user("val", Role.VIEWER))
        browser, agent, _ = await self.pair(viewer)
        await browser.send_json({"id": 4, "op": "restart", "args": {"container_name": "web"}})
        self.assertEqual(await browser.receive_json(),
                         {"id": 4, "ok": False, "error": "forbidden"})
        self.assertIsNone(await agent.receive_json(timeout=0.3))
        await browser.close()
        await agent.close()

    async def test_an_operators_restart_reaches_the_agent_server_signed(self):
        operator = await _get(lambda: _user("op", Role.OPERATOR))
        browser, agent, session = await self.pair(operator)
        forged = {"ts": 1, "nonce": "notrandom", "sig": "AAAA"}
        await browser.send_json({"id": 5, "op": "restart",
                                 "args": {"container_name": "web"}, "auth": forged})
        frame = await agent.receive_json()
        self.assertEqual({k: frame[k] for k in ("id", "op", "args")},
                         {"id": 5, "op": "restart", "args": {"container_name": "web"}})
        self.assertNotEqual(frame["auth"], forged)
        verify_docker_op(frame["auth"], str(session.id), HOST_TOKEN, "restart",
                         {"container_name": "web"})
        await browser.close()
        await agent.close()


class RevealEnvTests(_DockerSocketCase):
    async def test_a_reveal_without_a_totp_is_forbidden(self):
        admin = await _get(lambda: _user("root", Role.ADMIN))
        await _get(lambda: _enroll_totp(admin))
        browser, agent, _ = await self.pair(admin)
        await browser.send_json({"id": 6, "op": "inspect", "kind": "container",
                                 "ref": "web", "reveal_env": True})
        self.assertEqual(await browser.receive_json(),
                         {"id": 6, "ok": False, "error": "forbidden"})
        self.assertIsNone(await agent.receive_json(timeout=0.3))
        await browser.close()
        await agent.close()

    async def test_a_reveal_by_a_non_admin_is_forbidden_even_with_a_totp(self):
        operator = await _get(lambda: _user("op", Role.OPERATOR))
        secret = await _get(lambda: _enroll_totp(operator))
        browser, agent, _ = await self.pair(operator)
        await browser.send_json({"id": 7, "op": "inspect", "kind": "container",
                                 "ref": "web", "reveal_env": True,
                                 "totp": generate_totp(secret)})
        self.assertEqual(await browser.receive_json(),
                         {"id": 7, "ok": False, "error": "forbidden"})
        self.assertIsNone(await agent.receive_json(timeout=0.3))
        await browser.close()
        await agent.close()

    async def test_an_admins_reveal_reaches_the_agent_signed_without_the_totp(self):
        admin = await _get(lambda: _user("root", Role.ADMIN))
        secret = await _get(lambda: _enroll_totp(admin))
        browser, agent, session = await self.pair(admin)
        await browser.send_json({"id": 8, "op": "inspect", "kind": "container",
                                 "ref": "web", "reveal_env": True,
                                 "totp": generate_totp(secret)})
        frame = await agent.receive_json()
        self.assertNotIn("totp", frame)
        self.assertTrue(frame["reveal_env"])
        verify_docker_op(frame["auth"], str(session.id), HOST_TOKEN, "reveal_env",
                         {"kind": "container", "ref": "web"})
        await browser.close()
        await agent.close()


class ClientIpTests(SimpleTestCase):
    def test_a_scope_without_a_client_has_no_ip(self):
        from apps.remote.docker_ws import _client_ip

        self.assertIsNone(_client_ip({}))
        self.assertIsNone(_client_ip({"client": None}))
        self.assertIsNone(_client_ip({"client": ()}))
        self.assertEqual(_client_ip({"client": ("203.0.113.9", 5000)}), "203.0.113.9")


class RevealOwnerTests(_DockerSocketCase):
    async def test_the_owner_may_reveal_too(self):
        def owner():
            user = get_user_model().objects.create_superuser(
                username="boss", password="pw", email="")
            UserProfile.objects.create(user=user, role=Role.ADMIN)
            return user

        boss = await _get(owner)
        secret = await _get(lambda: _enroll_totp(boss))
        browser, agent, session = await self.pair(boss)
        await browser.send_json({"id": 16, "op": "inspect", "kind": "container",
                                 "ref": "web", "reveal_env": True,
                                 "totp": generate_totp(secret)})
        frame = await agent.receive_json()
        verify_docker_op(frame["auth"], str(session.id), HOST_TOKEN, "reveal_env",
                         {"kind": "container", "ref": "web"})
        await browser.close()
        await agent.close()


class LocalRefusalTests(_DockerSocketCase):
    async def test_non_object_args_are_refused_and_the_socket_lives(self):
        operator = await _get(lambda: _user("op", Role.OPERATOR))
        browser, agent, _ = await self.pair(operator)
        await browser.send_json({"id": 12, "op": "restart", "args": ["web"]})
        self.assertEqual(await browser.receive_json(),
                         {"id": 12, "ok": False, "error": "bad frame"})
        self.assertIsNone(await agent.receive_json(timeout=0.3))
        await browser.send_json({"id": 13, "op": "list"})
        self.assertEqual((await agent.receive_json())["id"], 13)
        await browser.close()
        await agent.close()

    async def test_a_browser_cannot_send_the_bus_close(self):
        viewer = await _get(lambda: _user("val", Role.VIEWER))
        browser, agent, _ = await self.pair(viewer)
        await browser.send_json({"id": 14, "op": "list", "t": "close"})
        frame = await agent.receive_json()
        self.assertEqual(frame["id"], 14)
        self.assertNotIn("t", frame)
        await browser.send_json({"id": 15, "op": "list"})
        self.assertEqual((await agent.receive_json())["id"], 15)
        await browser.close()
        await agent.close()

    async def test_an_unknown_op_is_refused_locally(self):
        viewer = await _get(lambda: _user("val", Role.VIEWER))
        browser, agent, _ = await self.pair(viewer)
        await browser.send_json({"id": 9, "op": "exec"})
        self.assertEqual(await browser.receive_json(),
                         {"id": 9, "ok": False, "error": "unknown op"})
        self.assertIsNone(await agent.receive_json(timeout=0.3))
        await browser.close()
        await agent.close()

    async def test_a_non_json_frame_is_refused_locally(self):
        viewer = await _get(lambda: _user("val", Role.VIEWER))
        browser, agent, _ = await self.pair(viewer)
        await browser._wire.to_app.put({"type": "websocket.receive", "text": "not json"})
        self.assertEqual(await browser.receive_json(),
                         {"id": None, "ok": False, "error": "bad frame"})
        await browser.send_json({"id": "9", "op": "list"})   # id must be an int
        self.assertEqual(await browser.receive_json(),
                         {"id": "9", "ok": False, "error": "bad frame"})
        self.assertIsNone(await agent.receive_json(timeout=0.3))
        await browser.close()
        await agent.close()


class AgentNeverConnectsTests(_DockerSocketCase):
    async def test_the_browser_is_told_when_no_agent_connects(self):
        admin = await _get(lambda: _user("root", Role.ADMIN))
        with patch.object(docker_ws, "AGENT_OPEN_SECONDS", 0.3):
            browser = await self.browser(admin)
            self.assertTrue(await browser.answered())
            last = await browser.drain_to_close(timeout=5)
        self.assertEqual(last, {"op": "error", "error": "agent did not connect"})
        row = await self.created_session()
        row = await _get(lambda: RemoteSession.objects.get(pk=row.pk))
        self.assertEqual(row.state, RemoteSession.State.EXPIRED)


class _UnknownHost:
    id = "00000000-0000-0000-0000-000000000000"


def _close_reason(conn) -> str:
    for event in conn._wire.sent:
        if event.get("type") == "websocket.close":
            return event.get("reason", "")
    return ""


def _seed_global_site():
    from django.apps import apps

    if apps.is_installed("apps_business.sites"):
        apps.get_model("business_sites", "Site").objects.get_or_create(
            is_global=True, defaults={"name": "Global", "slug": "global"})


def ws_app():
    from .. import ws

    return ws.websocket_app


async def _get(fn):
    from asgiref.sync import sync_to_async

    return await sync_to_async(fn, thread_sensitive=True)()


async def _sleep(seconds):
    import asyncio

    await asyncio.sleep(seconds)
