"""The browser's docker socket: dx.2b, hubbed in dx.2c.

One browser, one host, one live docker session: auth copied from the shell
socket, a per-op permission check, a server signature on every privileged
frame, and nothing refused ever reaching the agent. The hub on top: several
browsers sharing one session, ids that stay each browser's own, streams that
belong to whoever opened them, a grace period before the close, a mutation
budget per user, and an audit line for every privileged frame.
"""

import json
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
        docker_ws.reset_for_tests()
        # A grace period measured in minutes cannot be waited out in a test;
        # every case that ends with the last browser leaving uses the short
        # timer and still checks the same close frame and reason.
        grace = patch.object(docker_ws, "GRACE_SECONDS", 0.2)
        grace.start()
        self.addCleanup(grace.stop)
        _seed_global_site()   # TransactionTestCase flushes the seeded row.
        self.host = Host.objects.create(
            hostname="dock1", agent_token=HOST_TOKEN, status=Host.Status.ONLINE,
            mode=Host.Mode.MANAGED, agent_features=["docker_live"])

    def cookie_for(self, user) -> str:
        # A browser of their own: logging in over another login ends that one.
        client = self.client_class()
        client.force_login(user)
        value = client.cookies[settings.SESSION_COOKIE_NAME].value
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

    async def unlock(self, browser):
        """Unlocked for changes, at no cost to the mutation budget."""
        with patch("apps.accounts.totp.require_totp_confirmation", return_value=None):
            await browser.send_json({"id": 0, "op": "unlock", "totp": "123456"})
            self.assertEqual((await browser.receive_json())["ok"], True)
        docker_ws._STATE.rate.clear()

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

    @requires_business
    async def test_a_second_browser_out_of_scope_cannot_join_an_existing_session(self):
        from apps_business.sites.models import HostSiteAssignment, Site, UserSiteRole

        viewer = await _get(lambda: _user("val", Role.VIEWER))
        browser, agent, session = await self.pair(viewer)

        elsewhere = await _get(lambda: Site.objects.create(name="Elsewhere", slug="elsewhere"))
        mine = await _get(lambda: Site.objects.create(name="Mine", slug="mine"))
        await _get(lambda: HostSiteAssignment.objects.create(host=self.host, site=elsewhere))
        scoped = await _get(lambda: _user("limited", Role.ADMIN))
        await _get(lambda: UserSiteRole.objects.create(user=scoped, site=mine, role=Role.ADMIN))
        conn = await self.browser(scoped)
        await conn.settle()
        self.assertEqual(conn.closed_code, 4404)
        self.assertEqual(await _get(lambda: RemoteSession.objects.filter(
            kind=RemoteSession.Kind.DOCKER).count()), 1)

        # The joiner that was refused changed nothing: the session goes on.
        await browser.send_json({"id": 1, "op": "list"})
        self.assertEqual((await agent.receive_json())["id"], 1)
        await browser.close()
        await agent.close()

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


    async def test_stats_without_a_target_is_forwarded_and_holds_one_stream_place(self):
        viewer = await _get(lambda: _user("val", Role.VIEWER))
        browser, agent, _ = await self.pair(viewer)
        await browser.send_json({"id": 3, "op": "stats"})
        self.assertEqual(await agent.receive_json(), {"id": 3, "op": "stats"})
        await agent.send_json({"id": 3, "ok": True, "stream": "s1"})
        self.assertEqual(await browser.receive_json(), {"id": 3, "ok": True, "stream": "s1"})
        await agent.send_json({"stream": "s1", "event": {"id": "a" * 64, "name": "web"}})
        self.assertEqual(await browser.receive_json(),
                         {"stream": "s1", "event": {"id": "a" * 64, "name": "web"}})
        with patch.object(docker_ws, "MAX_STREAMS_EACH", 1):
            await browser.send_json({"id": 4, "op": "stats"})
            self.assertEqual((await browser.receive_json())["error"],
                             "at most 1 streams at once")
            self.assertIsNone(await agent.receive_json(timeout=0.3))
            await browser.send_json({"id": 5, "op": "cancel", "stream": "s1"})
            self.assertEqual(await agent.receive_json(),
                             {"id": 5, "op": "cancel", "stream": "s1"})
            await agent.send_json({"id": 5, "ok": True, "data": {"cancelled": True}})
            self.assertEqual(await browser.receive_json(),
                             {"id": 5, "ok": True, "data": {"cancelled": True}})
            # the fleet stream freed its single place again
            await browser.send_json({"id": 6, "op": "stats"})
            self.assertEqual((await agent.receive_json())["id"], 6)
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
        await self.unlock(browser)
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


class UnlockTests(_DockerSocketCase):
    """A task costs a second-factor code, so a sign-in alone changes nothing."""

    STOP = {"op": "stop", "args": {"container_name": "web"}}

    async def refused(self, browser, frame, error):
        await browser.send_json({"id": 9, **frame})
        self.assertEqual(await browser.receive_json(), {"id": 9, "ok": False, "error": error})

    async def test_one_code_unlocks_one_socket_for_a_while(self):
        operator = await _get(lambda: _user("op", Role.OPERATOR))
        secret = await _get(lambda: _enroll_totp(operator))
        browser, agent, _ = await self.pair(operator)
        other = await self.browser(operator)
        self.assertTrue(await other.answered())
        await self.refused(browser, self.STOP, "locked")
        await self.refused(browser, {"op": "unlock"}, "TOTP code required")
        await self.refused(browser, {"op": "unlock", "totp": 12}, "Invalid TOTP code")
        await self.refused(browser, self.STOP, "locked")
        code = generate_totp(secret)
        await browser.send_json({"id": 1, "op": "unlock", "totp": code})
        self.assertEqual(await browser.receive_json(), {"id": 1, "ok": True, "data": {"seconds": 900}})
        self.assertIsNone(await agent.receive_json(timeout=0.3), "the host hears of no code")
        await browser.send_json({"id": 2, **self.STOP})
        self.assertEqual((await agent.receive_json())["op"], "stop")
        await self.refused(other, self.STOP, "locked")
        await self.refused(other, {"op": "unlock", "totp": code},
                           "TOTP code already used — wait for the next code")
        later = docker_ws.time.monotonic() + docker_ws.UNLOCK_SECONDS + 1
        with patch.object(docker_ws.time, "monotonic", return_value=later):
            await self.refused(browser, self.STOP, "locked")
        for socket in (browser, other, agent):
            await socket.close()

    async def test_a_viewer_cannot_unlock_and_spends_no_code(self):
        viewer = await _get(lambda: _user("val", Role.VIEWER))
        secret = await _get(lambda: _enroll_totp(viewer))
        browser, agent, _ = await self.pair(viewer)
        await self.refused(browser, {"op": "unlock", "totp": generate_totp(secret)}, "forbidden")
        await _get(viewer.profile.refresh_from_db)
        self.assertFalse(viewer.profile.last_totp_code)
        await browser.close()
        await agent.close()

    async def test_a_high_risk_change_stays_a_task(self):
        operator = await _get(lambda: _user("op", Role.OPERATOR))
        browser, agent, _ = await self.pair(operator)
        await self.unlock(browser)
        for op, args in (("remove", {"container_name": "web"}), ("remove_volume", {"name": "data"}),
                         ("prune", {"kind": "volumes"})):
            await self.refused(browser, {"op": op, "args": args}, "needs a task")
        self.assertIsNone(await agent.receive_json(timeout=0.3))
        await browser.send_json({"id": 1, "op": "prune", "args": {"kind": "images"}})
        self.assertEqual((await agent.receive_json())["op"], "prune")
        await browser.close()
        await agent.close()


class LogsTests(_DockerSocketCase):
    """Live logs ask for what the log task asks for: an admin and a code."""

    LOGS = {"op": "logs", "target": "web", "tail": 100, "follow": True}

    async def test_only_an_admin_of_the_host_reads_them(self):
        operator = await _get(lambda: _user("op", Role.OPERATOR))
        browser, agent, _ = await self.pair(operator)
        await self.unlock(browser)
        await browser.send_json({"id": 1, **self.LOGS})
        self.assertEqual(await browser.receive_json(), {"id": 1, "ok": False, "error": "forbidden"})
        self.assertIsNone(await agent.receive_json(timeout=0.3))
        await browser.close()
        await agent.close()

    async def test_an_admin_unlocks_first_and_each_read_is_written_down(self):
        admin = await _get(lambda: _user("ada", Role.ADMIN))
        browser, agent, _ = await self.pair(admin)
        await browser.send_json({"id": 1, **self.LOGS})
        self.assertEqual(await browser.receive_json(), {"id": 1, "ok": False, "error": "locked"})
        await self.unlock(browser)
        with patch("apps.remote.views._audit") as audit:
            await browser.send_json({"id": 2, **self.LOGS})
            self.assertEqual(await agent.receive_json(), {"id": 2, **self.LOGS})
        self.assertEqual(audit.call_args.args[1], "remote.docker_op")
        self.assertEqual((audit.call_args.kwargs["op"], audit.call_args.kwargs["args"]),
                         ("logs", {"target": "web", "tail": 100, "follow": True}))
        await browser.close()
        await agent.close()


class HeldOpsTests(SimpleTestCase):
    def test_every_high_risk_action_is_held(self):
        """Against the agent's own op -> action table, read as text: the server
        does not import the agent."""
        import ast
        from pathlib import Path

        from apps.tasks.registry import ACTION_REGISTRY

        source = Path(settings.BASE_DIR).parent / "agent/vigil_agent/docker_live.py"
        if not source.exists():
            self.skipTest("no agent source beside the server")
        tables = {node.targets[0].id: ast.literal_eval(node.value)
                  for node in ast.parse(source.read_text()).body
                  if isinstance(node, ast.Assign) and node.targets[0].id in ("MUTATIONS", "_PRUNE_ACTION")}
        self.assertEqual(set(tables["MUTATIONS"]), docker_ws.MUTATIONS)
        ops = [(op, {}, action) for op, action in tables["MUTATIONS"].items() if op != "prune"]
        ops += [("prune", {"kind": kind}, action) for kind, action in tables["_PRUNE_ACTION"].items()]
        for op, args, action in ops:
            with self.subTest(op=op, args=args):
                self.assertEqual(docker_ws._is_held(op, args), ACTION_REGISTRY[action]["risk"] == "high")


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


class SharedSessionTests(_DockerSocketCase):
    async def test_two_browsers_share_one_session_and_answer_only_their_own_ids(self):
        operator = await _get(lambda: _user("op", Role.OPERATOR))
        watcher = await _get(lambda: _user("watch", Role.VIEWER))
        a, agent, _ = await self.pair(operator)
        b = await self.browser(watcher)
        self.assertTrue(await b.answered())
        self.assertEqual(await _get(RemoteSession.objects.count), 1)

        await a.send_json({"id": 1, "op": "list"})
        await b.send_json({"id": 1, "op": "list"})
        first = await agent.receive_json()
        second = await agent.receive_json()
        self.assertEqual(first["op"], "list")
        self.assertEqual(second["op"], "list")
        self.assertNotEqual(first["id"], second["id"],
                            "one session must never carry the same id twice")

        await agent.send_json({"id": first["id"], "ok": True,
                               "data": [{"name": "web-a"}]})
        self.assertEqual(await a.receive_json(),
                         {"id": 1, "ok": True, "data": [{"name": "web-a"}]})
        self.assertIsNone(await b.receive_json(timeout=0.3))
        await agent.send_json({"id": second["id"], "ok": True,
                               "data": [{"name": "web-b"}]})
        self.assertEqual(await b.receive_json(),
                         {"id": 1, "ok": True, "data": [{"name": "web-b"}]})
        await b.close()
        await a.close()
        await agent.close()

    async def test_a_stream_reaches_only_its_owner_and_leaving_cancels_it(self):
        owner = await _get(lambda: _user("op", Role.OPERATOR))
        other = await _get(lambda: _user("watch", Role.VIEWER))
        a, agent, _ = await self.pair(owner)
        b = await self.browser(other)
        self.assertTrue(await b.answered())

        await a.send_json({"id": 1, "op": "events"})
        self.assertEqual(await agent.receive_json(), {"id": 1, "op": "events"})
        await agent.send_json({"id": 1, "ok": True, "stream": "s1"})
        self.assertEqual(await a.receive_json(), {"id": 1, "ok": True, "stream": "s1"})
        await agent.send_json({"stream": "s1", "event": {"Action": "start"}})
        self.assertEqual(await a.receive_json(),
                         {"stream": "s1", "event": {"Action": "start"}})
        self.assertIsNone(await b.receive_json(timeout=0.3))

        await b.send_json({"id": 1, "op": "cancel", "stream": "s1"})
        self.assertEqual(await b.receive_json(),
                         {"id": 1, "ok": False, "error": "unknown stream"})
        self.assertIsNone(await agent.receive_json(timeout=0.3))

        await a.close()
        self.assertEqual(await agent.receive_json(), {"op": "cancel", "stream": "s1"})
        await b.close()
        await agent.close()


class GraceCloseTests(_DockerSocketCase):
    async def test_the_session_closes_after_the_grace_period_and_not_before(self):
        admin = await _get(lambda: _user("root", Role.ADMIN))
        with patch.object(docker_ws, "GRACE_SECONDS", 1.0):
            browser, agent, session = await self.pair(admin)
            await browser.close()
            self.assertIsNone(await agent.receive_json(timeout=0.3))
            frame = await agent.receive_json(timeout=5)
        self.assertIsNotNone(frame)
        self.assertEqual(frame["t"], "close")
        row = await _get(lambda: RemoteSession.objects.get(pk=session.pk))
        self.assertEqual(row.state, RemoteSession.State.CLOSED)
        self.assertEqual(row.close_reason, "browser closed")
        await agent.close()

    async def test_a_browser_joining_within_the_grace_keeps_the_session(self):
        one = await _get(lambda: _user("one", Role.VIEWER))
        two = await _get(lambda: _user("two", Role.VIEWER))
        with patch.object(docker_ws, "GRACE_SECONDS", 0.8):
            a, agent, session = await self.pair(one)
            await a.close()
            b = await self.browser(two)
            self.assertTrue(await b.answered())
            self.assertIsNone(await agent.receive_json(timeout=1.2))
            self.assertEqual(await _get(RemoteSession.objects.count), 1)
            row = await _get(lambda: RemoteSession.objects.get(pk=session.pk))
            self.assertEqual(row.state, RemoteSession.State.OPEN)

            await b.send_json({"id": 1, "op": "list"})
            self.assertEqual((await agent.receive_json())["id"], 1)
            await b.close()
            frame = await agent.receive_json(timeout=5)
        self.assertIsNotNone(frame)
        self.assertEqual(frame["t"], "close")
        row = await _get(lambda: RemoteSession.objects.get(pk=session.pk))
        self.assertEqual(row.state, RemoteSession.State.CLOSED)
        await agent.close()

    async def test_the_hard_cap_closes_even_a_busy_session(self):
        admin = await _get(lambda: _user("root", Role.ADMIN))
        with patch.object(docker_ws, "MAX_SESSION_SECONDS", 0.4):
            browser, agent, session = await self.pair(admin)
            frame = await agent.receive_json(timeout=5)
        self.assertIsNotNone(frame)
        self.assertEqual(frame["t"], "close")
        self.assertEqual(browser.closed_code, 1000)
        row = await _get(lambda: RemoteSession.objects.get(pk=session.pk))
        self.assertEqual(row.state, RemoteSession.State.CLOSED)
        self.assertEqual(row.close_reason, "time limit")
        await agent.close()


class RateLimitTests(_DockerSocketCase):
    async def test_the_twenty_first_mutation_within_ten_seconds_is_rate_limited(self):
        operator = await _get(lambda: _user("op", Role.OPERATOR))
        browser, agent, _ = await self.pair(operator)
        await self.unlock(browser)
        for n in range(1, 21):
            await browser.send_json({"id": n, "op": "restart",
                                     "args": {"container_name": "web"}})
        for n in range(1, 21):
            self.assertEqual((await agent.receive_json())["id"], n)

        await browser.send_json({"id": 21, "op": "restart",
                                 "args": {"container_name": "web"}})
        self.assertEqual(await browser.receive_json(),
                         {"id": 21, "ok": False, "error": "rate limited"})
        self.assertIsNone(await agent.receive_json(timeout=0.3))

        # Reads are not counted and keep flowing while mutations are throttled.
        await browser.send_json({"id": 22, "op": "list"})
        self.assertEqual((await agent.receive_json())["id"], 22)
        await browser.close()
        await agent.close()

    async def test_the_budget_is_shared_across_one_users_sockets(self):
        operator = await _get(lambda: _user("op", Role.OPERATOR))
        a, agent, _ = await self.pair(operator)
        await self.unlock(a)
        b = await self.browser(operator)
        self.assertTrue(await b.answered())
        await self.unlock(b)
        for n in range(1, 20):
            await a.send_json({"id": n, "op": "stop", "args": {"container_name": "web"}})
        await b.send_json({"id": 1, "op": "stop", "args": {"container_name": "web"}})
        forwarded = [(await agent.receive_json())["id"] for _ in range(20)]
        self.assertEqual(forwarded, list(range(1, 21)))

        await b.send_json({"id": 2, "op": "stop", "args": {"container_name": "web"}})
        self.assertEqual(await b.receive_json(),
                         {"id": 2, "ok": False, "error": "rate limited"})
        self.assertIsNone(await agent.receive_json(timeout=0.3))
        await a.close()
        await b.close()
        await agent.close()


@requires_business
class DockerAuditTests(_DockerSocketCase):
    async def _events(self, action):
        from apps_business.audits.models import AuditEvent

        return await _get(lambda: [
            event for event in AuditEvent.objects.filter(action=action).order_by("created_at")
            if event.detail["op"] != "unlock"])

    async def _docker_detail_blob(self) -> str:
        from apps_business.audits.models import AuditEvent

        return await _get(lambda: json.dumps(list(
            AuditEvent.objects.filter(action__startswith="remote.docker")
            .values_list("detail", flat=True))))

    async def test_a_mutation_writes_an_op_row_then_a_result_row(self):
        operator = await _get(lambda: _user("op", Role.OPERATOR))
        browser, agent, session = await self.pair(operator)
        await self.unlock(browser)
        await browser.send_json({"id": 1, "op": "restart",
                                 "args": {"container_name": "web"}})
        self.assertEqual((await agent.receive_json())["id"], 1)

        rows = await self._events("remote.docker_op")
        self.assertEqual(len(rows), 1)
        self.assertEqual(rows[0].username, "op")
        self.assertEqual(rows[0].target, "dock1")
        self.assertEqual(rows[0].detail["op"], "restart")
        self.assertEqual(rows[0].detail["args"], {"container_name": "web"})
        self.assertEqual(rows[0].detail["session"], str(session.id))

        await agent.send_json({"id": 1, "ok": True, "data": {"restarted": True}})
        self.assertEqual(await browser.receive_json(),
                         {"id": 1, "ok": True, "data": {"restarted": True}})
        results = await self._events("remote.docker_op_result")
        self.assertEqual(len(results), 1)
        self.assertIs(results[0].detail["ok"], True)
        self.assertEqual(results[0].detail["op"], "restart")

        await browser.send_json({"id": 2, "op": "stop", "args": {"container_name": "web"}})
        self.assertEqual((await agent.receive_json())["id"], 2)
        await agent.send_json({"id": 2, "ok": False, "error": "no such container"})
        self.assertEqual(await browser.receive_json(),
                         {"id": 2, "ok": False, "error": "no such container"})
        results = await self._events("remote.docker_op_result")
        self.assertEqual(len(results), 2)
        self.assertIs(results[1].detail["ok"], False)
        self.assertEqual(results[1].detail["error"], "no such container")

        self.assertEqual(len(await self._events("remote.docker_op_refused")), 0)
        await browser.close()
        await agent.close()

    async def test_a_refused_mutation_is_audited_as_refused(self):
        viewer = await _get(lambda: _user("val", Role.VIEWER))
        browser, agent, _ = await self.pair(viewer)
        await browser.send_json({"id": 1, "op": "restart",
                                 "args": {"container_name": "web"}})
        self.assertEqual((await browser.receive_json())["error"], "forbidden")
        rows = await self._events("remote.docker_op_refused")
        self.assertEqual(len(rows), 1)
        self.assertEqual(rows[0].username, "val")
        self.assertEqual(rows[0].target, "dock1")
        self.assertEqual(rows[0].detail["op"], "restart")
        self.assertEqual(rows[0].detail["reason"], "forbidden")
        self.assertEqual(len(await self._events("remote.docker_op")), 0)
        self.assertEqual(len(await self._events("remote.docker_op_result")), 0)
        await browser.close()
        await agent.close()

    async def test_a_rate_limited_mutation_is_audited_as_refused(self):
        operator = await _get(lambda: _user("op", Role.OPERATOR))
        browser, agent, _ = await self.pair(operator)
        await self.unlock(browser)
        with patch.object(docker_ws, "RATE_LIMIT_MUTATIONS", 1):
            await browser.send_json({"id": 1, "op": "restart",
                                     "args": {"container_name": "web"}})
            self.assertEqual((await agent.receive_json())["id"], 1)
            await browser.send_json({"id": 2, "op": "restart",
                                     "args": {"container_name": "web"}})
            self.assertEqual(await browser.receive_json(),
                             {"id": 2, "ok": False, "error": "rate limited"})
        rows = await self._events("remote.docker_op_refused")
        self.assertEqual(len(rows), 1)
        self.assertEqual(rows[0].detail["op"], "restart")
        self.assertEqual(rows[0].detail["reason"], "rate limited")
        await browser.close()
        await agent.close()

    async def test_audit_detail_never_carries_the_totp_the_auth_or_env_values(self):
        operator = await _get(lambda: _user("op", Role.OPERATOR))
        browser, agent, _ = await self.pair(operator)
        await self.unlock(browser)
        await browser.send_json({"id": 1, "op": "recreate",
                                 "args": {"container_name": "web",
                                          "env": {"TOP_SECRET": "hunter2"},
                                          "totp": "123456"}})
        frame = await agent.receive_json()
        # The agent still gets the real args: sanitizing is only for the audit.
        self.assertEqual(frame["args"], {"container_name": "web",
                                         "env": {"TOP_SECRET": "hunter2"},
                                         "totp": "123456"})
        rows = await self._events("remote.docker_op")
        self.assertEqual(len(rows), 1)
        self.assertEqual(rows[0].detail["args"], {"container_name": "web"})

        await agent.send_json({"id": 1, "ok": True, "data": {}})
        self.assertIsNotNone(await browser.receive_json())
        blob = await self._docker_detail_blob()
        for needle in ("hunter2", "123456", "totp", "auth", "env", "sig"):
            self.assertNotIn(needle, blob)
        await browser.close()
        await agent.close()

    async def test_a_reveal_is_audited_as_reveal_env_without_the_totp(self):
        admin = await _get(lambda: _user("root", Role.ADMIN))
        secret = await _get(lambda: _enroll_totp(admin))
        code = generate_totp(secret)
        browser, agent, _ = await self.pair(admin)
        await browser.send_json({"id": 1, "op": "inspect", "kind": "container",
                                 "ref": "web", "reveal_env": True, "totp": code})
        frame = await agent.receive_json()
        self.assertTrue(frame["reveal_env"])
        self.assertNotIn("totp", frame)

        rows = await self._events("remote.docker_op")
        self.assertEqual(len(rows), 1)
        self.assertEqual(rows[0].username, "root")
        self.assertEqual(rows[0].detail["op"], "reveal_env")
        self.assertEqual(rows[0].detail["args"], {"kind": "container", "ref": "web"})
        blob = await self._docker_detail_blob()
        for needle in (code, "totp", "auth", "sig"):
            self.assertNotIn(needle, blob)
        await browser.close()
        await agent.close()


class AbandonedRequestTests(_DockerSocketCase):
    async def test_an_answer_after_the_asker_left_is_not_handed_to_another_browser(self):
        left = await _get(lambda: _user("val", Role.VIEWER))
        stayed = await _get(lambda: _user("kim", Role.VIEWER))
        a, agent, _ = await self.pair(left)
        b = await self.browser(stayed)
        self.assertTrue(await b.answered())

        await a.send_json({"id": 1, "op": "list"})
        self.assertEqual((await agent.receive_json())["id"], 1)
        await a.close()

        # The answer to a's list is still owed, so b's id 1 must not ride the
        # same number: the reply would land on the wrong socket.
        await b.send_json({"id": 1, "op": "list"})
        second = await agent.receive_json()
        self.assertNotEqual(second["id"], 1)

        await agent.send_json({"id": 1, "ok": True, "data": "for-a"})
        self.assertIsNone(await b.receive_json(timeout=0.3))
        await agent.send_json({"id": second["id"], "ok": True, "data": "for-b"})
        self.assertEqual(await b.receive_json(), {"id": 1, "ok": True, "data": "for-b"})
        await b.close()
        await agent.close()

    async def test_a_stream_opened_after_the_asker_left_is_cancelled(self):
        left = await _get(lambda: _user("val", Role.VIEWER))
        stayed = await _get(lambda: _user("kim", Role.VIEWER))
        a, agent, _ = await self.pair(left)
        b = await self.browser(stayed)
        self.assertTrue(await b.answered())

        await a.send_json({"id": 1, "op": "events"})
        self.assertEqual((await agent.receive_json())["id"], 1)
        await a.close()
        await agent.send_json({"id": 1, "ok": True, "stream": "s1"})
        self.assertEqual(await agent.receive_json(), {"op": "cancel", "stream": "s1"})
        await agent.send_json({"stream": "s1", "event": {"from": "engine"}})
        self.assertIsNone(await b.receive_json(timeout=0.3))
        await b.close()
        await agent.close()


@requires_business
class AbandonedAuditTests(_DockerSocketCase):
    async def test_a_result_arriving_after_the_requester_left_is_still_written(self):
        from apps_business.audits.models import AuditEvent

        operator = await _get(lambda: _user("op", Role.OPERATOR))
        other = await _get(lambda: _user("kim", Role.VIEWER))
        a, agent, _ = await self.pair(operator)
        await self.unlock(a)
        b = await self.browser(other)
        self.assertTrue(await b.answered())

        await a.send_json({"id": 1, "op": "restart", "args": {"container_name": "web"}})
        self.assertEqual((await agent.receive_json())["id"], 1)
        await a.close()
        await agent.send_json({"id": 1, "ok": False, "error": "no such container"})

        # Nobody is answered on this path, so the row itself is the signal;
        # wait for the hub to write it instead of assuming it already did.
        results: list = []
        for _ in range(40):
            results = await _get(lambda: list(
                AuditEvent.objects.filter(action="remote.docker_op_result")
                .order_by("created_at")))
            if results:
                break
            await _sleep(0.05)
        self.assertEqual(len(results), 1)
        self.assertEqual(results[0].username, "op")
        self.assertEqual(results[0].detail["op"], "restart")
        self.assertIs(results[0].detail["ok"], False)
        self.assertEqual(results[0].detail["error"], "no such container")
        self.assertIsNone(await b.receive_json(timeout=0.3))
        await b.close()
        await agent.close()


class AccessTests(_DockerSocketCase):
    """What was true when the socket opened is asked again while it is open."""

    async def _sign_out(self, user):
        from importlib import import_module
        store = import_module(settings.SESSION_ENGINE).SessionStore

        await _get(lambda: store(self.cookie.partition("=")[2]).delete())

    async def _open(self, role=Role.OPERATOR):
        self.user = await _get(lambda: _user("op", role))
        self.cookie = await _get(lambda: self.cookie_for(self.user))
        browser = await self.browser(self.user, cookie=self.cookie)
        self.assertTrue(await browser.answered())
        agent = await self.agent(await self.created_session())
        self.assertTrue(await agent.answered())
        return browser, agent

    async def _code(self, browser):
        for _ in range(60):
            for event in browser._wire.sent:
                if event.get("type") == "websocket.close":
                    return event.get("code")
            await _sleep(0.05)
        return None

    async def test_signing_out_or_losing_the_host_closes_the_socket(self):
        with patch.object(docker_ws, "SIGNIN_CHECK_SECONDS", 0.2):
            browser, agent = await self._open()
            await self._sign_out(self.user)
            self.assertEqual(await self._code(browser), 4401)
            await agent.close()
            docker_ws.reset_for_tests()
            again = await self.browser(self.user)
            self.assertTrue(await again.answered())
            with patch.object(docker_ws.scoping, "host_in_scope", return_value=False):
                self.assertEqual(await self._code(again), 4404)

    async def test_a_privileged_frame_is_judged_by_who_the_user_is_now(self):
        restart = {"op": "restart", "args": {"container_name": "web"}}
        browser, agent = await self._open()
        await self.unlock(browser)
        await browser.send_json({"id": 1, **restart})
        self.assertEqual((await agent.receive_json())["id"], 1)
        await _get(lambda: type(self.user.profile).objects.filter(
            pk=self.user.profile.pk).update(role=Role.VIEWER))
        await browser.send_json({"id": 2, **restart})
        self.assertEqual(await browser.receive_json(), {"id": 2, "ok": False, "error": "forbidden"})
        await _get(lambda: type(self.user.profile).objects.filter(
            pk=self.user.profile.pk).update(role=Role.OPERATOR))
        await self._sign_out(self.user)
        await browser.send_json({"id": 3, **restart})
        self.assertEqual(await browser.receive_json(), {"id": 3, "ok": False, "error": "forbidden"})
        self.assertIsNone(await agent.receive_json(timeout=0.3))
        await browser.close()
        await agent.close()


class FairShareTests(_DockerSocketCase):
    async def test_one_browser_may_not_take_all_the_streams_or_requests(self):
        viewer = await _get(lambda: _user("val", Role.VIEWER))
        browser, agent, _ = await self.pair(viewer)
        with patch.object(docker_ws, "MAX_STREAMS_EACH", 1), \
                patch.object(docker_ws, "MAX_UNANSWERED", 2):
            await browser.send_json({"id": 1, "op": "events"})
            await agent.receive_json()
            await agent.send_json({"id": 1, "ok": True, "stream": "s1"})
            await browser.receive_json()
            await browser.send_json({"id": 2, "op": "events"})
            self.assertEqual((await browser.receive_json())["error"], "at most 1 streams at once")
            # the agent ended it, so there is room again
            await agent.send_json({"stream": "s1", "ok": False, "error": "gone"})
            self.assertEqual((await browser.receive_json())["error"], "gone")
            for frame_id in (3, 4, 5):
                await browser.send_json({"id": frame_id, "op": "list"})
            self.assertEqual(await browser.receive_json(),
                             {"id": 5, "ok": False, "error": "too many requests at once"})
        await browser.close()
        await agent.close()

    async def test_a_followed_log_and_an_unanswered_stream_hold_a_place(self):
        viewer = await _get(lambda: _user("val", Role.VIEWER))
        browser, agent, _ = await self.pair(viewer)
        follow = {"op": "logs", "ref": "web", "follow": True}
        with (patch.object(docker_ws, "MAX_STREAMS_EACH", 2),
              patch.object(docker_ws, "_logs_refusal", return_value=None)):
            for frame_id, frame in enumerate((follow, {"op": "events"}, follow), 1):
                await browser.send_json({"id": frame_id, **frame})
            self.assertEqual(await browser.receive_json(),
                             {"id": 3, "ok": False, "error": "at most 2 streams at once"})
            await agent.receive_json()
            await agent.receive_json()
            await agent.send_json({"id": 1, "ok": False, "error": "no"})  # frees its place
            await browser.receive_json()
            await browser.send_json({"id": 4, **follow})
            self.assertEqual((await agent.receive_json())["id"], 4)
        await browser.close()
        await agent.close()

    async def test_a_browser_that_stopped_reading_is_let_go(self):
        for limit, value in (("MAX_UNREAD", 3), ("MAX_UNREAD_BYTES", 30)):
            browser = docker_ws._Browser(None, None)
            with patch.object(docker_ws, limit, value):
                for number in range(9):
                    browser.put({"n": number})
            self.assertTrue(browser.stuck.is_set())
            self.assertTrue(browser.out.empty())

    async def test_a_socket_blocked_in_a_send_still_ends(self):
        import asyncio

        viewer = await _get(lambda: _user("val", Role.VIEWER))
        cookie = await _get(lambda: self.cookie_for(viewer))
        connects = [{"type": "websocket.connect"}]

        async def receive():
            return connects.pop() if connects else await asyncio.Event().wait()

        async def send(event):
            if event["type"] == "websocket.send":
                await asyncio.Event().wait()

        scope = {"headers": [(b"cookie", cookie.encode()), (b"origin", b"http://testserver"),
                             (b"host", b"testserver")], "client": ("127.0.0.1", 1), "scheme": "ws"}
        with patch.object(docker_ws, "MAX_UNREAD", 3):
            socket = asyncio.create_task(docker_ws.docker_socket(scope, receive, send, self.host.id))
            await self.created_session()
            await _sleep(0.2)
            (hub,) = docker_ws._STATE.hubs.values()
            (browser,) = hub.browsers
            for number in range(9):
                browser.put({"n": number})
                await _sleep(0)
            await asyncio.wait_for(socket, 5)
        self.assertEqual(hub.browsers, set())

    async def test_a_browser_gone_before_it_was_accepted_does_not_hold_the_session(self):
        viewer = await _get(lambda: _user("val", Role.VIEWER))
        cookie = await _get(lambda: self.cookie_for(viewer))

        async def receive():
            return {"type": "websocket.connect"}

        async def send(_event):
            raise OSError("gone")

        scope = {"headers": [(b"cookie", cookie.encode()), (b"origin", b"http://testserver"),
                             (b"host", b"testserver")], "client": ("127.0.0.1", 1), "scheme": "ws"}
        with self.assertRaises(OSError):
            await docker_ws.docker_socket(scope, receive, send, self.host.id)
        await _sleep(0.6)
        self.assertEqual(docker_ws._STATE.hubs, {})


class HeartbeatTests(_DockerSocketCase):
    async def test_the_beat_sweep_leaves_a_live_docker_session_alone(self):
        from datetime import timedelta

        from apps.remote import tasks

        viewer = await _get(lambda: _user("val", Role.VIEWER))
        with patch.object(docker_ws, "SIGNIN_CHECK_SECONDS", 0.2):
            browser, agent, session = await self.pair(viewer)
            # The hub beats once a second, on the pop timeout, so the waits
            # below are comfortably longer than one beat.
            await _sleep(1.5)     # several heartbeats have gone by
            stale = now() - timedelta(seconds=400)
            await _get(lambda: RemoteSession.objects.filter(pk=session.pk).update(
                opened_at=stale, last_seen=stale))
            await _sleep(1.5)     # the heartbeat retouches the aged row
            closed = await _get(lambda: tasks._sweep(
                now(), tasks.HEARTBEAT_STALE_SECONDS,
                tasks.ANSWER_GRACE_SECONDS, tasks.HARD_LIMIT_GRACE_SECONDS))
            self.assertEqual(closed, 0)
            row = await _get(lambda: RemoteSession.objects.get(pk=session.pk))
            self.assertEqual(row.state, RemoteSession.State.OPEN)
        await browser.close()
        await agent.close()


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
