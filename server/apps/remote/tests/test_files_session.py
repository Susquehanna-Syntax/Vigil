"""The ``files`` session kind (98.3): who may open one, and what its frames do.

The browser side of the live file browser is the session WebSocket the shell
already owns — this file tests the parts the server owns: the ticket kind, the
checks at creation (a host that cannot browse must be refused *before* a frame
moves), the 64 KiB frame ceiling, and the ``send`` op, which is the one thing
here with a side effect and so the one thing that mints a phase 2 pull ticket
and leaves an audit row. The truncation flag and the agent's own sensitive-path
refusals travel here as reply frames: the fake agent answers as the real
handler does (its behaviour, proven against the real module in
``agent/tests/test_files_session.py``) and the relay must carry them untouched.
"""

from types import SimpleNamespace

from django.test import TestCase, override_settings
from rest_framework.test import APIClient

from apps.accounts.models import Role
from apps.filetransfer.models import FileTicket
from apps.hosts.models import Host
from vigil.signing import agent_fingerprint, get_public_key_b64

from vigil.testsupport import require_business_module

require_business_module()

from .. import bus
from ..models import RemoteSession
from ..tickets import KINDS, make_ticket, verify_ticket
from .test_start import enroll_totp, make_user
from .test_ws import _SocketCase, _get

TOKEN = "a" * 64


def _fake_session(kind):
    return SimpleNamespace(
        id="11111111-2222-3333-4444-555555555555",
        host_id="66666666-7777-8888-9999-000000000000",
        kind=kind, container="", nonce="ab" * 16,
        host=SimpleNamespace(token_fingerprint=agent_fingerprint(TOKEN)))


class FilesTicketTests(TestCase):
    def test_a_files_ticket_verifies(self):
        session = _fake_session("files")
        body = verify_ticket(make_ticket(session), get_public_key_b64(), TOKEN)
        self.assertEqual(body["kind"], "files")
        self.assertIn("files", KINDS)


def _post_sessions(client, host, kind, code):
    return client.post("/api/v1/sessions/",
                       {"host": str(host.id), "kind": kind, "totp": code},
                       format="json")


@override_settings(VIGIL_SESSION_BUS="memory")
class FilesStartTests(TestCase):
    """Creation checks in _start()'s order, each before any frame moves."""

    def setUp(self):
        bus.reset()
        self.client = APIClient()
        self.host = Host.objects.create(
            hostname="files-host", agent_token=TOKEN, status=Host.Status.ONLINE,
            mode=Host.Mode.MANAGED, agent_allow_remote_shell=True,
            agent_features=["file_browse", "file_pull", "file_transfer"])
        self.admin = make_user("files-root", Role.ADMIN)
        self.client.force_authenticate(self.admin)

    def wake(self):
        return bus.peek(bus.WAKE_KEY.format(host_id=self.host.id))

    def test_an_enabled_host_gets_a_files_session(self):
        res = _post_sessions(self.client, self.host, "files", enroll_totp(self.admin))
        self.assertEqual(res.status_code, 201, res.data)
        self.assertEqual(res.data["kind"], "files")
        session = RemoteSession.objects.get(pk=res.data["id"])
        self.assertEqual(session.kind, "files")
        queued = self.wake()
        self.assertEqual(len(queued), 1)
        self.assertEqual(queued[0]["kind"], "files")

    def test_a_host_without_the_feature_is_refused_before_any_frame(self):
        self.host.agent_features = ["file_transfer"]
        self.host.save(update_fields=["agent_features"])
        res = _post_sessions(self.client, self.host, "files", enroll_totp(self.admin))
        self.assertEqual(res.status_code, 409, res.data)
        self.assertIn("file", res.data["error"])
        self.assertEqual(self.wake(), [])

    def test_a_host_without_the_shell_opt_in_is_refused(self):
        self.host.agent_allow_remote_shell = False
        self.host.save(update_fields=["agent_allow_remote_shell"])
        res = _post_sessions(self.client, self.host, "files", enroll_totp(self.admin))
        self.assertEqual(res.status_code, 409, res.data)
        self.assertEqual(res.data["opt_in"], "allow_remote_shell")
        self.assertEqual(self.wake(), [])


async def _until(conn, pred, timeout=5.0):
    """The next frame *pred* accepts; None if the socket dies first."""
    import asyncio
    loop = asyncio.get_running_loop()
    deadline = loop.time() + timeout
    while True:
        remaining = deadline - loop.time()
        if remaining <= 0:
            return None
        frame = await conn.receive_json(remaining)
        if frame is None:
            return None
        if pred(frame):
            return frame


@override_settings(VIGIL_SESSION_BUS="memory")
class FilesSocketTests(_SocketCase):
    """One browser, one agent, one ``files`` session: what crosses, what does
    not, and what ``send`` leaves behind."""

    def setUp(self):
        super().setUp()
        # A TransactionTestCase flushes the migration's global site; the task
        # permission check behind a send needs it, as production always has it.
        from apps_business.sites.models import Site

        Site.objects.get_or_create(is_global=True, defaults={"name": "Global", "slug": "global"})
        self.host.agent_features = ["file_browse", "file_pull", "file_transfer"]
        self.host.save(update_fields=["agent_features"])
        self.session.kind = RemoteSession.Kind.FILES
        self.session.save(update_fields=["kind"])

    async def pair(self):
        browser = await self.browser()
        agent = await self.agent()
        self.assertTrue(await agent.answered())
        self.assertTrue(await browser.answered())
        return browser, agent

    async def test_a_list_request_reaches_the_agent_and_the_reply_the_browser(self):
        browser, agent = await self.pair()
        await browser.send_json({"id": 1, "op": "list", "path": "/etc"})
        self.assertEqual(await agent.receive_json(),
                         {"id": 1, "op": "list", "path": "/etc"})
        await agent.send_json({"id": 1, "ok": True,
                               "data": {"path": "/etc", "entries": [],
                                        "truncated": False}})
        reply = await _until(browser, lambda f: f.get("id") == 1)
        self.assertIsNotNone(reply)
        self.assertTrue(reply["ok"])
        self.assertEqual(reply["data"]["path"], "/etc")

    async def test_a_truncated_list_reply_is_carried_to_the_browser_untouched(self):
        # A 300-entry directory answers with 200 entries and the flag set —
        # the page must see the flag exactly as the handler sent it.
        browser, agent = await self.pair()
        await browser.send_json({"id": 1, "op": "list", "path": "/var/log"})
        await agent.receive_json()
        await agent.send_json({"id": 1, "ok": True,
                               "data": {"path": "/var/log",
                                        "entries": [{"name": f"f{n:03d}", "type": "file",
                                                     "size": 1, "mtime": 0, "mode": 384}
                                                    for n in range(200)],
                                        "truncated": True}})
        reply = await _until(browser, lambda f: f.get("id") == 1)
        self.assertIsNotNone(reply)
        self.assertTrue(reply["data"]["truncated"])
        self.assertEqual(len(reply["data"]["entries"]), 200)

    async def test_a_sensitive_path_error_reaches_the_browser(self):
        browser, agent = await self.pair()
        await browser.send_json({"id": 1, "op": "stat", "path": "/etc/shadow"})
        await agent.receive_json()
        await agent.send_json({"id": 1, "ok": False,
                               "error": "refusing to read sensitive file: /etc/shadow"})
        reply = await _until(browser, lambda f: f.get("id") == 1)
        self.assertIsNotNone(reply)
        self.assertFalse(reply["ok"])
        self.assertIn("sensitive", reply["error"])

    async def test_an_oversized_frame_is_refused_before_the_agent(self):
        browser, agent = await self.pair()
        await browser.send_json({"id": 2, "op": "list", "path": "/",
                                 "pad": "x" * (70 * 1024)})
        reply = await _until(browser, lambda f: f.get("id") == 2)
        self.assertIsNotNone(reply)
        self.assertFalse(reply["ok"])
        self.assertIn("KiB", reply["error"])
        self.assertIsNone(await agent.receive_json(timeout=0.5))

    async def test_a_send_mints_a_pull_ticket_and_audits(self):
        browser, agent = await self.pair()
        await browser.send_json({"id": 3, "op": "send", "path": "/var/log/app.log"})
        frame = await agent.receive_json()
        self.assertIsNotNone(frame)
        self.assertEqual(frame["op"], "send")
        self.assertEqual(frame["path"], "/var/log/app.log")
        ticket = await _get(lambda: FileTicket.objects.get())
        self.assertEqual(frame["ticket_id"], str(ticket.id))
        self.assertEqual(ticket.direction, FileTicket.Direction.PULL)
        self.assertIsNone(ticket.staged)
        self.assertEqual(ticket.dest, "/var/log/app.log")
        self.assertEqual(ticket.host_id, self.host.id)
        self.assertTrue(frame["size_limit"] > 0)
        self.assertTrue(frame["chunk_bytes"] > 0)
        self.assertEqual(await _get(lambda: self.audits("remote.files_send").count()), 1)

    async def test_a_send_to_an_escaping_path_is_refused_without_a_ticket(self):
        browser, agent = await self.pair()
        await browser.send_json({"id": 4, "op": "send", "path": "../secret"})
        reply = await _until(browser, lambda f: f.get("id") == 4)
        self.assertIsNotNone(reply)
        self.assertFalse(reply["ok"])
        self.assertEqual(await _get(FileTicket.objects.count), 0)
        self.assertEqual(await _get(lambda: self.audits("remote.files_send").count()), 0)
        self.assertIsNone(await agent.receive_json(timeout=0.5))

    async def test_a_send_by_an_operator_is_refused_without_a_ticket(self):
        # Browsing rides the shell's permission; getting a file back is an
        # admin's, as it is on the pull endpoint.
        from apps.accounts.models import UserProfile

        await _get(lambda: UserProfile.objects.filter(user=self.user)
                   .update(role=Role.OPERATOR))
        browser, agent = await self.pair()
        await browser.send_json({"id": 6, "op": "send", "path": "/var/log/app.log"})
        reply = await _until(browser, lambda f: f.get("id") == 6)
        self.assertIsNotNone(reply)
        self.assertFalse(reply["ok"])
        self.assertIn("administrator", reply["error"])
        self.assertEqual(await _get(FileTicket.objects.count), 0)
        self.assertIsNone(await agent.receive_json(timeout=0.5))

    async def test_a_send_to_a_host_out_of_task_scope_is_refused(self):
        from unittest.mock import patch

        from django.http import HttpResponse

        browser, agent = await self.pair()
        with patch("apps.tasks.authz.run_denied", return_value=HttpResponse(status=403)):
            await browser.send_json({"id": 7, "op": "send", "path": "/var/log/app.log"})
            reply = await _until(browser, lambda f: f.get("id") == 7)
        self.assertIsNotNone(reply)
        self.assertFalse(reply["ok"])
        self.assertIn("may not run tasks", reply["error"])
        self.assertEqual(await _get(FileTicket.objects.count), 0)

    async def test_a_send_without_the_pull_feature_is_refused(self):
        self.host.agent_features = ["file_browse"]
        await _get(lambda: self.host.save(update_fields=["agent_features"]))
        browser, agent = await self.pair()
        await browser.send_json({"id": 5, "op": "send", "path": "/etc/hosts"})
        reply = await _until(browser, lambda f: f.get("id") == 5)
        self.assertIsNotNone(reply)
        self.assertFalse(reply["ok"])
        self.assertEqual(await _get(FileTicket.objects.count), 0)
        self.assertIsNone(await agent.receive_json(timeout=0.5))


@override_settings(VIGIL_SESSION_BUS="memory")
class FilesCloseTests(_SocketCase):
    def setUp(self):
        super().setUp()
        self.session.kind = RemoteSession.Kind.FILES
        self.session.save(update_fields=["kind"])

    async def test_closing_the_browser_ends_the_session(self):
        browser = await self.browser()
        agent = await self.agent()
        self.assertTrue(await agent.answered())
        await browser.close()
        ended = await _until(agent, lambda f: f.get("t") == "close")
        self.assertIsNotNone(ended)
