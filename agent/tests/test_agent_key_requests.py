"""The agent sends its key with register and check-in (issue #66, phase 66.1).

One keypair per machine, generated on first use in ``data_dir`` and never sent
as anything but its public half. Both calls carry it because both have a job to
do: registration enrols the key with a new host row, and every later check-in is
the only way a host that enrolled before keys existed can get one (the server's
enrolment rule accepts it exactly once).

A request whose key file cannot be read sends none rather than failing: an agent
that stops reporting metrics is a monitoring outage, and the server keeps
whatever key it already had either way.
"""
import base64
import hashlib
import stat
import tempfile
import unittest
from pathlib import Path
from unittest import mock

import tests._safety_net  # noqa: F401 — the guard, even when this file is run or imported on its own

# isort: split
from vigil_agent import client
from vigil_agent.agentkey import AGENT_KEY_FILENAME, key_id
from vigil_agent.config import AgentConfig

TOKEN = "t" * 64


class _Sent(unittest.TestCase):
    """Client calls with the HTTP layer replaced, so nothing leaves this host."""

    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.dir = Path(tmp.name)
        self.config = AgentConfig(server_url="https://srv.example.com",
                                  agent_token=TOKEN, data_dir=self.dir)

    def send(self, fn, *args, **kwargs):
        response = mock.Mock(status_code=200)
        response.json.return_value = {"id": "h1", "status": "pending"}
        with mock.patch.object(client.requests, "post", return_value=response) as post:
            fn(*args, **kwargs)
        self.assertEqual(post.call_count, 1)
        return post.call_args.kwargs["json"]


class RegisterCarriesTheKeyTests(_Sent):
    def test_register_sends_the_public_key_and_its_id(self):
        body = self.send(client.register, self.config)
        key_file = self.dir / AGENT_KEY_FILENAME
        self.assertTrue(key_file.exists(), "register should have made this agent a key")
        self.assertEqual(len(base64.b64decode(body["public_key"], validate=True)), 32)
        self.assertEqual(body["key_id"], key_id(base64.b64decode(body["public_key"])))

    def test_no_private_material_is_in_the_body(self):
        seed = self._seed_after_register()
        body_text = str(self.send(client.register, self.config))
        self.assertNotIn(seed.hex(), body_text)
        self.assertNotIn(base64.b64encode(seed).decode(), body_text)

    def test_the_generated_key_is_0600_where_mode_bits_exist(self):
        self.send(client.register, self.config)
        mode = stat.S_IMODE((self.dir / AGENT_KEY_FILENAME).stat().st_mode)
        self.assertFalse(mode & (stat.S_IRWXG | stat.S_IRWXO))

    def _seed_after_register(self) -> bytes:
        self.send(client.register, self.config)
        return (self.dir / AGENT_KEY_FILENAME).read_bytes()


class CheckinCarriesTheKeyTests(_Sent):
    def setUp(self):
        super().setUp()
        # The host enrols first, the way an install does.
        self.registered = self.send(client.register, self.config)

    def test_checkin_sends_the_same_key_register_sent(self):
        body = self.send(client.checkin, self.config, [])
        self.assertEqual(body["public_key"], self.registered["public_key"])
        self.assertEqual(body["key_id"], self.registered["key_id"])

    def test_checkin_carries_no_private_material(self):
        seed = (self.dir / AGENT_KEY_FILENAME).read_bytes()
        body_text = str(self.send(client.checkin, self.config, []))
        self.assertNotIn(seed.hex(), body_text)
        self.assertNotIn(base64.b64encode(seed).decode(), body_text)

    def test_the_key_id_is_what_the_server_derives_from_the_key(self):
        """Both sides compute the id independently over the same 32 bytes; if
        they disagreed, every signature from 66.2 on would be unverifiable."""
        body = self.send(client.checkin, self.config, [])
        raw = base64.b64decode(body["public_key"])
        self.assertEqual(body["key_id"], hashlib.sha256(raw).hexdigest()[:16])

    def test_a_key_written_before_this_release_is_used_not_replaced(self):
        first = self.send(client.checkin, self.config, [])
        second = self.send(client.checkin, self.config, [])
        self.assertEqual(second["public_key"], first["public_key"])

    def test_a_broken_key_file_sends_no_key_and_still_reports(self):
        """The agent's own guard: whatever the key file does wrong, the check-in
        goes out without a key and monitoring stays up."""
        (self.dir / AGENT_KEY_FILENAME).write_bytes(b"truncated")
        with self.assertLogs(client.logger.name, level="WARNING") as logs:
            body = self.send(client.checkin, self.config, [])
        self.assertNotIn("public_key", body)
        self.assertNotIn("key_id", body)
        self.assertIn("signing key", " ".join(logs.output))


if __name__ == "__main__":
    unittest.main()
