"""fetch_file (issue #98 phase 1): the agent pulls a staged file through a
one-time ticket in chunks, verifies the SHA-256, and writes it atomically.

The HTTP helper is mocked — no network, no server — and the destination is a
temp folder, so the assertions are about what lands on disk and what does
not: never a half-written file at the destination, never a temp file left
behind.
"""
import hashlib
import os
import stat
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import MagicMock, patch

import tests._safety_net

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

# isort: split
from vigil_agent import client, executor
from vigil_agent.actions import filetransfer
from vigil_agent.config import AgentConfig

TICKET = "6f1b2c3d-4e5f-4a6b-8c7d-9e0f1a2b3c4d"
CONFIG = AgentConfig(server_url="http://127.0.0.1:1", agent_token="t" * 40,
                     allowlist={"fetch_file"})

DATA = bytes(range(256)) * 4  # 1 KiB


def _sha(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _params(**over) -> dict:
    params = {
        "ticket_id": TICKET,
        "sha256": _sha(DATA),
        "size": len(DATA),
        "dest": "",  # filled by each test
        "chunk_bytes": 400,  # three chunks: 0-399, 400-799, 800-1023
    }
    params.update(over)
    return params


def _fake_http(body: bytes):
    """An HTTP helper answering Range requests the way the server does."""

    def fetch(config, ticket, start, end):
        assert ticket == TICKET
        return body[start:end + 1]

    return fetch


class FetchFileTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)

    def tearDown(self):
        self.tmp.cleanup()

    def _fetch(self, params, body=DATA):
        params = dict(params)
        if not params.get("dest"):
            params["dest"] = str(self.root / "payload.bin")
        with patch.object(client, "fetch_file_chunk", side_effect=_fake_http(body)) as http:
            out = executor.execute_action("fetch_file", params, CONFIG)
        return out, http

    def test_three_chunks_land_as_one_file(self):
        dest = self.root / "payload.bin"
        out, http = self._fetch(_params(dest=str(dest)))
        self.assertEqual(dest.read_bytes(), DATA)
        self.assertEqual(http.call_args_list[0].args[2:], (0, 399))
        self.assertEqual(http.call_args_list[-1].args[2:], (800, len(DATA) - 1))
        self.assertEqual(http.call_count, 3)
        self.assertEqual(out.data["path"], str(dest))
        self.assertEqual(out.data["bytes"], len(DATA))
        self.assertEqual(out.data["sha256"], _sha(DATA))
        self.assertIn(str(dest), str(out))

    def test_no_temp_file_survives(self):
        self._fetch(_params())
        self.assertEqual([p.name for p in self.root.iterdir()], ["payload.bin"])

    def test_a_stalled_transfer_leaves_nothing_at_the_destination(self):
        def broken(config, ticket, start, end):
            if start >= 400:
                raise RuntimeError("uplink dropped")
            return DATA[start:end + 1]

        dest = self.root / "payload.bin"
        with patch.object(client, "fetch_file_chunk", side_effect=broken):
            with self.assertRaises(Exception):
                filetransfer._fetch_file(_params(dest=str(dest)), CONFIG)
        self.assertFalse(dest.exists())
        self.assertEqual(list(self.root.iterdir()), [])

    def test_a_hash_mismatch_leaves_no_file(self):
        dest = self.root / "payload.bin"
        tampered = bytearray(DATA)
        tampered[500] ^= 0xFF
        with patch.object(client, "fetch_file_chunk", side_effect=_fake_http(bytes(tampered))):
            with self.assertRaisesRegex(ValueError, "sha256"):
                filetransfer._fetch_file(_params(dest=str(dest)), CONFIG)
        self.assertFalse(dest.exists())
        self.assertEqual(list(self.root.iterdir()), [])

    def test_mode_is_applied_after_the_replace(self):
        dest = self.root / "payload.bin"
        self._fetch(_params(dest=str(dest), mode="0640"))
        self.assertEqual(stat.S_IMODE(os.stat(dest).st_mode), 0o640)

    def test_sensitive_destinations_are_refused(self):
        for bad in ("/etc/shadow", "/etc/sudoers"):
            with self.subTest(bad), self.assertRaisesRegex(ValueError, "sensitive"):
                filetransfer._fetch_file(_params(dest=bad), CONFIG)

    def test_malformed_params_are_refused_before_any_request(self):
        bad = {
            "ticket_id": "not-a-ticket",
            "sha256": "deadbeef",
            "size": "1024",
        }
        for key, value in bad.items():
            with self.subTest(key), patch.object(client, "fetch_file_chunk") as http:
                with self.assertRaises(ValueError):
                    filetransfer._fetch_file(_params(**{key: value}), CONFIG)
                http.assert_not_called()

    def test_size_beyond_the_ceiling_is_refused(self):
        with patch.object(client, "fetch_file_chunk") as http:
            with self.assertRaises(ValueError):
                filetransfer._fetch_file(_params(size=2 * 1024 ** 3 + 1), CONFIG)
            http.assert_not_called()


class ClientStreamTests(unittest.TestCase):
    """The helper's own defence: a server (or a relay in front of one) that
    streams past the piece it was asked for must be cut off while reading,
    not after the whole body is buffered — the shape fetch_stack_source
    already holds itself to."""

    def test_a_lying_stream_is_stopped_at_the_chunk_ceiling(self):
        class _Resp:
            status_code = 206

            def __enter__(self):
                return self

            def __exit__(self, *exc):
                return False

            def iter_content(self, _size):
                while True:
                    yield b"0" * (1024 * 1024)

        with patch.object(client.requests, "get", return_value=_Resp()):
            with self.assertRaisesRegex(RuntimeError, "chunk"):
                client.fetch_file_chunk(CONFIG, TICKET, 0, 399)


class ClientRequestTests(unittest.TestCase):
    """A ticket is redeemed with this host's own signed headers, like every
    other request the agent makes."""

    def _sent(self, call, resp):
        with patch.object(client, "_auth_headers", return_value={"X-Signed": "1"}), \
             patch.object(client.requests, "get", return_value=resp) as get:
            call()
        return get.call_args.kwargs["headers"]

    def test_a_chunk_asks_for_its_range_with_the_agents_headers(self):
        resp = MagicMock(status_code=206)
        resp.__enter__.return_value = resp
        resp.iter_content.return_value = [b"0" * 400]
        sent = self._sent(lambda: client.fetch_file_chunk(CONFIG, TICKET, 0, 399), resp)
        self.assertEqual(sent, {"Range": "bytes=0-399", "X-Signed": "1"})

    def test_dns_tokens_are_fetched_with_the_agents_headers(self):
        resp = MagicMock(status_code=200)
        resp.json.return_value = {"dns": {}}
        sent = self._sent(lambda: client.fetch_edge_dns(CONFIG, TICKET), resp)
        self.assertEqual(sent, {"X-Signed": "1"})


class RegistrationTests(unittest.TestCase):
    def test_fetch_file_is_a_real_dispatched_action(self):
        self.assertIs(executor._HANDLERS["fetch_file"], filetransfer._fetch_file)

    def test_fetch_file_is_allowlistable_and_advertised(self):
        from vigil_agent import features
        from vigil_agent.config import _ALL_ACTIONS
        self.assertIn("fetch_file", _ALL_ACTIONS)
        self.assertIn("file_transfer", features.FEATURES)


if __name__ == "__main__":
    unittest.main()
