"""fetch_file (issue #98 phase 1): the agent pulls a staged file through a
one-time ticket in chunks, verifies the SHA-256, and writes it atomically.

The HTTP helper is mocked — no network, no server — and the destination is a
temp folder, so the assertions are about what lands on disk and what does
not: never a half-written file at the destination, never a temp file left
behind.

Phase 2 adds upload_file: the same chunking in the opposite direction, with
the tests for it below the fetch tests.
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
UPLOAD_CONFIG = AgentConfig(server_url="http://127.0.0.1:1", agent_token="t" * 40,
                            allowlist={"upload_file"})

SIZE_LIMIT_MAX = 25 * 1024 * 1024


def _upload_params(**over) -> dict:
    params = {"path": "", "ticket_id": TICKET, "chunk_bytes": 400}
    params.update(over)
    return params


class _Putter:
    """Records upload_file_chunk calls the way the client would make them."""

    def __init__(self):
        self.calls = []

    def __call__(self, config, ticket, start, end, total, data, sha256=None):
        self.calls.append({"ticket": ticket, "range": (start, end, total),
                           "data": data, "sha256": sha256})
        return {"received": end + 1, "total": total}


class UploadFileTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)
        self.src = self.root / "app.log"

    def tearDown(self):
        self.tmp.cleanup()

    def _upload(self, params, config=UPLOAD_CONFIG):
        putter = _Putter()
        with patch.object(client, "upload_file_chunk", side_effect=putter):
            out = executor.execute_action("upload_file", params, config)
        return out, putter

    def _write(self, data: bytes, name="app.log") -> Path:
        path = self.root / name
        path.write_bytes(data)
        return path

    def test_chunks_are_uploaded_in_order(self):
        src = self._write(DATA)
        out, putter = self._upload(_upload_params(path=str(src)))
        self.assertEqual([c["range"] for c in putter.calls],
                         [(0, 399, 1024), (400, 799, 1024), (800, 1023, 1024)])
        self.assertEqual(b"".join(c["data"] for c in putter.calls), DATA)
        self.assertEqual({c["ticket"] for c in putter.calls}, {TICKET})
        self.assertEqual(out.data, {"path": str(src), "bytes": len(DATA),
                                    "sha256": _sha(DATA)})

    def test_the_sha_header_travels_only_on_the_final_chunk(self):
        src = self._write(DATA)
        _, putter = self._upload(_upload_params(path=str(src)))
        self.assertIsNone(putter.calls[0]["sha256"])
        self.assertIsNone(putter.calls[1]["sha256"])
        self.assertEqual(putter.calls[-1]["sha256"], _sha(DATA))

    def test_one_chunk_file_still_carries_the_sha(self):
        src = self._write(b"short")
        _, putter = self._upload(_upload_params(path=str(src)))
        self.assertEqual(len(putter.calls), 1)
        self.assertEqual(putter.calls[0]["range"], (0, 4, 5))
        self.assertEqual(putter.calls[0]["sha256"], _sha(b"short"))

    def test_sensitive_reads_are_refused(self):
        for bad in ("/etc/shadow", "/etc/sudoers"):
            with self.subTest(bad), patch.object(client, "upload_file_chunk") as put:
                with self.assertRaisesRegex(ValueError, "sensitive"):
                    filetransfer._upload_file(_upload_params(path=bad), UPLOAD_CONFIG)
                put.assert_not_called()

    def test_size_limit_over_the_ceiling_is_clamped_down(self):
        # A 25 MiB + 4 KiB file: asking for a 26 MiB limit must behave like
        # asking for the 25 MiB ceiling — refused, not uploaded.
        big = self.root / "big.log"
        with big.open("wb") as fh:
            for _ in range(26):
                fh.write(b"\0" * (1024 * 1024))
            fh.write(b"\0" * 4096)
        with patch.object(client, "upload_file_chunk") as put:
            with self.assertRaisesRegex(ValueError, "size_limit"):
                filetransfer._upload_file(
                    _upload_params(path=str(big), size_limit=26 * 1024 * 1024),
                    UPLOAD_CONFIG)
            put.assert_not_called()

    def test_size_limit_at_the_ceiling_lets_a_small_file_through(self):
        src = self._write(DATA)
        out, putter = self._upload(
            _upload_params(path=str(src), size_limit=26 * 1024 * 1024))
        self.assertEqual(out.data["bytes"], len(DATA))
        self.assertEqual(len(putter.calls), 3)

    def test_default_size_limit_is_10_mib(self):
        src = self._write(b"x" * 100)
        with patch.object(client, "upload_file_chunk") as put:
            with self.assertRaisesRegex(ValueError, "size_limit"):
                filetransfer._upload_file(
                    _upload_params(path=str(src), size_limit=64), UPLOAD_CONFIG)
            put.assert_not_called()
        self._upload(_upload_params(path=str(src)))  # default accepts 100 bytes
        # The default itself, not just an explicit limit: one byte over
        # 10 MiB is refused before the first request, although the clamped
        # ceiling would have allowed it.
        over = self._write(b"\0" * (10 * 1024 * 1024 + 1), name="over-default.log")
        with patch.object(client, "upload_file_chunk") as put:
            with self.assertRaisesRegex(ValueError, "size_limit"):
                filetransfer._upload_file(_upload_params(path=str(over)), UPLOAD_CONFIG)
            put.assert_not_called()

    def test_a_log_that_grows_meanwhile_is_sent_as_it_was(self):
        src = self._write(DATA)

        def grow(config, ticket, start, end, total, data, sha256=None):
            with src.open("ab") as fh:
                fh.write(b"one more line\n")
            sent.append((start, end, total, data, sha256))

        sent = []
        with patch.object(client, "upload_file_chunk", side_effect=grow):
            filetransfer._upload_file(_upload_params(path=str(src)), UPLOAD_CONFIG)
        self.assertEqual(b"".join(s[3] for s in sent), DATA)
        self.assertEqual(sent[-1][:3], (800, 1023, 1024))
        self.assertEqual(sent[-1][4], _sha(DATA))

    def _refused(self, path, config=UPLOAD_CONFIG, why="sensitive|private key|data directory|regular"):
        with patch.object(client, "upload_file_chunk") as put:
            with self.assertRaisesRegex(ValueError, why):
                filetransfer._upload_file(_upload_params(path=str(path)), config)
            put.assert_not_called()

    def test_private_keys_are_refused_wherever_they_are(self):
        self._refused(self._write(b"# mine\n-----BEGIN OPENSSH PRIVATE KEY-----\nabc\n", name="notes.txt"))

    def test_the_agents_own_secrets_are_refused(self):
        data = self.root / "state"
        data.mkdir()
        (data / "agent_key").write_bytes(b"seed")
        conf = self._write(b"agent_token: x\n", name="agent.yml")
        config = AgentConfig(server_url="http://127.0.0.1:1", agent_token="t" * 40,
                             allowlist={"upload_file"}, data_dir=data)
        config.config_path = conf
        self._refused(conf, config)
        self._refused(data / "agent_key", config)
        # Nor under another name: a hard link in a folder someone else owns.
        os.link(conf, self.root / "app2.log")
        os.link(data / "agent_key", self.root / "app3.log")
        self._refused(self.root / "app2.log", config)
        self._refused(self.root / "app3.log", config)

    def test_a_named_pipe_does_not_hang_the_agent(self):
        pipe = self.root / "pipe"
        os.mkfifo(pipe)
        self._refused(pipe)

    def test_empty_file_is_refused(self):
        src = self._write(b"")
        with patch.object(client, "upload_file_chunk") as put:
            with self.assertRaisesRegex(ValueError, "empty"):
                filetransfer._upload_file(_upload_params(path=str(src)), UPLOAD_CONFIG)
            put.assert_not_called()

    def test_missing_or_directory_path_is_refused(self):
        for bad in (str(self.root / "nope.log"), str(self.root)):
            with self.subTest(bad), patch.object(client, "upload_file_chunk") as put:
                with self.assertRaises(ValueError):
                    filetransfer._upload_file(_upload_params(path=bad), UPLOAD_CONFIG)
                put.assert_not_called()

    def test_malformed_params_are_refused_before_any_request(self):
        src = self._write(DATA)
        bad = {"ticket_id": "not-a-ticket", "chunk_bytes": 0, "size_limit": "ten"}
        for key, value in bad.items():
            with self.subTest(key), patch.object(client, "upload_file_chunk") as put:
                with self.assertRaises(ValueError):
                    filetransfer._upload_file(
                        _upload_params(path=str(src), **{key: value}), UPLOAD_CONFIG)
                put.assert_not_called()

    def test_a_refused_chunk_stops_the_upload(self):
        src = self._write(DATA)

        def reject(config, ticket, start, end, total, data, sha256=None):
            if start > 0:
                raise RuntimeError("the server refused this chunk (409)")
            return {"received": end + 1, "total": total}

        with patch.object(client, "upload_file_chunk", side_effect=reject):
            with self.assertRaises(RuntimeError):
                filetransfer._upload_file(_upload_params(path=str(src)), UPLOAD_CONFIG)


class UploadClientTests(unittest.TestCase):
    """The wire format itself: POST, Content-Range on every chunk,
    Vigil-File-Sha256 only when asked for, and non-success raising."""

    def _put(self):
        calls = []

        def put(url, data=None, headers=None, timeout=None):
            calls.append({"url": url, "data": data, "headers": dict(headers or {})})
            return type("R", (), {"status_code": 202, "json": lambda self: {}})()

        return calls, put

    def test_content_range_and_auth_on_every_chunk(self):
        calls, put = self._put()
        with patch.object(client.requests, "post", side_effect=put):
            client.upload_file_chunk(UPLOAD_CONFIG, TICKET, 400, 799, 1024, DATA[400:800])
        self.assertEqual(calls[0]["url"],
                         f"http://127.0.0.1:1/api/v1/agent/file-upload/{TICKET}/")
        self.assertEqual(calls[0]["headers"]["Content-Range"], "bytes 400-799/1024")
        self.assertEqual(calls[0]["headers"]["Authorization"], "Bearer " + "t" * 40)
        self.assertEqual(calls[0]["data"], DATA[400:800])
        self.assertNotIn("Vigil-File-Sha256", calls[0]["headers"])

    def test_final_chunk_adds_the_sha(self):
        calls, put = self._put()
        with patch.object(client.requests, "post", side_effect=put):
            client.upload_file_chunk(UPLOAD_CONFIG, TICKET, 0, 1023, 1024, DATA,
                                     sha256=_sha(DATA))
        self.assertEqual(calls[0]["headers"]["Vigil-File-Sha256"], _sha(DATA))

    def test_a_refused_upload_raises(self):
        resp = type("R", (), {"status_code": 409, "json": lambda self: {}})()
        with patch.object(client.requests, "post", return_value=resp):
            with self.assertRaisesRegex(RuntimeError, "409"):
                client.upload_file_chunk(UPLOAD_CONFIG, TICKET, 900, 1799, 1800, b"x" * 900)


class UploadRegistrationTests(unittest.TestCase):
    def test_upload_file_is_a_real_dispatched_action(self):
        self.assertIs(executor._HANDLERS["upload_file"], filetransfer._upload_file)

    def test_upload_file_is_allowlistable_and_advertised(self):
        from vigil_agent import features
        from vigil_agent.config import _ALL_ACTIONS
        self.assertIn("upload_file", _ALL_ACTIONS)
        self.assertIn("file_pull", features.FEATURES)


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
