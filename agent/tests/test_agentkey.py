"""The agent's own Ed25519 signing key (issue #66, phase 66.1).

The seed is a credential: it lands on disk as 0600, with no window where the
key is there and readable by anyone else. And one key must survive a restart —
a second key means the server sees a different host, so an unreadable or
truncated file raises instead of quietly becoming a new identity.
"""

import base64
import hashlib
import os
import stat
import sys
import tempfile
import unittest
from pathlib import Path

import tests._safety_net  # noqa: F401 — the guard, even when this file is run or imported on its own

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

# isort: split
from nacl.signing import SigningKey
from vigil_agent import agentkey


class AgentKeyTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.data = Path(tmp.name)

    @property
    def path(self) -> Path:
        return self.data / agentkey.AGENT_KEY_FILENAME

    def test_a_missing_key_file_is_generated(self):
        key = agentkey.load_or_create(self.data)
        self.assertEqual(len(bytes(key.verify_key)), 32)
        self.assertTrue(self.path.exists())

    def test_the_seed_is_written_0600_and_holds_thirty_two_bytes(self):
        agentkey.load_or_create(self.data)
        mode = stat.S_IMODE(self.path.stat().st_mode)
        self.assertFalse(mode & (stat.S_IRWXG | stat.S_IRWXO),
                         f"the agent key is reachable by group/others: {oct(mode)}")
        self.assertEqual(len(self.path.read_bytes()), 32)

    def test_a_loosened_key_file_is_tightened_on_the_next_load(self):
        if os.name != "posix":
            self.skipTest("no POSIX mode bits to loosen")
        agentkey.load_or_create(self.data)
        self.path.chmod(0o644)
        agentkey.load_or_create(self.data)
        self.assertFalse(stat.S_IMODE(self.path.stat().st_mode) & (stat.S_IRWXG | stat.S_IRWXO))

    def test_a_second_load_returns_the_same_key(self):
        first = agentkey.load_or_create(self.data)
        second = agentkey.load_or_create(self.data)
        self.assertEqual(bytes(first), bytes(second))

    def test_the_data_dir_is_created_when_it_does_not_exist(self):
        nested = self.data / "vigil-agent"
        agentkey.load_or_create(nested)
        self.assertTrue((nested / agentkey.AGENT_KEY_FILENAME).exists())

    def test_a_truncated_key_file_raises_rather_than_becoming_a_new_identity(self):
        agentkey.load_or_create(self.data)
        self.path.write_bytes(b"short")
        with self.assertRaises(RuntimeError):
            agentkey.load_or_create(self.data)

    def test_key_id_is_the_first_16_hex_of_the_public_key_sha256(self):
        raw = bytes(SigningKey.generate().verify_key)
        self.assertEqual(agentkey.key_id(raw), hashlib.sha256(raw).hexdigest()[:16])

    def test_key_id_is_stable_and_lowercase_hex(self):
        key = agentkey.load_or_create(self.data)
        key_id = agentkey.key_id(bytes(key.verify_key))
        self.assertEqual(key_id, agentkey.key_id(bytes(SigningKey(bytes(key)).verify_key)))
        self.assertRegex(key_id, r"^[0-9a-f]{16}$")

    def test_public_b64_decodes_to_the_raw_key(self):
        key = agentkey.load_or_create(self.data)
        self.assertEqual(base64.b64decode(agentkey.public_b64(key), validate=True),
                         bytes(key.verify_key))


if __name__ == "__main__":
    unittest.main()
