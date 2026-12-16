"""Migration 0042 carries the per-agent key fields over an upgrade (issue #66).

The four columns are additive, so an existing fleet keeps running: every host
that predates its own key comes out with no key, no id, no registration time and
an open enrolment window — which is exactly the state a check-in from an upgraded
agent can fill once. A migration that closed the window would strand those hosts
with nothing to verify against from 66.4 on.

The spec fixes the dependency (0041_merge_…) and the file name, so this checks
both by reading them rather than trusting what is on disk.
"""
import re
from pathlib import Path

from django.db import migrations
from django.test import TestCase

MIGRATION_PATH = (Path(__file__).resolve().parent / "migrations"
                  / "0042_host_agent_key.py")


def _load() -> migrations.Migration:
    """The migration itself, through the app registry — a file on disk that
    Django cannot load is not a migration."""
    from django.db.migrations.loader import MigrationLoader

    loader = MigrationLoader(connection=None, ignore_no_migrations=True)
    return loader.disk_migrations[("hosts", "0042_host_agent_key")]


class AgentKeyMigrationShapeTests(TestCase):
    def test_the_migration_file_is_the_one_the_spec_named(self):
        self.assertTrue(MIGRATION_PATH.exists(), f"missing {MIGRATION_PATH}")

    def test_it_depends_on_the_current_head_of_hosts(self):
        text = MIGRATION_PATH.read_text()
        self.assertIn("'0041_merge_0035_host_depends_on_0040_device_check_ssh'",
                      re.sub(r'"', "'", text))

    def test_it_adds_exactly_the_four_agent_key_fields(self):
        added = {op.name: op for op in _load().operations
                 if isinstance(op, migrations.AddField)}
        self.assertEqual(set(added), {"agent_pubkey", "agent_key_id",
                                      "agent_key_registered_at", "agent_key_enrol_open"})
        for field_name, op in added.items():
            self.assertEqual(op.model_name, "host", field_name)

    def test_every_field_defaults_so_existing_rows_survive(self):
        """No NOT NULL column without a default: an upgrade of a live fleet must
        not fail on the row it is adding a column to."""
        for op in _load().operations:
            field = op.field
            if field.null:
                continue
            self.assertIsNotNone(field.get_default(),
                                 f"{field.name} has neither a default nor null=True")

    def test_an_existing_host_comes_out_keyless_with_enrolment_open(self):
        """The state an upgraded agent's first check-in enrols into."""
        field = {op.name: op.field for op in _load().operations}["agent_key_enrol_open"]
        self.assertIs(field.get_default(), True)

    def test_the_key_id_column_is_indexed_and_no_longer_than_an_id(self):
        fields = {op.name: op.field for op in _load().operations}
        key_id = fields["agent_key_id"]
        self.assertTrue(key_id.db_index,
                        "66.2 looks a request's kid up by this column")
        self.assertEqual(key_id.max_length, 16)

    def test_the_public_key_column_holds_a_base64_ed25519_key(self):
        """44 characters of base64 for 32 raw bytes; 100 leaves room without a
        second migration if a later phase stores a different curve."""
        field = {op.name: op.field for op in _load().operations}["agent_pubkey"]
        self.assertGreaterEqual(field.max_length, 44)

    def test_the_migration_is_in_hosts_head_position(self):
        """Nothing else may depend on 0042 or the spec's dependency chain moves."""
        hosts = Path(__file__).resolve().parent / "migrations"
        for sibling in hosts.glob("00*.py"):
            if sibling.name == "0042_host_agent_key.py":
                continue
            self.assertNotIn("0042_host_agent_key", sibling.read_text(),
                             f"{sibling.name} depends on this migration")
