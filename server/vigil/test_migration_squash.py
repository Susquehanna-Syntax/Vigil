"""The 2027.1 migration squash (#71) stays sound.

Six apps' histories are squashed in segments (a single squash per app would
form a cycle through the other apps' migrations). These tests pin what makes a
squash safe to ship next to its replaced files: every replaced migration is
covered exactly once, the graph with the squashes in place has no cycle, and a
fresh install runs the squashes rather than any file they replace.
"""

from django.db.migrations.loader import MigrationLoader
from django.test import SimpleTestCase

#: App labels, not module names: playbooks keeps its original label.
SQUASHED_APPS = ("tasks", "hosts", "baselines", "vulns", "automations", "alerts")


class MigrationSquashTests(SimpleTestCase):
    @classmethod
    def setUpClass(cls):
        super().setUpClass()
        cls.disk = MigrationLoader(None, ignore_no_migrations=True,
                                   replace_migrations=False).disk_migrations

    def test_each_replaced_migration_is_covered_once(self):
        for app in SQUASHED_APPS:
            with self.subTest(app=app):
                squashes = [m for (a, _), m in self.disk.items() if a == app and m.replaces]
                self.assertTrue(squashes, f"{app} has no squashed migration")
                covered = [n for m in squashes for (a, n) in m.replaces if a == app]
                self.assertEqual(len(covered), len(set(covered)),
                                 f"{app}: a migration is replaced by two squashes")
                originals = {n for (a, n), m in self.disk.items()
                             if a == app and not m.replaces}
                # A migration added after the squash is not replaced; one the
                # squash names must still be on disk until 2027.2 deletes it.
                self.assertLessEqual(set(covered), originals)

    def test_the_squashed_graph_has_no_cycle(self):
        MigrationLoader(None, ignore_no_migrations=True).graph.ensure_not_cyclic()

    def test_a_fresh_install_runs_the_squashes(self):
        # No connection: the loader plans as for an empty database.
        graph = MigrationLoader(None, ignore_no_migrations=True).graph
        plan = {node for leaf in graph.leaf_nodes() for node in graph.forwards_plan(leaf)}
        replaced = {key for m in self.disk.values() if m.replaces for key in m.replaces}
        self.assertFalse(replaced & plan, "a fresh install would run a replaced migration")
