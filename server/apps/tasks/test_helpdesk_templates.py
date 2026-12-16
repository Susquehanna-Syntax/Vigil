"""Phase 106.1: helpdesk templates built from existing actions.

GitHub issue #106 — the built-in library needs Windows and macOS helpdesk
entries, guarded by ``when:`` so a step runs only on its operating system.
These tests pin the phase's deliverables: every built-in template parses,
the helpdesk names are unique, the new guards read only ``agent.os``, the
picker shows a Helpdesk group whose files all exist, and migration 0045
seeds the new templates once each as owner-less community rows without
touching any existing template's ``parsed_spec``.

Two of the three candidates named in the phase doc did not survive
pre-flight and are deliberately absent: ``restart_service`` and
``check_service`` shell out to ``systemctl`` with no Windows code path
(``agent/vigil_agent/actions/services.py``), and the existing
``check-service.yaml`` already covers the service-health check.
"""

import importlib
import json
import re
from pathlib import Path

import yaml
from django.apps import apps as global_apps
from django.test import SimpleTestCase, TestCase

from apps.tasks.models import TaskDefinition
from apps.tasks.spec import parse_and_validate

BUILTIN_DIR = Path(__file__).resolve().parent / "builtin_templates"
EDITOR_DIR = Path(__file__).resolve().parent / "editor_templates"

HELPDESK_NAMES = ("Clear temp files (Windows and macOS)",)

#: 26 built-in templates before phase 106.1, plus the one it adds. Assert the
#: new count, not 26 — later phases add inline-script templates here.
EXPECTED_BUILTIN_COUNT = 27

_MIGRATION = importlib.import_module(
    "apps.tasks.migrations.0045_seed_helpdesk_templates"
)

_DOTTED_NAME_RE = re.compile(r"(?:agent|inputs|host|steps)(?:\.\w+)+")


def _normalized(spec):
    """A parsed spec as a JSONField would hand it back."""
    return json.loads(json.dumps(spec))


class BuiltinTemplateTests(SimpleTestCase):
    def test_every_builtin_template_parses(self):
        paths = sorted(BUILTIN_DIR.glob("*.yaml"))
        self.assertTrue(paths, "no builtin templates found")
        for path in paths:
            with self.subTest(template=path.name):
                parse_and_validate(path.read_text())

    def test_template_count(self):
        self.assertEqual(len(list(BUILTIN_DIR.glob("*.yaml"))),
                         EXPECTED_BUILTIN_COUNT)

    def test_helpdesk_names_are_unique_and_present(self):
        names = [parse_and_validate(p.read_text())["name"]
                 for p in sorted(BUILTIN_DIR.glob("*.yaml"))]
        self.assertEqual(len(names), len(set(names)), "duplicate template name")
        for name in HELPDESK_NAMES:
            self.assertIn(name, names)

    def test_helpdesk_when_guards_use_only_agent_os(self):
        found = False
        for path in sorted(BUILTIN_DIR.glob("*.yaml")):
            spec = parse_and_validate(path.read_text())
            if spec["name"] not in HELPDESK_NAMES:
                continue
            found = True
            guarded = [a["when"] for a in spec["actions"] if a["when"]]
            self.assertTrue(guarded, f"{path.name} has no when: guard")
            for when in guarded:
                self.assertEqual(set(_DOTTED_NAME_RE.findall(when)), {"agent.os"},
                                 f"{path.name}: guard {when!r} reads more than agent.os")
        self.assertTrue(found, "no helpdesk template on disk")


class HelpdeskEditorIndexTests(SimpleTestCase):
    def _index(self):
        return yaml.safe_load((EDITOR_DIR / "index.yaml").read_text())

    def test_every_index_file_exists(self):
        for entry in self._index():
            path = EDITOR_DIR / entry["file"]
            self.assertTrue(path.is_file(), f"{entry['file']} is missing")

    def test_picker_has_a_helpdesk_group(self):
        index = self._index()
        helpdesk = [e for e in index if e["group"] == "Helpdesk"]
        self.assertTrue(helpdesk, "the picker has no Helpdesk group")
        listed = {e["file"] for e in helpdesk}
        self.assertIn("clear-temp-files-windows-macos.yaml", listed)
        # A group must be contiguous in the picker.
        groups = [e["group"] for e in index]
        first, last = groups.index("Helpdesk"), len(groups) - 1 - groups[::-1].index("Helpdesk")
        self.assertEqual(set(groups[first:last + 1]), {"Helpdesk"})


class HelpdeskSeedMigrationTests(TestCase):
    def test_helpdesk_templates_seeded_once_as_community(self):
        for name in HELPDESK_NAMES:
            rows = TaskDefinition.objects.filter(
                name=name, owner=None, visibility="community"
            )
            self.assertEqual(
                rows.count(), 1,
                f"{name} is not seeded exactly once as an owner-less community task",
            )

    def test_existing_parsed_specs_unchanged(self):
        helpdesk_files = {
            p for p in BUILTIN_DIR.glob("*.yaml")
            if parse_and_validate(p.read_text())["name"] in HELPDESK_NAMES
        }
        for path in sorted(BUILTIN_DIR.glob("*.yaml")):
            if path in helpdesk_files:
                continue
            src = path.read_text()
            row = TaskDefinition.objects.get(
                name=parse_and_validate(src)["name"],
                owner=None, visibility="community",
            )
            with self.subTest(template=path.name):
                self.assertEqual(row.yaml_source, src)
                self.assertEqual(row.parsed_spec, _normalized(parse_and_validate(src)))

    def test_seed_collapses_duplicates_and_is_idempotent(self):
        name = HELPDESK_NAMES[0]
        TaskDefinition.objects.create(
            name=name, owner=None, visibility="community",
            description="stale duplicate", yaml_source="stale", parsed_spec={},
        )
        _MIGRATION.seed(global_apps, None)
        _MIGRATION.seed(global_apps, None)
        rows = TaskDefinition.objects.filter(
            name=name, owner=None, visibility="community"
        )
        self.assertEqual(rows.count(), 1)
        self.assertNotEqual(rows[0].description, "stale duplicate")

    def test_seed_leaves_every_other_template_row_alone(self):
        """The phase adds templates; it must not rewrite the ones already
        installed, whatever their rows hold now."""
        row = TaskDefinition.objects.get(name="Check a service", owner=None,
                                         visibility="community")
        TaskDefinition.objects.filter(pk=row.pk).update(description="edited here")
        _MIGRATION.seed(global_apps, None)
        row.refresh_from_db()
        self.assertEqual(row.description, "edited here")

    def test_unseed_removes_only_the_new_templates(self):
        _MIGRATION.unseed(global_apps, None)
        for name in HELPDESK_NAMES:
            self.assertFalse(TaskDefinition.objects.filter(
                name=name, owner=None, visibility="community"
            ).exists())
        self.assertTrue(TaskDefinition.objects.filter(
            name="Check a service", owner=None, visibility="community"
        ).exists())
