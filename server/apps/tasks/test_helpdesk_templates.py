"""Phase 106.1 + 106.2: helpdesk templates built from existing actions.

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

Phase 106.2 adds the four Windows inline-script templates. Per the
architect's correction each one is a single ``execute_script`` step whose
PowerShell body is inline in the template — the host owner approves the
body's hash as for any inline script — and migration 0046 seeds them once
each. The tests below pin the convention: only ``write_file`` and
``execute_script`` may appear, the body ships inline with a ``powershell``
shell, deletes are narrow named globs and nothing recursive is, every
service a script stops is started again from a ``finally`` block, and the
picker's copies carry the same steps as the seeded ones.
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

#: Phase 106.2 — the four Windows inline-script templates, file -> name.
#: Each carries its PowerShell body inline in one ``execute_script`` step
#: (the architect's correction to the phase doc: no write_file/
#: execute_script pair, no new actions).
WINDOWS_HELPDESK_TEMPLATES = {
    "flush-dns.yaml": "Flush the DNS cache (Windows)",
    "run-gpupdate.yaml": "Run group policy update (Windows)",
    "reset-print-spooler.yaml": "Reset the print spooler (Windows)",
    "reset-windows-update.yaml": "Reset Windows Update components (Windows)",
}
WINDOWS_HELPDESK_NAMES = tuple(WINDOWS_HELPDESK_TEMPLATES.values())

#: The action types the inline-script convention allows. The phase-2
#: templates in fact use only ``execute_script``; the set is the
#: convention's outer bound, not an expectation that both appear.
CONVENTION_ACTIONS = {"write_file", "execute_script"}

#: 26 built-in templates before phase 106.1, plus the one it adds, plus
#: the four inline-script templates phase 106.2 adds. Assert the new
#: count, not 26 — later phases add more here (macOS, 106.3).
EXPECTED_BUILTIN_COUNT = 31

_MIGRATION = importlib.import_module(
    "apps.tasks.migrations.0045_seed_helpdesk_templates"
)
_WINDOWS_MIGRATION = importlib.import_module(
    "apps.tasks.migrations.0046_seed_windows_helpdesk_templates"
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


class WindowsInlineScriptTemplateTests(SimpleTestCase):
    """Phase 106.2: the four Windows templates follow the inline-script
    convention — one ``execute_script`` step, its body inline, guarded to
    Windows — and nothing outside ``CONVENTION_ACTIONS`` appears."""

    def _specs(self):
        for filename, name in WINDOWS_HELPDESK_TEMPLATES.items():
            path = BUILTIN_DIR / filename
            self.assertTrue(path.is_file(), f"{filename} is missing")
            spec = parse_and_validate(path.read_text())
            self.assertEqual(spec["name"], name, filename)
            yield filename, spec

    def test_each_windows_template_parses(self):
        for _ in self._specs():  # parse_and_validate raises on anything else
            pass

    def test_windows_templates_use_only_convention_actions(self):
        for filename, spec in self._specs():
            types = {a["type"] for a in spec["actions"]}
            self.assertTrue(types, f"{filename} has no actions")
            self.assertLessEqual(
                types, CONVENTION_ACTIONS,
                f"{filename} uses actions outside the convention: "
                f"{sorted(types - CONVENTION_ACTIONS)}")

    def test_windows_templates_run_their_script_inline(self):
        for filename, spec in self._specs():
            for action in spec["actions"]:
                self.assertEqual(action["type"], "execute_script",
                                 f"{filename}: only inline-script steps")
                params = action["params"]
                self.assertIn("script", params,
                              f"{filename}: step carries no inline body")
                self.assertNotIn("script_name", params,
                                 f"{filename}: script_name is not an inline body")
                self.assertTrue(params["script"].strip(),
                                f"{filename}: empty script body")
                self.assertEqual(params["shell"], "powershell",
                                 f"{filename}: a Windows script runs under powershell")

    def test_windows_templates_are_guarded_on_agent_os(self):
        for filename, spec in self._specs():
            for action in spec["actions"]:
                self.assertTrue(action["when"], f"{filename}: no when: guard")
                self.assertEqual(set(_DOTTED_NAME_RE.findall(action["when"])),
                                 {"agent.os"},
                                 f"{filename}: guard {action['when']!r} reads "
                                 "more than agent.os")
                self.assertIn('"windows"', action["when"],
                              f"{filename}: guard is not Windows-only")

    def test_spooler_script_deletes_only_named_globs(self):
        _, spec = next(s for s in self._specs()
                       if s[0] == "reset-print-spooler.yaml")
        body = spec["actions"][0]["params"]["script"]
        self.assertIn("*.SHD", body)
        self.assertIn("*.SPL", body)
        self.assertNotIn("-recurse", body.lower(),
                         "the spooler script deletes recursively")
        self.assertIn("Stop-Service", body)
        self.assertIn("Start-Service", body)

    def test_windows_update_script_refuses_an_existing_target(self):
        _, spec = next(s for s in self._specs()
                       if s[0] == "reset-windows-update.yaml")
        body = spec["actions"][0]["params"]["script"]
        self.assertIn(".bak-", body)
        self.assertIn("Test-Path", body)
        self.assertIn("throw \"Refusing:", body)
        self.assertLess(body.index("Refusing:"), body.index("Stop-Service"))
        self.assertNotIn("Remove-Item", body,
                         "the Windows Update reset must rename, never delete")

    def test_spooler_script_restarts_the_service_after_a_failure(self):
        """Stopping Spooler and then failing half-way must not leave the
        host with its print service down: the restart belongs in a
        PowerShell ``finally`` block, which also runs when ``exit`` or a
        terminating error leaves the ``try``."""
        _, spec = next(s for s in self._specs()
                       if s[0] == "reset-print-spooler.yaml")
        body = spec["actions"][0]["params"]["script"]
        finally_at = body.find("} finally {")
        start_at = body.find("Start-Service")
        self.assertNotEqual(
            finally_at, -1,
            "the spooler script has no finally block: a clear that fails "
            "after Stop-Service would leave Spooler stopped")
        self.assertGreater(
            start_at, finally_at,
            "Start-Service must sit in the finally block, not after it")

    def test_windows_update_script_restarts_services_on_every_path(self):
        """Same as the spooler case: a failed rename must not strand
        wuauserv, bits and cryptsvc stopped."""
        _, spec = next(s for s in self._specs()
                       if s[0] == "reset-windows-update.yaml")
        body = spec["actions"][0]["params"]["script"]
        finally_at = body.find("} finally {")
        start_at = body.find("Start-Service")
        self.assertNotEqual(
            finally_at, -1,
            "the Windows Update script has no finally block: a "
            "failed rename would leave wuauserv, bits and cryptsvc stopped")
        self.assertGreater(
            start_at, finally_at,
            "the service restarts must sit in the finally block, not after it")

    def test_a_script_that_fails_says_so(self):
        """PowerShell exits 0 after most errors. On Windows 11 the update
        reset was refused the rename and still reported success."""
        for filename, spec in self._specs():
            body = spec["actions"][0]["params"]["script"]
            with self.subTest(template=filename):
                if filename != "flush-dns.yaml":
                    self.assertTrue(body.startswith("$ErrorActionPreference = 'Stop'\n"))
                self.assertNotIn("SilentlyContinue", body)
                if filename in ("flush-dns.yaml", "run-gpupdate.yaml"):
                    self.assertIn("exit $LASTEXITCODE", body)
                else:  # a service that would not start again
                    self.assertTrue(body.endswith("if ($failed) { exit 1 }\n"))

    def test_editor_copies_carry_the_same_steps_as_the_seeded_ones(self):
        """The picker copy and the library copy are approved by the body's
        hash, so their steps — and therefore their hashes — must match."""
        for filename in WINDOWS_HELPDESK_TEMPLATES:
            with self.subTest(template=filename):
                builtin = parse_and_validate((BUILTIN_DIR / filename).read_text())
                editor = parse_and_validate((EDITOR_DIR / filename).read_text())
                self.assertEqual(builtin["name"], editor["name"])
                self.assertEqual(builtin["inputs"], editor["inputs"])
                self.assertEqual(builtin["actions"], editor["actions"])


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

    def test_picker_lists_the_windows_templates(self):
        helpdesk = {e["file"] for e in self._index() if e["group"] == "Helpdesk"}
        for filename in WINDOWS_HELPDESK_TEMPLATES:
            self.assertIn(filename, helpdesk,
                          f"{filename} is not in the picker's Helpdesk group")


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


class WindowsHelpdeskSeedMigrationTests(TestCase):
    """Migration 0046 seeds the four Windows templates the way 0045 seeds
    the phase-1 one: once each, owner-less, community-visible, idempotent,
    and nothing else's row moves."""

    def test_windows_templates_seeded_once_as_community(self):
        for name in WINDOWS_HELPDESK_NAMES:
            rows = TaskDefinition.objects.filter(
                name=name, owner=None, visibility="community"
            )
            self.assertEqual(
                rows.count(), 1,
                f"{name} is not seeded exactly once as an owner-less community task",
            )

    def test_seed_collapses_duplicates_and_is_idempotent(self):
        name = WINDOWS_HELPDESK_NAMES[0]
        TaskDefinition.objects.create(
            name=name, owner=None, visibility="community",
            description="stale duplicate", yaml_source="stale", parsed_spec={},
        )
        _WINDOWS_MIGRATION.seed(global_apps, None)
        _WINDOWS_MIGRATION.seed(global_apps, None)
        rows = TaskDefinition.objects.filter(
            name=name, owner=None, visibility="community"
        )
        self.assertEqual(rows.count(), 1)
        self.assertNotEqual(rows[0].description, "stale duplicate")

    def test_unseed_removes_only_the_windows_templates(self):
        _WINDOWS_MIGRATION.unseed(global_apps, None)
        for name in WINDOWS_HELPDESK_NAMES:
            self.assertFalse(TaskDefinition.objects.filter(
                name=name, owner=None, visibility="community"
            ).exists())
        self.assertTrue(TaskDefinition.objects.filter(
            name=HELPDESK_NAMES[0], owner=None, visibility="community"
        ).exists())
