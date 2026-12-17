"""API tests for the user-built wizard engine (wiz.1).

The views/urls are not implemented yet, so every request here lands on an
unmatched URL and fails: that red state is the point of this file. The contract
being pinned is the one in the wiz.1 phase doc and the row/JSON shapes it
promises — see apps.wizards.models for the two tables and apps.wizards.urls for
the (still empty) mount at /api/v1/wizards/.
"""
import json
from types import SimpleNamespace

import yaml
from django.contrib.auth import get_user_model
from django.test import TestCase
from rest_framework.response import Response

from apps.accounts.models import Role, UserProfile
from apps.stacks.models import GitCredential
from apps.tasks.models import TaskDefinition
from apps.wizards.models import Wizard, WizardRun
from apps.wizards.views import _make_task

BASE = "/api/v1/wizards/"

# A single text field; the template substitutes it verbatim into a valid task.
STEPS = [{"id": "s1", "title": "Basics",
          "fields": [{"id": "svc", "type": "text", "max_length": 50}]}]

# One field, referenced exactly as {{ answers.svc }} so the typed string lands
# in service_name and the rendered tree contains the answer value.
TASK_TEMPLATE = (
    "name: Restart service\n"
    "risk: low\n"
    "actions:\n"
    "  - id: c\n"
    "    type: check_service\n"
    "    params:\n"
    "      service_name: '{{ answers.svc }}'\n"
)

# A self-contained valid task: used by the credential-field wizard, whose answer
# is stored as the credential id and must never reach the rendered spec/secret.
CONST_TASK_TEMPLATE = (
    "name: Housekeeping\n"
    "risk: low\n"
    "actions:\n"
    "  - id: c\n"
    "    type: clear_temp_files\n"
    "    params: {}\n"
)

# Renders fine (valid YAML, no placeholders) but is not a valid task spec.
BAD_SPEC_TEMPLATE = (
    "name: Bad\n"
    "risk: low\n"
    "actions:\n"
    "  - id: c\n"
    "    type: not_a_real_action\n"
    "    params: {}\n"
)

# References a field (ghost) that the steps never declare: a render-time error.
UNKNOWN_PH_TEMPLATE = (
    "name: Ghost\n"
    "risk: low\n"
    "actions:\n"
    "  - id: c\n"
    "    type: check_service\n"
    "    params:\n"
    "      service_name: '{{ answers.ghost }}'\n"
)

BAD_STEPS = [{"id": "s1", "title": "Basics",
              "fields": [{"id": "svc", "type": "definitely_not_a_field_type"}]}]

CRED_STEPS = [{"id": "s1", "title": "S", "fields": [{"id": "cred", "type": "credential"}]}]


def mkuser(name, **kw):
    return get_user_model().objects.create_user(name, password="x", **kw)


def mkprofile_user(name, role):
    user = mkuser(name)
    UserProfile.objects.create(user=user, role=role)
    return user


def wizard_payload(**over):
    body = {"name": "Restart a service", "target": "task",
            "steps": STEPS, "template": TASK_TEMPLATE}
    body.update(over)
    return body


def make_task_wizard(owner, **over):
    kw = {"name": "Restart a service", "target": "task",
          "steps": STEPS, "template": TASK_TEMPLATE, "created_by": owner}
    kw.update(over)
    return Wizard.objects.create(**kw)


class WizardApiTestBase(TestCase):
    def setUp(self):
        self.admin = mkuser("root", is_staff=True)
        self.client.force_login(self.admin)


class WizardCrudTests(WizardApiTestBase):
    """1. CRUD happy path as admin."""

    def test_create_list_detail_put_delete(self):
        resp = self.client.post(BASE, wizard_payload(), content_type="application/json")
        self.assertEqual(resp.status_code, 201, resp.content)
        row = resp.json()
        self.assertFalse(row["builtin"])
        self.assertEqual(row["version"], 1)
        self.assertEqual(row["created_by"], self.admin.username)
        wid = row["id"]

        listed = self.client.get(BASE).json()["results"]
        self.assertIn(wid, [r["id"] for r in listed])

        detail = self.client.get(f"{BASE}{wid}/")
        self.assertEqual(detail.status_code, 200)
        self.assertEqual(detail.json()["id"], wid)

        bumped = self.client.put(f"{BASE}{wid}/", {"description": "edited"},
                                 content_type="application/json")
        self.assertEqual(bumped.status_code, 200, bumped.content)
        self.assertEqual(bumped.json()["version"], 2)

        self.assertEqual(self.client.delete(f"{BASE}{wid}/").status_code, 204)
        self.assertFalse(Wizard.objects.filter(pk=wid).exists())

    def test_unknown_detail_is_404(self):
        self.assertEqual(self.client.get(f"{BASE}999999/").status_code, 404)


class WizardPermissionTests(TestCase):
    """2. The three roles against the run/manage/view verbs."""

    def setUp(self):
        self.admin = mkuser("root", is_staff=True)
        self.viewer = mkprofile_user("vic", Role.VIEWER)
        self.operator = mkprofile_user("op", Role.OPERATOR)
        self.wizard = make_task_wizard(self.admin)
        self.automation_wizard = Wizard.objects.create(
            name="Nightly automation", target="automation", slug="auto-wiz",
            steps=STEPS, template=CONST_TASK_TEMPLATE, created_by=self.admin)

    # -- viewer: read yes, write/run no ------------------------------------

    def test_viewer_can_read_but_not_write(self):
        self.client.force_login(self.viewer)
        self.assertEqual(self.client.get(BASE).status_code, 200)
        self.assertEqual(self.client.get(f"{BASE}{self.wizard.id}/").status_code, 200)

        denied = self.client.post(BASE, wizard_payload(slug="vic-wiz"),
                                  content_type="application/json")
        self.assertEqual(denied.status_code, 403)
        self.assertIn("error", denied.json())

    def test_viewer_cannot_preview_or_create(self):
        self.client.force_login(self.viewer)
        body = {"answers": {"svc": "nginx"}}
        self.assertEqual(
            self.client.post(f"{BASE}{self.wizard.id}/preview/", body,
                             content_type="application/json").status_code, 403)
        self.assertEqual(
            self.client.post(f"{BASE}{self.wizard.id}/create/", body,
                             content_type="application/json").status_code, 403)
        self.assertFalse(WizardRun.objects.exists())

    def test_viewer_can_export(self):
        self.client.force_login(self.viewer)
        self.assertEqual(self.client.get(f"{BASE}{self.wizard.id}/export/").status_code, 200)

    # -- operator: no wizards verbs, but the task run gate is the target's ---

    def test_operator_can_create_a_task_run(self):
        self.client.force_login(self.operator)
        resp = self.client.post(f"{BASE}{self.wizard.id}/create/",
                                {"answers": {"svc": "nginx"}},
                                content_type="application/json")
        self.assertEqual(resp.status_code, 201, resp.content)
        self.assertTrue(TaskDefinition.objects.filter(owner=self.operator).exists())

    def test_operator_cannot_view_wizards(self):
        self.client.force_login(self.operator)
        self.assertEqual(self.client.get(BASE).status_code, 403)

    def test_operator_cannot_run_an_automation_wizard(self):
        self.client.force_login(self.operator)
        resp = self.client.post(f"{BASE}{self.automation_wizard.id}/create/",
                                {"answers": {"svc": "nginx"}},
                                content_type="application/json")
        self.assertEqual(resp.status_code, 403)
        self.assertFalse(WizardRun.objects.exists())


class WizardTaskCreationTests(TestCase):
    def test_task_make_requires_task_authoring(self):
        user = mkprofile_user("vic2", Role.VIEWER)
        rendered = {
            "name": "Restart nginx",
            "risk": "low",
            "actions": [
                {"id": "c", "type": "check_service",
                 "params": {"service_name": "nginx"}},
            ],
        }
        result = _make_task(SimpleNamespace(user=user), rendered)
        self.assertIsInstance(result, Response)
        self.assertEqual(result.status_code, 403)
        self.assertFalse(TaskDefinition.objects.filter(owner=user).exists())


class WizardValidationTests(WizardApiTestBase):
    """3. Body validation on create."""

    def test_bad_steps_rejected(self):
        resp = self.client.post(BASE, wizard_payload(steps=BAD_STEPS, slug="bad-steps"),
                                content_type="application/json")
        self.assertEqual(resp.status_code, 400)
        self.assertTrue(resp.json()["errors"])

    def test_bad_target_rejected(self):
        resp = self.client.post(BASE, wizard_payload(target="not_a_target", slug="bad-t"),
                                content_type="application/json")
        self.assertEqual(resp.status_code, 400)
        self.assertIn("errors", resp.json())

    def test_duplicate_slug_rejected(self):
        make_task_wizard(self.admin, slug="taken")
        resp = self.client.post(BASE, wizard_payload(slug="taken"),
                                content_type="application/json")
        self.assertEqual(resp.status_code, 400)
        self.assertIn("error", resp.json())

    def test_put_template_is_validated_against_existing_steps(self):
        wizard = make_task_wizard(self.admin)
        resp = self.client.put(f"{BASE}{wizard.id}/", {"template": UNKNOWN_PH_TEMPLATE},
                               content_type="application/json")
        self.assertEqual(resp.status_code, 400, resp.content)
        self.assertTrue(resp.json()["errors"])
        wizard.refresh_from_db()
        self.assertEqual(wizard.template, TASK_TEMPLATE)


class WizardBuiltinTests(WizardApiTestBase):
    """4. Shipped wizards are read-only through the API."""

    def setUp(self):
        super().setUp()
        self.wizard = make_task_wizard(self.admin, builtin=True, slug="builtin-one")

    def test_builtin_still_listed(self):
        listed = self.client.get(BASE).json()["results"]
        self.assertIn(self.wizard.id, [r["id"] for r in listed])

    def test_builtin_cannot_be_edited_or_deleted(self):
        self.assertEqual(
            self.client.put(f"{BASE}{self.wizard.id}/", {"description": "x"},
                            content_type="application/json").status_code, 403)
        self.assertEqual(
            self.client.delete(f"{BASE}{self.wizard.id}/").status_code, 403)
        self.wizard.refresh_from_db()
        self.assertEqual(self.wizard.description, "")


class WizardPreviewTests(WizardApiTestBase):
    """5. Preview renders + validates without saving anything."""

    def test_valid_answers_render_the_value(self):
        wizard = make_task_wizard(self.admin)
        # The DB ships seeded community definitions (tasks seed migrations),
        # so "preview saved nothing" is a stable count, not an empty table.
        baseline = TaskDefinition.objects.count()
        resp = self.client.post(f"{BASE}{wizard.id}/preview/",
                                {"answers": {"svc": "nginx"}},
                                content_type="application/json")
        self.assertEqual(resp.status_code, 200, resp.content)
        payload = resp.json()
        self.assertEqual(payload["errors"], [])
        self.assertIn("nginx", json.dumps(payload["object"]))
        self.assertEqual(TaskDefinition.objects.count(), baseline)
        self.assertFalse(WizardRun.objects.exists())

    def test_invalid_rendered_spec_reports_errors_without_saving(self):
        wizard = make_task_wizard(self.admin, template=BAD_SPEC_TEMPLATE,
                                  slug="bad-spec")
        baseline = TaskDefinition.objects.count()
        resp = self.client.post(f"{BASE}{wizard.id}/preview/",
                                {"answers": {"svc": "nginx"}},
                                content_type="application/json")
        self.assertEqual(resp.status_code, 200, resp.content)
        self.assertTrue(resp.json()["errors"])
        self.assertEqual(TaskDefinition.objects.count(), baseline)

    def test_unknown_placeholder_is_a_bad_request(self):
        wizard = make_task_wizard(self.admin, template=UNKNOWN_PH_TEMPLATE,
                                  slug="ghost-wiz")
        resp = self.client.post(f"{BASE}{wizard.id}/preview/",
                                {"answers": {"svc": "nginx"}},
                                content_type="application/json")
        self.assertEqual(resp.status_code, 400)
        self.assertTrue(resp.json()["errors"])

    def test_missing_answer_is_a_bad_request(self):
        wizard = make_task_wizard(self.admin)
        resp = self.client.post(f"{BASE}{wizard.id}/preview/", {"answers": {}},
                                content_type="application/json")
        self.assertEqual(resp.status_code, 400)
        self.assertTrue(resp.json()["errors"])


class WizardCreateTests(WizardApiTestBase):
    """6. Create writes the object through the normal editor path."""

    def test_create_makes_a_task_and_records_a_run(self):
        wizard = make_task_wizard(self.admin)
        resp = self.client.post(f"{BASE}{wizard.id}/create/",
                                {"answers": {"svc": "nginx"}},
                                content_type="application/json")
        self.assertEqual(resp.status_code, 201, resp.content)

        definition = TaskDefinition.objects.get(owner=self.admin)
        blob = json.dumps({"y": definition.yaml_source, "p": definition.parsed_spec})
        self.assertIn("nginx", blob)

        run = WizardRun.objects.get(wizard=wizard)
        self.assertEqual(run.status, "created")
        self.assertEqual(run.created_type, "task_definition")
        self.assertEqual(run.created_id, str(definition.pk))
        self.assertEqual(run.wizard_version, wizard.version)
        self.assertEqual(run.user_id, self.admin.id)

    def test_bad_answer_creates_nothing(self):
        wizard = make_task_wizard(self.admin)
        baseline = TaskDefinition.objects.count()
        resp = self.client.post(f"{BASE}{wizard.id}/create/",
                                {"answers": {"svc": "x" * 200}},
                                content_type="application/json")
        self.assertEqual(resp.status_code, 400)
        self.assertTrue(resp.json()["errors"])
        self.assertFalse(WizardRun.objects.exists())
        self.assertEqual(TaskDefinition.objects.count(), baseline)

    def test_create_does_not_bump_the_wizard_version(self):
        wizard = make_task_wizard(self.admin)
        self.client.post(f"{BASE}{wizard.id}/create/", {"answers": {"svc": "nginx"}},
                         content_type="application/json")
        wizard.refresh_from_db()
        self.assertEqual(wizard.version, 1)

    def test_editor_refusal_records_a_failed_run(self):
        wizard = make_task_wizard(self.admin, template=BAD_SPEC_TEMPLATE,
                                  slug="failed-create")
        baseline = TaskDefinition.objects.count()
        resp = self.client.post(f"{BASE}{wizard.id}/create/",
                                {"answers": {"svc": "nginx"}},
                                content_type="application/json")
        self.assertEqual(resp.status_code, 400, resp.content)
        self.assertTrue(resp.json()["errors"])
        self.assertEqual(TaskDefinition.objects.count(), baseline)

        run = WizardRun.objects.get(wizard=wizard)
        self.assertEqual(run.status, WizardRun.Status.FAILED)
        self.assertEqual(run.created_type, "")
        self.assertEqual(run.created_id, "")
        self.assertEqual(run.wizard_version, wizard.version)
        self.assertEqual(run.answers, {"svc": "nginx"})


class WizardDisabledTests(WizardApiTestBase):
    """A disabled wizard stays editable but may not be answered."""

    def setUp(self):
        super().setUp()
        self.wizard = make_task_wizard(self.admin, enabled=False, slug="off-wiz")

    def test_preview_refuses_a_disabled_wizard(self):
        resp = self.client.post(f"{BASE}{self.wizard.id}/preview/",
                                {"answers": {"svc": "nginx"}},
                                content_type="application/json")
        self.assertEqual(resp.status_code, 403, resp.content)
        self.assertFalse(WizardRun.objects.exists())

    def test_create_refuses_a_disabled_wizard(self):
        resp = self.client.post(f"{BASE}{self.wizard.id}/create/",
                                {"answers": {"svc": "nginx"}},
                                content_type="application/json")
        self.assertEqual(resp.status_code, 403, resp.content)
        self.assertFalse(TaskDefinition.objects.filter(owner=self.admin).exists())
        self.assertFalse(WizardRun.objects.exists())

    def test_editor_can_enable_it_again(self):
        resp = self.client.put(f"{BASE}{self.wizard.id}/", {"enabled": True},
                               content_type="application/json")
        self.assertEqual(resp.status_code, 200, resp.content)
        self.assertTrue(resp.json()["enabled"])


class WizardSecretsTests(WizardApiTestBase):
    """7. A credential answer stores the id, never the secret bytes."""

    def test_credential_answer_is_only_the_id(self):
        secret = b"supersecret123"
        cred = GitCredential.objects.create(
            name="gh-token", kind="token", git_host="github.com",
            secret_encrypted=secret, created_by=self.admin)
        wizard = Wizard.objects.create(
            name="Deploy a stack", slug="cred-wiz", target="task",
            steps=CRED_STEPS, template=CONST_TASK_TEMPLATE, created_by=self.admin)

        resp = self.client.post(f"{BASE}{wizard.id}/create/",
                                {"answers": {"cred": str(cred.pk)}},
                                content_type="application/json")
        self.assertEqual(resp.status_code, 201, resp.content)

        run = WizardRun.objects.get(wizard=wizard)
        self.assertEqual(run.answers, {"cred": str(cred.pk)})
        self.assertNotIn("supersecret123", json.dumps(run.answers))
        self.assertNotIn("supersecret123", resp.content.decode())


class WizardExportImportTests(WizardApiTestBase):
    """8. Export a wizard to YAML and import it back."""

    def test_export_shape(self):
        wizard = make_task_wizard(self.admin)
        resp = self.client.get(f"{BASE}{wizard.id}/export/")
        self.assertEqual(resp.status_code, 200)
        self.assertTrue(resp["Content-Type"].startswith("application/x-yaml"))
        doc = yaml.safe_load(resp.content.decode())
        for key in ("name", "slug", "description", "icon", "target",
                    "enabled", "steps", "template"):
            self.assertIn(key, doc)

    def test_round_trip_under_a_new_slug(self):
        wizard = make_task_wizard(self.admin)
        doc = yaml.safe_load(self.client.get(f"{BASE}{wizard.id}/export/").content.decode())
        doc["slug"] = "reimported"
        doc["name"] = "Reimported wizard"
        resp = self.client.post(f"{BASE}import/", {"yaml": yaml.safe_dump(doc)},
                                content_type="application/json")
        self.assertEqual(resp.status_code, 201, resp.content)
        row = resp.json()
        self.assertEqual(row["slug"], "reimported")
        self.assertEqual(row["steps"], STEPS)
        self.assertEqual(row["template"], TASK_TEMPLATE)
        self.assertFalse(row["builtin"])

    def test_imported_builtin_flag_is_ignored(self):
        doc = {"name": "Pretend builtin", "slug": "pretend-builtin",
               "description": "", "icon": "", "target": "task", "enabled": True,
               "steps": STEPS, "template": TASK_TEMPLATE, "builtin": True}
        resp = self.client.post(f"{BASE}import/", {"yaml": yaml.safe_dump(doc)},
                                content_type="application/json")
        self.assertEqual(resp.status_code, 201, resp.content)
        self.assertFalse(resp.json()["builtin"])
        self.assertFalse(Wizard.objects.get(slug="pretend-builtin").builtin)

    def test_import_invalid_steps_rejected(self):
        doc = {"name": "Bad", "slug": "import-bad-steps", "description": "",
               "icon": "", "target": "task", "enabled": True,
               "steps": BAD_STEPS, "template": TASK_TEMPLATE}
        resp = self.client.post(f"{BASE}import/", {"yaml": yaml.safe_dump(doc)},
                                content_type="application/json")
        self.assertEqual(resp.status_code, 400)
        self.assertTrue(resp.json()["errors"])

    def test_import_garbage_yaml_rejected(self):
        resp = self.client.post(f"{BASE}import/", {"yaml": "{invalid"},
                                content_type="application/json")
        self.assertEqual(resp.status_code, 400)
        self.assertIn("error", resp.json())


class WizardVersionTests(WizardApiTestBase):
    """9. PUT bumps the version and a run records the live version."""

    def test_overlapping_saves_each_increment_the_version(self):
        wizard = make_task_wizard(self.admin)
        first = Wizard.objects.get(pk=wizard.pk)
        second = Wizard.objects.get(pk=wizard.pk)

        first.description = "first"
        first.save()
        second.description = "second"
        second.save()

        self.assertEqual(first.version, 2)
        self.assertEqual(second.version, 3)
        self.assertEqual(Wizard.objects.get(pk=wizard.pk).version, 3)

    def test_run_captures_the_bumped_version(self):
        wizard = make_task_wizard(self.admin)
        edited = self.client.put(f"{BASE}{wizard.id}/", {"description": "v2"},
                                 content_type="application/json")
        self.assertEqual(edited.status_code, 200)
        self.assertEqual(edited.json()["version"], 2)

        created = self.client.post(f"{BASE}{wizard.id}/create/",
                                   {"answers": {"svc": "nginx"}},
                                   content_type="application/json")
        self.assertEqual(created.status_code, 201, created.content)
        run = WizardRun.objects.get(wizard=wizard)
        self.assertEqual(run.wizard_version, 2)
