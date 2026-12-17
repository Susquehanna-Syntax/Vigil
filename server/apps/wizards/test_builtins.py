"""The shipped wizards, and what the runner needs from the API: each makes its
object through the real endpoints, an upgrade updates them, a person's own
wizard is never overwritten, and the new answer types resolve."""
from unittest import mock

from django.contrib.auth import get_user_model
from django.core.management import call_command
from django.test import TestCase

from apps.accounts.models import Role, UserProfile
from apps.automations.models import Automation
from apps.hosts.models import Tag
from apps.policies.models import UpdatePolicy
from apps.tasks.models import TaskDefinition

from .builtins import BUILTINS, sync_builtins
from .models import Wizard, WizardRun
from .render import RenderError, render_template, static_validate_template
from .steps import StepsError, validate_steps

CLEAN_YAML = "name: Clear\nrisk: low\nactions:\n  - id: c\n    type: clear_temp_files\n"
BASE = "/api/v1/wizards/"


def _user(username, role=Role.ADMIN):
    user = get_user_model().objects.create_user(username, password="pw")
    UserProfile.objects.create(user=user, role=role)
    return user


def _task(owner, name="Clear", **extra):
    from apps.tasks.views._common import _save_definition_from_yaml
    task = TaskDefinition(owner=owner, visibility=TaskDefinition.Visibility.PRIVATE, **extra)
    _save_definition_from_yaml(task, CLEAN_YAML.replace("Clear", name))
    task.save()
    return task


class _Case(TestCase):
    def setUp(self):
        self.admin = _user("root")
        self.client.force_login(self.admin)
        self.tag = Tag.objects.create(name="servers", key=Tag.canonical_key("servers"))
        self.task = _task(self.admin)
        #: What a person must answer; everything else has a default.
        self.needed = {
            "patch-window": {"tag": "servers"},
            "full-disk-cleanup": {"cleanup": str(self.task.pk)},
            "install-an-app": {"app_name": "VLC", "winget_id": "VideoLAN.VLC", "package": "vlc"},
            "scheduled-reboot": {"tag": "servers", "reboot": str(self.task.pk)},
            "new-starter-workstation": {"username": "sam", "admin": True, "extra": "htop"},
        }

    def post(self, slug, action, answers, **extra):
        wizard = Wizard.objects.get(slug=slug)
        return self.client.post(f"{BASE}{wizard.pk}/{action}/", {"answers": answers, **extra},
                                content_type="application/json")


class BuiltinTests(_Case):
    def test_each_is_valid_and_installed(self):
        for shipped in BUILTINS:
            validate_steps(shipped["steps"])
            self.assertEqual(static_validate_template(shipped["template"], shipped["steps"]), [])
        self.assertEqual(set(Wizard.objects.filter(builtin=True).values_list("slug", flat=True)),
                         {shipped["slug"] for shipped in BUILTINS})

    def test_each_previews_clean_and_creates(self):
        with mock.patch("apps.accounts.totp.require_totp_confirmation", return_value=None):
            for slug, answers in self.needed.items():
                with self.subTest(slug):
                    seen = self.post(slug, "preview", answers)
                    self.assertEqual((seen.status_code, seen.json().get("errors")), (200, []),
                                     seen.content)
                    self.assertIn("name:", seen.json()["yaml"])
                    made = self.post(slug, "create", answers, totp="123456")
                    self.assertEqual(made.status_code, 201, made.content)

        policy = UpdatePolicy.objects.get()
        self.assertEqual((policy.target_tags, policy.cron_hour, policy.cron_dow,
                          policy.window_hours, policy.reboot, policy.patch_enabled),
                         (["servers"], "2", "*", 4, "in_window", True))
        clean = Automation.objects.get(trigger="event")
        self.assertEqual((clean.event, clean.target, clean.allow_high_risk, clean.task_definition),
                         ("alert_sent", "event_host", False, self.task))
        reboot = Automation.objects.get(trigger="schedule")
        self.assertEqual((reboot.cron_hour, reboot.cron_dow, reboot.target_tags,
                          reboot.allow_high_risk), ("3", "0", ["servers"], True))
        starter = TaskDefinition.objects.get(name="Workstation for sam")
        self.assertEqual([a["id"] for a in starter.parsed_spec["actions"]],
                         ["account", "sudo", "install-libreoffice", "install-keepassxc",
                          "install-extra"])

    def test_a_disk_alert_is_what_the_cleanup_matches(self):
        from apps.automations import conditions
        rendered = render_template(*self._parts("full-disk-cleanup"),
                                   self.needed["full-disk-cleanup"], self.admin)
        clean, error = conditions.validate(rendered["conditions"])
        self.assertFalse(error)
        self.assertEqual([c["field"] for c in clean], ["rule", "severity"])

    def _parts(self, slug):
        wizard = Wizard.objects.get(slug=slug)
        return wizard.template, wizard.steps

    def test_every_machine_when_no_tag_is_given(self):
        seen = self.post("patch-window", "preview", {})
        self.assertEqual(seen.json()["object"]["target_tags"], [])
        self.assertEqual(seen.json()["errors"], [])

    def test_one_system_makes_one_step(self):
        seen = self.post("install-an-app", "preview",
                         {"app_name": "VLC", "systems": "Linux", "package": "vlc"}).json()
        self.assertEqual([a["id"] for a in seen["object"]["actions"]], ["install-linux"])

    def test_the_reboot_wizard_asks_for_a_code_and_records_no_failure(self):
        refused = self.post("scheduled-reboot", "create", self.needed["scheduled-reboot"])
        self.assertEqual(refused.status_code, 401)
        self.assertTrue(refused.json()["needs_totp"])
        self.assertFalse(Automation.objects.exists())
        self.assertFalse(WizardRun.objects.exists())


class SyncTests(_Case):
    def test_syncing_again_changes_nothing(self):
        before = list(Wizard.objects.order_by("pk").values("pk", "version", "updated_at"))
        call_command("migrate", verbosity=0)
        self.assertEqual(list(Wizard.objects.order_by("pk").values("pk", "version", "updated_at")),
                         before)

    def test_an_older_copy_is_updated_and_a_persons_own_is_not(self):
        Wizard.objects.filter(slug="patch-window").update(name="Old name", version=3)
        Wizard.objects.filter(slug="install-an-app").update(name="Mine", builtin=False)
        sync_builtins()
        updated = Wizard.objects.get(slug="patch-window")
        self.assertEqual((updated.name, updated.version), ("Patch window", 4))
        self.assertEqual(Wizard.objects.get(slug="install-an-app").name, "Mine")


class AnswerTypeTests(_Case):
    def _render(self, kind, value, template="x: '{{ answers.a }}'", user=None, **field):
        steps = [{"id": "s", "title": "S", "fields": [
            {"id": "a", "type": kind, "label": "A", **field}]}]
        validate_steps(steps)
        return render_template(template, steps, {"a": value}, user or self.admin)

    def test_a_task_is_one_the_person_can_see(self):
        self.assertEqual(self._render("task", str(self.task.pk), "x: '{{ answers.a.name }}'"),
                         {"x": "Clear"})
        theirs = _task(_user("other"), "Private")
        for value in (str(theirs.pk), "nonsense", 7):
            with self.assertRaises(RenderError):
                self._render("task", value)

    def test_a_policy_is_found_by_id(self):
        policy = UpdatePolicy.objects.create(name="Ring one")
        self.assertEqual(self._render("policy", str(policy.pk)), {"x": str(policy.pk)})
        with self.assertRaises(RenderError):
            self._render("policy", str(self.task.pk))

    def test_the_parts_of_a_schedule_can_be_read(self):
        self.assertEqual(self._render("schedule", {"hour": "3"}, "x: '{{ answers.a.hour }} "
                                      "{{ answers.a.weekday }}'"), {"x": "3 *"})

    def test_labels_belong_to_options(self):
        self._render("choice", "a", options=["a"], labels={"a": "First"})
        for labels in ({"b": "Second"}, {"a": ""}, ["a"], {"a": 1}):
            with self.assertRaises(StepsError):
                self._render("choice", "a", options=["a"], labels=labels)


class CanRunTests(_Case):
    def test_each_row_says_whether_this_person_may_run_it(self):
        def rows(user):
            self.client.force_login(user)
            return {row["slug"]: row["can_run"]
                    for row in self.client.get(BASE).json()["results"]}
        self.assertTrue(all(rows(self.admin).values()))
        self.assertFalse(any(rows(_user("eyes", Role.VIEWER)).values()))
        operator = rows(_user("op", Role.OPERATOR))
        self.assertTrue(operator["install-an-app"])
        self.assertFalse(operator["patch-window"])
        Wizard.objects.filter(slug="install-an-app").update(enabled=False)
        self.assertFalse(rows(self.admin)["install-an-app"])
