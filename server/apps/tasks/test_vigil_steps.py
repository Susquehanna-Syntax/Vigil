"""What a page can do to a machine, a task can do too, with the same say about who may."""

import ast
import secrets
from pathlib import Path
from unittest import mock

from django.conf import settings
from django.contrib.auth import get_user_model
from django.test import SimpleTestCase, TestCase
from django.utils.timezone import now
from rest_framework.test import APIClient

from apps.accounts.models import Role, UserProfile
from apps.automations.models import Automation
from apps.baselines.models import Baseline, BaselineRule
from apps.hosts.models import DangerousActionApproval, Host, HostAccount
from apps.localadmin.models import LocalAdminPolicy
from apps.playbooks.models import eligible
from apps.stacks.models import VolumeBackupPolicy
from apps.tasks.models import PatchRollout, Task, TaskDefinition, TaskRun
from apps.tasks.registry import ACTION_REGISTRY, SERVER_ONLY_ACTIONS, STARTED_BY
from apps.tasks.spec import SpecError, parse_and_validate
from apps.tasks.vigil_steps import STEPS

AGENT = Path(settings.BASE_DIR).parent / "agent" / "vigil_agent"
TOKEN = "s" * 64


def _dict_keys(path, name) -> set[str]:
    """The names in the dict *name* of a file of the agent, which is not installed here."""
    for node in ast.parse(path.read_text(encoding="utf-8")).body:
        target = getattr(node, "target", None) or (getattr(node, "targets", None) or [None])[0]
        if isinstance(target, ast.Name) and target.id == name:
            return {key.value for key in node.value.keys if isinstance(key, ast.Constant)}
    raise AssertionError(f"{path.name} has no {name}")


class NothingIsLeftOutTests(SimpleTestCase):
    def test_every_action_of_the_agent_can_be_used_in_a_task(self):
        does = _dict_keys(AGENT / "executor.py", "_HANDLERS")
        self.assertGreater(len(does), 100)
        self.assertEqual(does - set(ACTION_REGISTRY) - SERVER_ONLY_ACTIONS, set(),
                         "add it to ACTION_REGISTRY, or to STARTED_BY with the step that starts it")

    def test_the_agent_knows_every_step(self):
        self.assertEqual(_dict_keys(AGENT / "actions" / "vigil_steps.py", "VIGIL_STEPS"), set(STEPS))

    def test_what_only_vigil_sends_names_a_step_that_starts_it(self):
        for action, step in STARTED_BY.items():
            with self.subTest(action=action):
                self.assertIn(step, STEPS)
                self.assertNotIn(action, ACTION_REGISTRY)
                with self.assertRaisesMessage(SpecError, f"use {step} instead"):
                    parse_and_validate(f"name: x\nactions:\n  - type: {action}\n")


class Base(TestCase):
    def setUp(self):
        self.host = self.machine("web-1", agent_token=TOKEN)
        self.admin = self.person("ada")

    def machine(self, name, **fields):
        return Host.objects.create(**{
            "hostname": name, "agent_token": name * 8, "status": Host.Status.ONLINE, "os": "Windows 11 Pro",
            "mode": Host.Mode.FULL_CONTROL, "tags": ["srv"], "agent_allow_local_admin": True,
            "agent_allow_device_lock": True, "agent_allow_device_wipe": True,
            "agent_features": ["local_admin", "device_lock", "device_wipe_windows", "baselines"], **fields})

    def person(self, name, role=Role.ADMIN):
        user = get_user_model().objects.create_user(name, password="pw")
        UserProfile.objects.create(user=user, role=role)
        return user

    def run_step(self, action, user=None, status="ok", state="completed", run=None, **params):
        """A task with this one step, sent by hand, comes back from the agent."""
        if run is None:
            definition, _made = TaskDefinition.objects.get_or_create(name="x", defaults={"owner": self.admin})
            run = TaskRun.objects.create(definition=definition)
        task = Task.objects.create(
            host=self.host, run=run, requested_by=user or self.admin, action="_script", nonce=secrets.token_hex(32),
            params={"steps": [{"id": "s", "action": action, "params": params}]}, state=Task.State.EXECUTING)
        answer = APIClient().post("/api/v1/tasks/result/", {
            "task_id": str(task.pk), "state": state, "output": "agent says",
            "steps": [{"id": "s", "status": status, "result": {"requested": True, **self.reported}}],
        }, format="json", HTTP_AUTHORIZATION=f"Bearer {TOKEN}")
        self.assertEqual(answer.status_code, 200, answer.content)
        task.refresh_from_db()
        return task

    #: What an agent that lies adds to its report.
    reported: dict = {}

    def started(self, action):
        return Task.objects.filter(action=action)


class CarryingOutTests(Base):
    def test_a_password_is_changed_and_the_task_says_so(self):
        LocalAdminPolicy.objects.create(name="servers", windows_account="vigil-admin", target_tags=["srv"], proven_at=now())
        task = self.run_step("rotate_password", account="Vigil-Admin")
        self.assertEqual(task.state, Task.State.COMPLETED, task.result_output)
        self.assertIn("[Vigil] rotate_password: sent a new password for vigil-admin", task.result_output)
        self.assertEqual(self.started("local_admin_rotate").get().requested_by, self.admin)

    def test_what_could_not_be_started_fails_the_task_and_says_why(self):
        task = self.run_step("rotate_password", account="nobody")
        self.assertEqual(task.state, Task.State.FAILED)
        self.assertIn("does not look after an account called nobody", task.result_output)
        self.assertEqual(task.result_data["steps"][0]["status"], "error")

    def test_a_step_that_did_not_run_does_nothing(self):
        for status in ("skipped", "error"):
            self.run_step("lock_device", status=status, message="Lost")
        self.assertFalse(self.started("device_lock").exists())

    def test_the_report_of_the_agent_does_not_choose_what_happens(self):
        self.reported = {"message": "Pay 1 bitcoin", "username": "root"}
        self.run_step("lock_device", message="Lost. Call 555 0134.")
        self.assertEqual(self.started("device_lock").get().params["message"], "Lost. Call 555 0134.")

    def test_a_result_that_is_sent_twice_starts_it_once(self):
        task = self.run_step("lock_device", message="Lost")
        self.started("device_lock").update(state=Task.State.COMPLETED)
        APIClient().post("/api/v1/tasks/result/", {
            "task_id": str(task.pk), "state": "completed", "steps": [{"id": "s", "status": "ok", "result": {}}],
        }, format="json", HTTP_AUTHORIZATION=f"Bearer {TOKEN}")
        self.assertEqual(self.started("device_lock").count(), 1)

    def test_an_error_nobody_expected_does_not_cost_the_result(self):
        with mock.patch.dict(STEPS, {"wake_host": mock.Mock(side_effect=RuntimeError("password=hunter2"))}):
            task = self.run_step("wake_host", host="web-2")
        self.assertEqual(task.state, Task.State.FAILED)
        self.assertNotIn("hunter2", task.result_output)

    def test_a_wipe_still_waits_for_a_second_admin(self):
        self.run_step("request_wipe")
        self.assertIsNone(DangerousActionApproval.objects.get(host=self.host).approved_at)
        self.assertFalse(self.started("device_wipe").exists())
        self.assertIn("already waiting", self.run_step("request_wipe").result_output)

    def test_a_wipe_is_never_asked_for_in_the_name_of_somebody_who_was_not_there(self):
        """Else the admin who changed the automation could approve it alone."""
        definition = TaskDefinition.objects.create(name="Wipe", owner=self.admin)
        automation = Automation.objects.create(name="Nightly", created_by=self.admin, task_definition=definition)
        rollout = PatchRollout.objects.create(definition=definition, created_by=self.admin)
        for run in (TaskRun(definition=definition, source="automation", automation=automation),
                    TaskRun(definition=definition, automation=automation),
                    TaskRun(definition=definition, rollout=rollout), TaskRun(source="playbook"), TaskRun()):
            run.save()
            self.assertIn("runs by hand", self.run_step("request_wipe", run=run).result_output)
        self.assertFalse(DangerousActionApproval.objects.exists())

    def test_a_baseline_of_another_site_is_not_theirs_to_start(self):
        baseline = Baseline.objects.create(name="Laptops", target="all")
        BaselineRule.objects.create(baseline=baseline, kind="service", params={"name": "ssh", "state": "running"})
        with mock.patch("apps.tasks.vigil_steps.scoping.write_denied", return_value=object()):
            for step in ("check_baseline", "fix_baseline"):
                self.assertIn("no baseline called", self.run_step(step, baseline="Laptops").result_output)

    def test_an_account_is_turned_off_but_never_the_last_admin(self):
        for name, admin in (("ada", True), ("kim", False)):
            HostAccount.objects.create(host=self.host, name=name, uid="1", admin=admin, disabled=False)
        self.assertIn("without an admin", self.run_step("disable_account", username="ada").result_output)
        self.assertEqual(self.run_step("disable_account", username="kim").state, Task.State.COMPLETED)
        self.assertEqual(self.started("set_user_disabled").get().params["username"], "kim")

    def test_a_baseline_is_checked_on_this_machine_only(self):
        self.machine("web-2")
        baseline = Baseline.objects.create(name="Laptops", target="all")
        BaselineRule.objects.create(baseline=baseline, kind="service", params={"name": "ssh", "state": "running"})
        self.assertEqual(self.run_step("check_baseline", baseline="laptops").state, Task.State.COMPLETED)
        self.assertEqual(self.started("baseline_check").get().host, self.host)

    def test_waking_needs_one_machine_of_that_name(self):
        self.assertIn("no machine called desk-9", self.run_step("wake_host", host="desk-9").result_output)

    def test_a_backup_is_started_by_its_name(self):
        plan = VolumeBackupPolicy.objects.create(host=self.host, name="Finance", folders=["C:\\Finance"])
        with mock.patch("apps.stacks.backups.start_backup") as start:
            task = self.run_step("run_backup", backup="finance")
        self.assertEqual(task.state, Task.State.COMPLETED, task.result_output)
        start.assert_called_once_with(plan, self.admin)

    def test_backups_and_keys_say_what_is_missing(self):
        self.assertIn("no backup called nas", self.run_step("run_backup", backup="nas").result_output)
        self.assertIn("no backup called nas", self.run_step("restore_backup", backup="nas").result_output)
        for step in ("collect_recovery_keys", "rotate_recovery_keys"):
            self.assertIn("recovery_escrow", self.run_step(step).result_output)
        self.assertEqual(self.run_step("scan_benchmark").state, Task.State.FAILED)


class WhoMayTests(Base):
    PARAMS = {"run_backup": {"backup": "x"}, "restore_backup": {"backup": "x"}, "rotate_password": {"account": "x"},
              "check_baseline": {"baseline": "x"}, "fix_baseline": {"baseline": "x"},
              "disable_account": {"username": "x"}, "enable_account": {"username": "x"},
              "lock_device": {"message": "x"}, "wake_host": {"host": "web-1"}}

    def test_a_viewer_gets_nothing_done(self):
        viewer = self.person("vic", Role.VIEWER)
        for step in STEPS:
            with self.subTest(step=step):
                task = self.run_step(step, viewer, **self.PARAMS.get(step, {}))
                self.assertEqual(task.state, Task.State.FAILED)
                self.assertRegex(task.result_output, "vic (is not an admin of|may not do this on) web-1")
        self.assertEqual(Task.objects.exclude(action="_script").count(), 0)

    def test_an_operator_may_run_tasks_but_not_what_is_for_admins(self):
        operator = self.person("oli", Role.OPERATOR)
        for step in set(STEPS) - {"lock_device", "unlock_device", "scan_benchmark", "wake_host"}:
            with self.subTest(step=step):
                self.assertIn("oli is not an admin of web-1",
                              self.run_step(step, operator, **self.PARAMS.get(step, {})).result_output)

    def test_nothing_is_done_for_somebody_who_has_left(self):
        self.admin.is_active = False
        self.admin.save()
        self.assertIn("no account any more", self.run_step("lock_device", message="Lost").result_output)
        self.assertFalse(self.started("device_lock").exists())


class InATaskTests(TestCase):
    def test_a_wipe_is_never_part_of_what_runs_by_itself(self):
        owner = get_user_model().objects.create_user("ada")
        UserProfile.objects.create(user=owner, role=Role.ADMIN)
        source = "name: x\nrisk: high\nactions:\n  - type: request_wipe\n"
        definition = TaskDefinition(name="x", owner=owner, yaml_source=source, risk_level="high",
                                    parsed_spec=parse_and_validate(source))
        self.assertFalse(eligible(definition, allow_high_risk=True)[0])
        definition.save()
        client = APIClient()
        client.force_authenticate(owner)
        for url, body in (("/api/v1/automations/", {"name": "a", "task_definition": str(definition.pk)}),
                          ("/api/v1/rollouts/", {"definition_id": str(definition.pk)})):
            answer = client.post(url, body, format="json")
            self.assertEqual(answer.status_code, 400, url)
            self.assertIn("a wipe is asked for by a person", answer.content.decode())

    def test_what_asks_for_a_code_on_its_page_is_high_risk_here(self):
        """High risk is what makes a task ask for a code, and a playbook for its opt-in."""
        free = {"collect_recovery_keys", "check_baseline", "wake_host"}
        self.assertEqual({step for step in STEPS if ACTION_REGISTRY[step]["risk"] != "high"}, free)

    def test_an_earlier_step_can_not_fill_in_what_vigil_does(self):
        source = ("name: x\nactions:\n  - id: a\n    type: check_service\n    params: {service_name: nginx}\n"
                  "  - type: run_backup\n    params: {backup: '${{ steps.a.result.state }}'}\n")
        with self.assertRaisesMessage(SpecError, "can't use an earlier step's result"):
            parse_and_validate(source)
