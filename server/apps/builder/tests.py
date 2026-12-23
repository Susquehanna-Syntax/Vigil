"""The builder: what each choice makes, what it refuses, and what it asks first."""

import json
from types import SimpleNamespace
from unittest import mock, skipUnless

from django.apps import apps
from django.contrib.auth import get_user_model
from django.test import TestCase

from apps.automations.models import Automation
from apps.baselines.models import Baseline
from apps.hosts.models import Host
from apps.playbooks.models import Playbook
from apps.stacks.models import VolumeBackupPolicy
from apps.tasks.models import PatchRollout, PatchWave, Task, TaskDefinition, TaskRun
from apps.tasks.registry import ACTION_REGISTRY

from . import cards, describe
from .models import Draft
from .names import with_names

URL = "/api/v1/builder/"


def step(action="restart_service", run="worked", **params):
    if action == "restart_service" and not params:
        params = {"service_name": "nginx"}
    return {"kind": "action", "action": action, "params": params, "run": run}


class BuilderCase(TestCase):
    def setUp(self):
        self.admin = get_user_model().objects.create_superuser("boss", password="x")
        self.client.force_login(self.admin)
        self.web = [self.host(f"web-{n}", ["web"]) for n in (1, 2)]
        self.db = self.host("db-1", ["db"])
        # The code itself is tested with sign-in; here it is right unless a test says not.
        code = mock.patch("apps.builder.views.require_totp_confirmation", return_value=None)
        self.code = code.start()
        self.addCleanup(code.stop)

    def host(self, name, tags):
        return Host.objects.create(hostname=name, status=Host.Status.ONLINE, mode=Host.Mode.MANAGED,
                                   tags=tags, agent_token=name)

    def plan(self, **more):
        return {"name": "Nginx is fresh", "steps": [step()], "target": "tags", "target_tags": ["web"],
                "when": "now", **more}

    def post(self, where, body):
        return self.client.post(URL + where, json.dumps(body), content_type="application/json")

    def make(self, **more):
        return self.post("make/", {"plan": self.plan(**more)})


class CardTests(BuilderCase):
    def test_every_action_is_offered_or_left_out_on_purpose(self):
        offered = {card["action"] for card in cards.cards()}
        self.assertEqual(offered | cards.NOT_OFFERED, set(ACTION_REGISTRY) | cards.NOT_OFFERED)
        self.assertFalse(offered & cards.NOT_OFFERED)

    def test_every_field_explains_itself(self):
        silent = [(card["action"], field["name"]) for card in cards.cards()
                  for field in card["form"] if not field["hint"]]
        self.assertEqual(silent, [])

    def test_every_form_filled_with_its_examples_makes_a_valid_task(self):
        from .plan import PlanError, _definition

        refused = {}
        for card in cards.cards():
            # As the page sends it: text, for the required fields only.
            params = {f["name"]: f["choices"][0] if f["choices"] else ("true" if f["kind"] == "yesno" else f["example"])
                      for f in card["form"] if f["required"]}
            # These two take one of several fields.
            params |= {"execute_script": {"shell": "bash", "script": "true"}, "hunt_port": {"port": "22"},
                       "app_install_custom": {"sha256": "0" * 64},
                       "hunt_file": {"name": "*.jar"}, "hunt_process": {"name": "nginx"}}.get(card["action"], {})
            try:
                definition = _definition(self.admin, {"kind": "action", "action": card["action"], "params": params})
                # The form's warning has to be the task's own.
                if definition.risk_level != card["risk"]:
                    refused[card["action"]] = f"risk {definition.risk_level}, card says {card['risk']}"
            except PlanError as exc:
                refused[card["action"]] = str(exc)
        self.assertEqual(refused, {})

    def test_the_list_is_served_with_the_kind_of_each_field(self):
        rows = {row["action"]: row for row in self.client.get(URL + "actions/").json()}
        state = next(f for f in rows["app_ensure"]["form"] if f["name"] == "state")
        self.assertEqual((state["kind"], state["required"]), ("choice", True))
        self.assertIn("latest", state["choices"])

    def test_names_come_from_the_sites_somebody_is_an_admin_of(self):
        host = Host.objects.create(hostname="nas-1", agent_token="n" * 40)
        VolumeBackupPolicy.objects.create(host=host, name="Finance", folders=["/srv/finance"])

        def field(user):
            card = next(card for card in with_names(cards.cards(), user) if card["action"] == "run_backup")
            return card["form"][0]["kind"], card["form"][0]["choices"]

        self.assertEqual(field(self.admin), ("name", ["Finance"]))
        with mock.patch("apps.builder.names.is_admin_of", return_value=False):
            self.assertEqual(field(self.admin), ("text", []))

    def test_a_form_s_text_becomes_what_the_action_takes(self):
        self.assertEqual(cards.typed("reboot", {"delay_seconds": "60"}), {"delay_seconds": 60})
        self.assertEqual(cards.typed("restart_service", {"service_name": ""}), {})


class MakeTests(BuilderCase):
    def test_now_runs_it_once_on_every_machine_as_one_run(self):
        made = self.make()
        self.assertEqual(made.status_code, 201, made.content)
        run = TaskRun.objects.get()
        self.assertEqual((made.json()["kind"], made.json()["id"]), ("run", str(run.pk)))
        self.assertEqual((run.host_count, run.source), (2, "playbook"))
        self.assertEqual({t.host.hostname for t in Task.objects.all()}, {"web-1", "web-2"})
        self.code.assert_called_once()

    def test_always_makes_a_baseline_with_its_checks(self):
        rule = {"kind": "service", "params": {"name": "nginx", "state": "running"}, "os": "any"}
        made = self.make(when="always", checks=[rule], mode="enforce", max_tries=5)
        self.assertEqual(made.status_code, 201, made.content)
        baseline = Baseline.objects.get()
        self.assertEqual((baseline.name, baseline.mode, baseline.max_tries, baseline.target_tags),
                         ("Nginx is fresh", "enforce", 5, ["web"]))
        self.assertEqual(baseline.playbook, Playbook.objects.get())
        self.assertEqual(baseline.rules.count(), 1)
        self.code.assert_called_once()

    def test_always_without_risk_or_fixing_needs_no_code(self):
        self.assertEqual(self.make(when="always").status_code, 201)
        self.code.assert_not_called()

    def test_later_keeps_the_playbook_and_runs_nothing(self):
        # No machines chosen: whoever runs it chooses them.
        made = self.make(when="later", target="tags", target_tags=[])
        self.assertEqual(made.status_code, 201, made.content)
        self.assertEqual((made.json()["kind"], made.json()["id"]), ("playbook", str(Playbook.objects.get().pk)))
        self.assertFalse(Task.objects.exists() or Baseline.objects.exists() or Automation.objects.exists())
        self.code.assert_not_called()

    def test_later_with_a_risky_step_still_takes_a_code(self):
        self.assertEqual(self.make(when="later", steps=[step("reboot")]).status_code, 201)
        self.code.assert_called_once()

    def test_a_clock_makes_an_automation(self):
        made = self.make(when="event", event={"trigger": "schedule"}, schedule={"minute": "30", "hour": "3", "dow": "0"},
                         target="hosts", target_tags=[], target_hosts=[str(self.db.pk)])
        self.assertEqual(made.status_code, 201, made.content)
        auto = Automation.objects.get()
        self.assertEqual((auto.cron_minute, auto.cron_hour, auto.cron_dow), ("30", "3", "0"))
        self.assertEqual((auto.target, auto.target_hosts), ("hosts", [str(self.db.pk)]))
        from apps.automations.engine import run_automation
        self.assertEqual(run_automation(auto), 1)
        self.assertEqual(Task.objects.get().host, self.db)

    def test_an_event_can_act_on_the_machine_it_happened_on(self):
        made = self.make(when="event", target="all", event={
            "trigger": "event", "event": "alert_sent", "min_severity": "critical", "same_host": True})
        self.assertEqual(made.status_code, 201, made.content)
        auto = Automation.objects.get()
        self.assertEqual((auto.target, auto.event, auto.min_severity), ("event_host", "alert_sent", "critical"))

    def test_waves_reach_only_the_chosen_machines_of_the_chosen_groups(self):
        for order, tag in enumerate(("web", "db"), 1):
            wave = PatchWave.objects.create(name=tag, order=order, tags=[tag], enabled=True, group_tags=[f"{tag} group"])
            wave.save()
        made = self.make(when="waves", wave_groups=["web group"], target="hosts", target_tags=[],
                         target_hosts=[str(self.web[0].pk), str(self.db.pk)])
        self.assertEqual(made.status_code, 201, made.content)
        rollout = PatchRollout.objects.get()
        self.assertEqual((rollout.wave_group_tag, rollout.host_ids), ("web group", [str(self.web[0].pk)]))
        self.assertEqual([t.host for t in Task.objects.all()], [self.web[0]])

    def test_the_same_action_again_uses_the_task_that_is_already_there(self):
        self.make(when="always")
        self.make(when="always", name="Another")
        self.assertEqual(TaskDefinition.objects.filter(owner=self.admin).count(), 1)

    def test_steps_can_look_at_the_step_before(self):
        made = self.make(when="always", steps=[
            step(), step("start_service", "failed", service_name="nginx"),
            step("check_service", "always", service_name="nginx"),
            step("update_container", container_name="web"), step("clear_temp_files", "changed")])
        self.assertEqual(made.status_code, 201, made.content)
        playbook = Playbook.objects.get()
        steps = list(playbook.steps.order_by("order"))
        self.assertEqual([s.on_failure for s in steps], ["continue", "continue", "stop", "stop", "stop"])
        self.assertEqual([node.get("if") for node in playbook.flow],
                         [None, 'steps.s1.status == "failed"', None, None, "steps.s4.result.updated == True"])
        # And back again, for a copy.
        copy = self.post("start/", {"kind": "playbook", "ids": [str(playbook.pk)]}).json()["plan"]
        self.assertEqual([s["run"] for s in copy["steps"]], ["worked", "failed", "always", "worked", "changed"])

    def test_a_plan_that_fails_halfway_leaves_nothing(self):
        with mock.patch("apps.automations.views.apply_fields", return_value="no such thing"):
            made = self.make(when="event", event={"trigger": "schedule"})
        self.assertEqual((made.status_code, made.json()["detail"]), (400, "no such thing"))
        self.assertFalse(Playbook.objects.exists() or TaskDefinition.objects.filter(owner=self.admin).exists())

    def test_switching_a_draft_on_removes_it(self):
        draft = Draft.objects.create(owner=self.admin, plan={})
        self.post("make/", {"plan": self.plan(when="always"), "draft_id": str(draft.pk)})
        self.assertFalse(Draft.objects.exists())


class GuardTests(BuilderCase):
    def test_a_wrong_code_makes_nothing(self):
        self.code.return_value = "Wrong code"
        for more in ({}, {"when": "always", "steps": [step("reboot")]}):
            made = self.make(**more)
            self.assertEqual((made.status_code, made.json()["needs_totp"]), (401, True))
        self.assertFalse(Playbook.objects.exists() or TaskDefinition.objects.filter(owner=self.admin).exists())

    def test_actions_that_belong_to_a_feature_cannot_be_smuggled_in(self):
        for action in ("update_agent", "local_admin_rotate", "stack_deploy", "no_such_action"):
            made = self.make(steps=[step(action, x="y")])
            self.assertEqual(made.status_code, 400, action)
        made = self.make(steps=[{"kind": "yaml", "yaml": "name: x\nactions:\n  - id: a\n    type: update_agent\n"}])
        self.assertEqual(made.status_code, 400)
        self.assertFalse(Task.objects.exists())

    def test_someone_else_s_private_task_is_not_found(self):
        other = get_user_model().objects.create_user("other", password="x")
        theirs = TaskDefinition.objects.create(owner=other, name="Theirs", yaml_source="", parsed_spec={"actions": []})
        made = self.make(steps=[{"kind": "task", "definition_id": str(theirs.pk)}])
        self.assertEqual(made.json()["detail"], "That task was not found")

    def test_monitor_only_and_waiting_machines_are_never_reached(self):
        Host.objects.filter(pk=self.web[0].pk).update(mode=Host.Mode.MONITOR)
        Host.objects.filter(pk=self.web[1].pk).update(status=Host.Status.PENDING)
        self.assertEqual(self.make().json()["detail"], "No machine matches.")

    def test_only_admins(self):
        self.client.force_login(get_user_model().objects.create_user("viewer", password="x"))
        for where in ("make/", "check/", "start/", "describe/", "drafts/"):
            self.assertEqual(self.post(where, {}).status_code, 403, where)

    def test_a_draft_is_its_writer_s_alone(self):
        draft = Draft.objects.create(owner=get_user_model().objects.create_superuser("two", password="x"), plan={})
        self.assertEqual(self.client.get(f"{URL}drafts/{draft.pk}/").status_code, 404)
        self.assertEqual(self.client.delete(f"{URL}drafts/{draft.pk}/").status_code, 404)
        self.assertEqual(self.client.get(URL + "drafts/").json(), [])


@skipUnless(apps.is_installed("apps_business.sites"), "needs the Business sites app")
class OtherSiteTests(BuilderCase):
    """An admin of one site can make nothing in, or for, another."""

    def setUp(self):
        super().setUp()
        from vigil import test_site_isolation as walk
        from vigil.licensing import reload, set_license

        reload()
        set_license(walk._business_license())
        self.addCleanup(reload)
        site = apps.get_model("business_sites", "Site")
        self.west, self.east = site.objects.create(name="West", slug="w"), site.objects.create(name="East", slug="e")
        placed = apps.get_model("business_sites", "HostSiteAssignment")
        placed.objects.update_or_create(host=self.web[0], defaults={"site": self.west})
        placed.objects.update_or_create(host=self.web[1], defaults={"site": self.east})
        dana = get_user_model().objects.create_user("dana", password="x")
        apps.get_model("business_sites", "UserSiteRole").objects.create(user=dana, site=self.west, role="admin")
        self.client.force_login(dana)

    def aim(self, site, when, **more):
        return self.make(site_id=str(self.west.pk), target="site", target_site=str(site.pk), when=when, **more)

    def test_naming_another_site_makes_nothing(self):
        for when in ("now", "always", "event"):
            made = self.aim(self.east, when)
            self.assertEqual(made.status_code, 400, (when, made.content))
            self.assertIn("site of your own", made.json()["detail"])
        self.assertEqual(self.make(site_id=str(self.east.pk), when="event").status_code, 404)
        self.assertFalse(Automation.objects.exists() or Baseline.objects.exists() or Playbook.objects.exists())
        self.assertFalse(Task.objects.exists())

    def test_their_own_site_works_and_reaches_only_itself(self):
        self.assertEqual(self.aim(self.west, "event").status_code, 201)
        from apps.automations.engine import _resolve_hosts
        self.assertEqual([h.hostname for h in _resolve_hosts(Automation.objects.get(), None)], ["web-1"])

    def test_machines_of_another_site_picked_by_hand_are_not_reached(self):
        both = [str(host.pk) for host in self.web]
        made = self.make(site_id=str(self.west.pk), target="hosts", target_hosts=both, when="now")
        self.assertEqual(made.status_code, 201, made.content)
        self.assertEqual({t.host.hostname for t in Task.objects.all()}, {"web-1"})
        made = self.make(name="By itself", site_id=str(self.west.pk), target="hosts", target_hosts=both, when="event")
        from apps.automations.engine import _resolve_hosts
        self.assertEqual([h.hostname for h in _resolve_hosts(Automation.objects.get(), None)], ["web-1"])


class CheckTests(BuilderCase):
    def check(self, **more):
        answer = self.post("check/", self.plan(**more))
        self.assertEqual(answer.status_code, 200, answer.content)
        return answer.json()

    def test_a_good_plan(self):
        self.assertEqual(self.check(), {"problems": [], "hosts": 2, "outside_waves": 0, "risky_steps": [],
                                        "needs_code": True})

    def test_it_says_which_step_is_wrong_and_writes_nothing(self):
        said = self.check(name="", steps=[step(), step("reboot"), step("restart_service", service_name="")])
        self.assertEqual(said["problems"], [{"step": None, "text": "Give it a name."},
                                            {"step": 2, "text": "Fill in service name"}])
        self.assertEqual(said["risky_steps"], [1])
        self.assertFalse(TaskDefinition.objects.filter(owner=self.admin).exists())

    def test_changed_needs_a_step_that_can_say_so(self):
        said = self.check(steps=[step(), step("reboot", "changed")])
        self.assertIn("does not say", said["problems"][0]["text"])

    def test_machines_outside_every_wave_are_counted(self):
        PatchWave.objects.create(name="First", order=1, tags=["web"], enabled=True)
        said = self.check(when="waves", target="all", target_tags=[])
        self.assertEqual((said["hosts"], said["outside_waves"]), (2, 1))


class StartTests(BuilderCase):
    def start(self, kind, *ids):
        return self.post("start/", {"kind": kind, "ids": [str(one) for one in ids]})

    def test_from_an_earlier_run(self):
        self.make()
        plan = self.start("run", TaskRun.objects.get().pk).json()["plan"]
        self.assertEqual(plan["target_hosts"], sorted(str(h.pk) for h in self.web))
        self.assertEqual(plan["steps"][0]["name"], "Restart service: nginx")

    def test_from_machines_that_drifted(self):
        self.make(when="always")
        baseline = Baseline.objects.get()
        states = {self.web[0].pk: "drift", self.web[1].pk: "good"}
        with mock.patch("apps.baselines.apply.standings", return_value=states):
            plan = self.start("drift", baseline.pk).json()["plan"]
        self.assertEqual(plan["target_hosts"], [str(self.web[0].pk)])
        self.assertEqual(len(plan["steps"]), 1)

    def test_what_is_not_there_is_refused_in_words(self):
        for kind in ("playbook", "library", "run", "hunt", "drift", "fixes"):
            answer = self.start(kind, "00000000-0000-0000-0000-000000000000")
            self.assertEqual(answer.status_code, 400, kind)
            self.assertTrue(answer.json()["detail"], kind)


class DescribeTests(BuilderCase):
    def ask(self, *answers):
        provider = SimpleNamespace(pk=1, name="Model")
        client = SimpleNamespace(complete=mock.Mock(side_effect=answers))
        with mock.patch.object(describe, "providers", return_value=[provider]), \
                mock.patch.object(describe, "provider_for", return_value=client):
            return self.post("describe/", {"text": "restart nginx"})

    def test_plain_actions_become_steps_with_forms(self):
        answer = self.ask("```yaml\nname: Nginx is up\nactions:\n  - id: a\n    type: restart_service\n"
                          "    params: {service_name: nginx}\n```").json()
        self.assertEqual(answer["plan"]["steps"], [step()])
        self.assertIn("Check each step", answer["note"])

    def test_actions_that_lean_on_each_other_stay_one_task(self):
        answer = self.ask("```yaml\nname: Up\nactions:\n  - id: a\n    type: check_service\n    params: {service_name: nginx}\n"
                          "  - id: b\n    type: start_service\n    params: {service_name: nginx}\n"
                          "    when: steps.a.result.active == False\n```").json()
        self.assertEqual([s["kind"] for s in answer["plan"]["steps"]], ["yaml"])

    def test_a_bad_answer_gets_one_more_try_and_is_never_a_step(self):
        bad = "```yaml\nname: x\nactions:\n  - id: a\n    type: invented\n```"
        answer = self.ask(bad, bad)
        self.assertEqual(answer.status_code, 400)

    def test_without_a_provider_it_says_where_to_add_one(self):
        self.assertIn("Settings", self.post("describe/", {"text": "x"}).json()["detail"])
