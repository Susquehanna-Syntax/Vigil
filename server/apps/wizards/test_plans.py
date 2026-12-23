"""Wizards that make a plan, the machines question, and a wizard made from a plan."""

import json
from unittest import mock, skipUnless

from django.apps import apps
from django.contrib.auth import get_user_model
from django.test import TestCase

from apps.accounts.models import Role, UserProfile
from apps.automations.models import Automation
from apps.baselines.models import Baseline
from apps.hosts.models import Host
from apps.playbooks.models import Playbook
from apps.tasks.models import Task, TaskDefinition

from .models import Wizard, WizardRun
from .render import RenderError, render_template, static_validate_template
from .steps import StepsError, validate_steps

URL = "/api/v1/wizards/"
WHO = [{"id": "s", "title": "S", "fields": [{"id": "who", "type": "machines", "label": "Who"}]}]


def user(name, role=Role.ADMIN):
    made = get_user_model().objects.create_user(name, password="x")
    UserProfile.objects.create(user=made, role=role)
    return made


def host(name, *tags):
    return Host.objects.create(hostname=name, status=Host.Status.ONLINE, mode=Host.Mode.MANAGED,
                               tags=list(tags), agent_token=name)


def restart(service="nginx", **more):
    return {"kind": "action", "action": "restart_service", "params": {"service_name": service}, "run": "worked", **more}


class PlanCase(TestCase):
    def setUp(self):
        self.admin = user("boss")
        self.client.force_login(self.admin)
        self.web, self.db = host("web-1", "web"), host("db-1", "db")
        code = mock.patch("apps.accounts.totp.require_totp_confirmation", return_value=None)
        self.code = code.start()
        self.addCleanup(code.stop)

    def post(self, where, body):
        return self.client.post(URL + where, json.dumps(body), content_type="application/json")

    def save(self, ask=(), name="Restart something", **plan):
        plan = {"name": "Nginx is fresh", "steps": [restart()], "target": "tags", "target_tags": ["web"],
                "when": "now", **plan}
        return self.post("from-plan/", {"plan": plan, "ask": list(ask), "name": name})

    def use(self, wizard, what="create", **answers):
        return self.post(f"{wizard['id']}/{what}/", {"answers": answers})

    @staticmethod
    def asked(wizard):
        return [field["id"] for step in wizard["steps"] for field in step["fields"]]


class FromPlanTests(PlanCase):
    def test_it_asks_what_was_ticked_and_keeps_the_rest(self):
        made = self.save(["0.service_name", "machines"])
        self.assertEqual(made.status_code, 201, made.content)
        wizard = made.json()
        self.assertEqual(self.asked(wizard), ["service_name", "machines", "name", "site"])
        self.assertEqual(wizard["steps"][0]["fields"][0]["default"], "nginx")
        ran = self.use(wizard, service_name="caddy", machines={"target": "hosts", "target_hosts": [str(self.db.pk)]})
        self.assertEqual(ran.status_code, 201, ran.content)
        self.assertEqual([t.host for t in Task.objects.all()], [self.db])
        self.assertEqual((ran.json()["created"]["kind"], ran.json()["run"]["created_type"]), ("run", "run"))
        definition = Playbook.objects.get().steps.get().definition
        self.assertEqual(definition.parsed_spec["actions"][0]["params"], {"service_name": "caddy"})

    def test_it_can_ask_when(self):
        wizard = self.save(["when"]).json()
        made = self.use(wizard, name="Kept", when="always")
        self.assertEqual(made.json()["created"]["kind"], "baseline")
        self.assertEqual(Baseline.objects.get().target_tags, ["web"])

    def test_a_schedule_keeps_every_part(self):
        wizard = self.save(["clock"], when="event", event={"trigger": "schedule"},
                           schedule={"minute": "5", "hour": "4", "dow": "1"}).json()
        clock = next(f for s in wizard["steps"] for f in s["fields"] if f["id"] == "clock")
        self.assertEqual(clock["default"], {"minute": "5", "hour": "4", "day": "*", "month": "*", "weekday": "1"})
        self.use(wizard, clock={"minute": "0", "hour": "6", "day": "15", "month": "*", "weekday": "*"})
        made = Automation.objects.get()
        self.assertEqual((made.cron_minute, made.cron_hour, made.cron_dom, made.cron_dow), ("0", "6", "15", "*"))

    def test_two_fields_of_one_name_get_their_own_question(self):
        wizard = self.save(["0.service_name", "1.service_name"], steps=[restart("a"), restart("b")]).json()
        self.assertEqual(self.asked(wizard)[:2], ["service_name", "service_name_2"])

    def test_a_private_task_is_carried_with_its_placeholders(self):
        from apps.tasks.views._common import _save_definition_from_yaml
        text = ("name: Say\nrisk: low\ninputs:\n  - id: svc\n    type: text\n    label: Which\n    required: true\n"
                "actions:\n  - id: a\n    type: check_service\n    params:\n      service_name: '{{ inputs.svc }}'\n")
        own = TaskDefinition(owner=self.admin, visibility=TaskDefinition.Visibility.PRIVATE)
        _save_definition_from_yaml(own, text)
        own.save()
        made = self.save(["0.svc"], steps=[{"kind": "task", "definition_id": str(own.pk), "inputs": {}, "run": "worked"}])
        self.assertEqual(made.status_code, 201, made.content)
        self.client.force_login(user("second"))
        ran = self.use(made.json(), svc="sshd")
        self.assertEqual(ran.status_code, 201, ran.content)
        step = Playbook.objects.get().steps.get()
        self.assertEqual((step.definition.yaml_source, step.inputs), (text, {"svc": "sshd"}))

    def test_someone_else_s_private_task_is_not_found(self):
        from apps.tasks.views._common import _save_definition_from_yaml
        theirs = TaskDefinition(owner=user("other"), visibility=TaskDefinition.Visibility.PRIVATE)
        _save_definition_from_yaml(theirs, "name: Secret\nrisk: low\nactions:\n  - id: a\n    type: clear_temp_files\n")
        theirs.save()
        made = self.save(steps=[{"kind": "task", "definition_id": str(theirs.pk), "run": "worked"}])
        self.assertEqual((made.status_code, made.json()["errors"]), (400, ["Step 1: that task was not found"]))

    def test_an_empty_field_must_be_asked(self):
        bare = [{"kind": "action", "action": "restart_service", "params": {}, "run": "worked"}]
        self.assertIn("needs “Service name”", self.save(steps=bare).json()["errors"][0])
        self.assertEqual(self.save(["0.service_name"], steps=bare).status_code, 201)
        self.assertEqual(self.save(steps=[]).status_code, 400)

    def test_the_same_name_twice_is_fine(self):
        self.assertEqual([self.save().json()["slug"] for _ in range(3)],
                         ["restart-something", "restart-something-2", "restart-something-3"])

    def test_only_who_may_write_wizards(self):
        self.client.force_login(user("op", Role.OPERATOR))
        self.assertEqual(self.save().status_code, 403)
        self.assertFalse(Wizard.objects.filter(builtin=False).exists())


class UseTests(PlanCase):
    def test_preview_says_what_is_wrong_and_writes_nothing(self):
        wizard = self.save(["machines"]).json()
        seen = self.use(wizard, "preview", machines={"target": "tags", "target_tags": ["nobody"]}).json()
        self.assertEqual(seen["errors"], ["No machine matches."])
        seen = self.use(wizard, "preview", machines={"target": "all"}).json()
        self.assertEqual((seen["errors"], seen["hosts"], seen["object"]["target"]), ([], 2, "all"))
        self.assertFalse(Playbook.objects.exists() or WizardRun.objects.exists())

    def test_a_wrong_code_makes_nothing(self):
        wizard = self.save(steps=[{"kind": "action", "action": "reboot", "params": {}, "run": "worked"}]).json()
        self.code.return_value = "Wrong code"
        made = self.use(wizard)
        self.assertEqual((made.status_code, made.json()["needs_totp"]), (401, True))
        self.assertFalse(Playbook.objects.exists() or Task.objects.exists() or WizardRun.objects.exists())

    def test_an_operator_cannot_use_one(self):
        wizard = self.save().json()
        self.client.force_login(user("op", Role.OPERATOR))
        self.assertEqual([self.use(wizard, what).status_code for what in ("preview", "create")], [403, 403])

    def test_an_answer_stays_a_value(self):
        wizard = self.save(["0.service_name"]).json()
        self.use(wizard, service_name="x', action: reboot #{{ answers.name }}")
        action = Playbook.objects.get().steps.get().definition.parsed_spec["actions"][0]
        self.assertEqual((action["type"], action["params"]["service_name"]),
                         ("restart_service", "x', action: reboot #{{ answers.name }}"))

    def test_a_template_of_the_wrong_shape_is_refused_not_a_fault(self):
        steps = [{"id": "s", "title": "S", "fields": [{"id": "a", "type": "text", "label": "A"}]}]
        for template in ("steps: 7", "steps: [7]", "steps:\n  - {kind: action, params: 3}", "when: never", "[]"):
            seen = self.post("try/", {"target": "plan", "steps": steps, "template": template, "answers": {"a": "x"}})
            self.assertEqual(seen.status_code, 200, (template, seen.content))
            self.assertTrue(seen.json()["errors"], template)


class MachinesAnswerTests(PlanCase):
    def answer(self, value, who=None):
        return render_template("m: '{{ answers.who }}'", WHO, {"who": value}, who or self.admin)["m"]

    def test_only_what_the_choice_uses_is_kept(self):
        self.assertEqual(self.answer({"target": "tags", "target_tags": ["web"], "target_hosts": ["junk"]}),
                         {"target": "tags", "target_site": None, "target_tags": ["web"], "target_hosts": []})
        self.assertEqual(self.answer({"target": "hosts", "target_hosts": [str(self.web.pk)]})["target_hosts"],
                         [str(self.web.pk)])

    def test_what_names_nothing_is_refused(self):
        for value in ("all", {"target": "everything"}, {"target": "tags"}, {"target": "tags", "target_tags": [3]},
                      {"target": "hosts", "target_hosts": []}, {"target": "hosts", "target_hosts": ["x"]},
                      {"target": "hosts", "target_hosts": [str(self.admin.pk)]}, {"target": "site"},
                      {"target": "all", "extra": 1}):
            with self.subTest(value), self.assertRaises(RenderError):
                self.answer(value)

    def test_the_new_parts_of_a_definition(self):
        validate_steps([{"id": "s", "title": "S", "fields": [{"id": "a", "type": "text", "multiline": True}]}])
        with self.assertRaises(StepsError):
            validate_steps([{"id": "s", "title": "S", "fields": [{"id": "a", "type": "text", "multiline": "yes"}]}])
        self.assertEqual(render_template("a: {$text: '{{ inputs.x }}'}", WHO, {"who": {"target": "all"}}),
                         {"a": "{{ inputs.x }}"})
        for wrong in ("a: {$text: 3}", "a: {$text: x, b: 1}"):
            self.assertTrue(static_validate_template(wrong, WHO))


@skipUnless(apps.is_installed("apps_business.sites"), "needs the Business apps")
class OtherSiteTests(PlanCase):
    """An admin of one site can use a wizard for that site only."""

    def setUp(self):
        super().setUp()
        self.wizard = self.save(["machines", "when"]).json()
        from vigil import test_site_isolation as walk
        from vigil.licensing import reload, set_license

        reload()
        set_license(walk._business_license())
        self.addCleanup(reload)
        site = apps.get_model("business_sites", "Site")
        self.west, self.east = site.objects.create(name="West", slug="w"), site.objects.create(name="East", slug="e")
        placed = apps.get_model("business_sites", "HostSiteAssignment")
        placed.objects.update_or_create(host=self.web, defaults={"site": self.west})
        placed.objects.update_or_create(host=self.db, defaults={"site": self.east})
        dana = get_user_model().objects.create_user("dana", password="x")
        apps.get_model("business_sites", "UserSiteRole").objects.create(user=dana, site=self.west, role="admin")
        self.client.force_login(dana)

    def test_nothing_reaches_or_lands_in_another_site(self):
        own, other = str(self.west.pk), str(self.east.pk)
        for site, machines in ((other, {"target": "all"}), (own, {"target": "site", "target_site": other}),
                               (own, {"target": "hosts", "target_hosts": [str(self.db.pk)]}), (None, {"target": "all"})):
            for when in ("now", "always"):
                made = self.use(self.wizard, site=site, machines=machines, when=when)
                self.assertIn(made.status_code, (400, 403, 404), (site, machines, made.content))
        self.assertFalse(Playbook.objects.exists() or Task.objects.exists() or Baseline.objects.exists())

    def test_their_own_site_works(self):
        made = self.use(self.wizard, site=str(self.west.pk), machines={"target": "all"}, when="now")
        self.assertEqual(made.status_code, 201, made.content)
        self.assertEqual([t.host for t in Task.objects.all()], [self.web])
