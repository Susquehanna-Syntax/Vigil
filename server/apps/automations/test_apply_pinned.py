import uuid

from django.contrib.auth import get_user_model
from django.test import TestCase

from apps.hosts.models import Host
from apps.playbooks.models import Playbook
from apps.tasks.models import TaskDefinition

from .models import Automation
from .views import apply_fields


class ApplyPinnedTests(TestCase):
    def setUp(self):
        self.user = get_user_model().objects.create_user("apply-user", password="x")
        self.definition = self.make_definition("pkg")
        self.host = Host.objects.create(
            hostname="apply-host", agent_token=uuid.uuid4().hex,
            status=Host.Status.ONLINE, mode=Host.Mode.MANAGED,
        )
        self.playbook = Playbook.objects.create(name="Apply playbook", created_by=self.user)

    def make_definition(self, name, *, risk="standard", inputs=None):
        return TaskDefinition.objects.create(
            name=name, risk_level=risk, yaml_source="",
            parsed_spec={
                "inputs": inputs or [],
                "actions": [{"type": "restart_service", "params": {"service_name": "nginx"}}],
            },
        )

    def make_automation(self, **overrides):
        values = {
            "name": "ok", "trigger": Automation.Trigger.EVENT,
            "event": "alert_sent", "action_kind": Automation.ActionKind.TASK,
            "task_definition": self.definition, "target": Automation.Target.EVENT_HOST,
            "created_by": self.user,
        }
        values.update(overrides)
        return Automation(**values)

    def test_error_table(self):
        high = self.make_definition("High", risk="high")
        required = self.make_definition(
            "Required", inputs=[{"id": "token", "type": "text", "required": True}],
        )
        cases = [
            ("trigger", self.make_automation(), {"trigger": "bad"}, "invalid trigger"),
            ("event", self.make_automation(), {"event": "made_up"}, "unknown event 'made_up'"),
            ("match field", self.make_automation(), {"match_field": "bad"}, "invalid match_field"),
            ("match mode", self.make_automation(), {"match_mode": "bad"}, "invalid match_mode"),
            ("condition logic", self.make_automation(), {"condition_logic": "bad"},
             "invalid condition_logic"),
            ("conditions list", self.make_automation(), {"conditions": "bad"},
             "conditions must be a list"),
            ("condition field", self.make_automation(),
             {"conditions": [{"field": "bad", "op": "equals", "value": "x"}]},
             "condition 1: unknown field 'bad'"),
            ("dispatch mode", self.make_automation(), {"dispatch_mode": "bad"},
             "dispatch_mode must be 'direct' or 'rollout'"),
            ("action kind", self.make_automation(), {"action_kind": "bad"}, "invalid action_kind"),
            ("target", self.make_automation(), {"target": "bad"}, "invalid target"),
            ("name", self.make_automation(), {"name": " "}, "name is required"),
            ("event required", self.make_automation(), {"event": ""},
             "an event trigger needs an event"),
            ("task required", self.make_automation(), {"task_definition": None},
             "pick a task definition"),
            ("playbook required", self.make_automation(
                action_kind=Automation.ActionKind.PLAYBOOK, task_definition=None, playbook=None),
             {}, "pick a playbook"),
            ("playbook name", self.make_automation(
                action_kind=Automation.ActionKind.PLAYBOOK, task_definition=None, playbook=None),
             {"playbook_name": "Missing"}, "no playbook named 'Missing'"),
            ("scheduled target", self.make_automation(
                trigger=Automation.Trigger.SCHEDULE, event="", target=Automation.Target.EVENT_HOST),
             {}, "a scheduled automation needs a concrete target (tags, a host, or all)"),
            ("high risk sync", self.make_automation(task_definition=high),
             {"task_auto_sync": True},
             "The latest High is high risk: turn on Allow high-risk in this automation before following its edits"),
            ("inputs shape", self.make_automation(), {"inputs": "bad"},
             "inputs must be a mapping of input id to value"),
            ("inputs values", self.make_automation(), {"inputs": {"x": []}},
             "inputs must be a mapping of input id to value"),
            ("inputs limit", self.make_automation(),
             {"inputs": {str(i): "x" for i in range(17)}},
             "inputs must be a mapping of input id to value"),
            ("input declaration", self.make_automation(task_definition=required), {"inputs": {}},
             "input 'token' is required"),
            ("params shape", self.make_automation(), {"params_override": "bad"},
             "params_override must be an object"),
            ("params declaration", self.make_automation(),
             {"params_override": {"0": {"bogus": "x"}}},
             "'bogus' is not a parameter of restart_service"),
        ]
        for label, automation, data, expected in cases:
            with self.subTest(label=label):
                self.assertEqual(apply_fields(automation, data), expected)

    def test_first_error_wins(self):
        cases = [
            ({"trigger": "bad", "event": "made_up"}, "invalid trigger"),
            ({"event": "made_up", "match_field": "bad"}, "unknown event 'made_up'"),
            ({"match_field": "bad", "match_mode": "bad"}, "invalid match_field"),
            ({"conditions": "bad", "dispatch_mode": "bad"}, "conditions must be a list"),
            ({"dispatch_mode": "bad", "action_kind": "bad"},
             "dispatch_mode must be 'direct' or 'rollout'"),
            ({"inputs": "bad", "target": "bad"}, "inputs must be a mapping of input id to value"),
            ({"target": "bad", "name": ""}, "invalid target"),
            ({"name": "", "event": ""}, "name is required"),
        ]
        for data, expected in cases:
            with self.subTest(data=data):
                self.assertEqual(apply_fields(self.make_automation(), data), expected)

    def test_fields_before_an_error_keep_their_existing_mutation_behavior(self):
        automation = self.make_automation()
        self.assertEqual(apply_fields(automation, {
            "name": "  renamed  ", "enabled": False, "trigger": "bad",
        }), "invalid trigger")
        self.assertEqual(automation.name, "renamed")
        self.assertFalse(automation.enabled)
        self.assertEqual(automation.trigger, Automation.Trigger.EVENT)

    def test_valid_field_groups_are_applied(self):
        automation = self.make_automation()
        error = apply_fields(automation, {
            "name": "  renamed  ", "enabled": False, "trigger": "schedule", "event": "",
            "min_severity": "critical", "event_tags": [" one ", "", "two"],
            "event_host": str(self.host.id), "match_text": "  text  ",
            "match_field": "message", "match_mode": "equals", "condition_logic": "any",
            "conditions": [{"field": "severity", "op": "gte", "value": "warning"}],
            "cron": {"minute": " 5 ", "hour": " 2 ", "dom": "", "month": " 3 ", "dow": " 4 "},
            "dispatch_mode": "rollout", "action_kind": "task", "task_auto_sync": False,
            "params_override": {}, "inputs": {}, "target": "all",
            "target_tags": [" one ", "", "two"], "target_host": str(self.host.id),
        })
        self.assertIsNone(error)
        self.assertEqual(automation.name, "renamed")
        self.assertFalse(automation.enabled)
        self.assertEqual(automation.trigger, Automation.Trigger.SCHEDULE)
        self.assertEqual(automation.event_tags, ["one", "two"])
        self.assertEqual(automation.target_tags, ["one", "two"])
        self.assertEqual(automation.event_host, self.host)
        self.assertEqual(automation.target_host, self.host)
        self.assertEqual(automation.match_text, "text")
        self.assertEqual(automation.cron_minute, "5")
        self.assertEqual(automation.cron_hour, "2")
        self.assertEqual(automation.cron_dom, "*")
        self.assertEqual(automation.cron_month, "3")
        self.assertEqual(automation.cron_dow, "4")
        self.assertEqual(automation.dispatch_mode, Automation.DispatchMode.ROLLOUT)
        self.assertEqual(automation.conditions, [
            {"field": "severity", "op": "gte", "value": "warning"},
        ])
