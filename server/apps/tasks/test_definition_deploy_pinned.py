import uuid
from unittest.mock import patch

from django.contrib.auth import get_user_model
from django.test import TestCase
from rest_framework.response import Response

from apps.accounts.models import Role, UserProfile
from apps.hosts.models import Host
from apps.tasks.models import Task, TaskDefinition, TaskRun
from apps.tasks.spec import SpecError, parse_and_validate


CHECK = """name: Deploy check
risk: low
actions:
  - id: c
    type: check_service
    params: { service_name: sshd }
"""

REQUIRED_INPUT = """name: Required input
risk: low
inputs:
  - id: token
    type: text
    required: true
actions:
  - id: c
    type: check_service
    params: { service_name: sshd }
"""

TARGET_TAG = """name: Target tag
risk: low
target_tags: [required]
actions:
  - id: c
    type: check_service
    params: { service_name: sshd }
"""


class DefinitionDeployPinnedTests(TestCase):
    def setUp(self):
        self.user = get_user_model().objects.create_user("deploy-user", password="pw")
        UserProfile.objects.create(user=self.user, role=Role.ADMIN)
        self.client.force_login(self.user)
        self.host = Host.objects.create(
            hostname="h1", agent_token="tok-h1", status=Host.Status.ONLINE,
            mode=Host.Mode.FULL_CONTROL, agent_allowlist=None,
        )
        self.definition = self.make_definition()

    def make_definition(self, yaml_source=CHECK, owner=None):
        return TaskDefinition.objects.create(
            owner=owner or self.user, name="Deploy check", yaml_source=yaml_source,
            parsed_spec=parse_and_validate(yaml_source),
        )

    def deploy(self, body=None, definition=None, totp_error=None):
        payload = {"host_ids": [str(self.host.id)], "totp": "123456"}
        payload.update(body or {})
        definition = definition or self.definition
        with patch("apps.accounts.totp.require_totp_confirmation", return_value=totp_error):
            return self.client.post(
                f"/api/v1/tasks/definitions/{definition.id}/deploy/",
                payload, content_type="application/json",
            )

    def assert_error(self, response, status, error):
        self.assertEqual(response.status_code, status, response.content)
        self.assertEqual(response.json()["error"], error)
        self.assertFalse(TaskRun.objects.exists())
        self.assertFalse(Task.objects.exists())

    def test_target_and_input_errors(self):
        cases = [
            ({"tags": "web"}, "tags must be a list of strings"),
            ({"tags": [1]}, "tags must be a list of strings"),
            ({"tags": [" ", ""]}, "tags is empty after normalization"),
            ({"tags": ["missing"]}, "no eligible hosts match tags: ['missing']"),
            ({"host_ids": []}, "host_ids must be a non-empty list"),
            ({"host_ids": "bad"}, "host_ids must be a non-empty list"),
            ({"inputs": "bad"}, "inputs must be an object"),
        ]
        for body, expected in cases:
            with self.subTest(body=body):
                self.assert_error(self.deploy(body), 400, expected)

    def test_missing_and_invisible_definitions_and_hosts(self):
        self.assert_error(
            self.deploy({"host_ids": [str(uuid.uuid4())]}), 404,
            "One or more hosts not found",
        )
        other = get_user_model().objects.create_user("other-deploy-user", password="pw")
        invisible = self.make_definition(owner=other)
        self.assert_error(self.deploy(definition=invisible), 404, "Not found")
        response = self.client.post(
            f"/api/v1/tasks/definitions/{uuid.uuid4()}/deploy/",
            {"host_ids": [str(self.host.id)]}, content_type="application/json",
        )
        self.assertEqual(response.status_code, 404)

    def test_confirmation_and_security_check_order(self):
        self.assert_error(self.deploy(totp_error="TOTP code required"), 401, "TOTP code required")
        self.assert_error(
            self.deploy({"host_ids": []}, totp_error="TOTP code required"), 400,
            "host_ids must be a non-empty list",
        )
        self.assert_error(
            self.deploy({"inputs": "bad"}, totp_error="TOTP code required"), 401,
            "TOTP code required",
        )
        other = get_user_model().objects.create_user("other-order-user", password="pw")
        invisible = self.make_definition(owner=other)
        self.assert_error(
            self.deploy({"tags": "bad"}, definition=invisible, totp_error="TOTP code required"),
            404, "Not found",
        )

    def test_spec_and_policy_errors(self):
        required = self.make_definition(REQUIRED_INPUT)
        self.assert_error(self.deploy(definition=required), 400, "input 'token' is required")

        empty = self.make_definition()
        empty.parsed_spec["actions"] = []
        empty.save(update_fields=["parsed_spec"])
        self.assert_error(self.deploy(definition=empty), 400, "definition has no actions")

        with patch("apps.tasks.dispatch.resolve_task_spec", side_effect=SpecError("resolve failed")):
            self.assert_error(self.deploy(), 400, "resolve failed")
        with patch("apps.tasks.views.deploy._validate_schedule", side_effect=SpecError("schedule failed")):
            self.assert_error(self.deploy({"schedule": {}}), 400, "schedule failed")

    def test_host_status_mode_and_target_tags(self):
        offline = Host.objects.create(
            hostname="offline", agent_token="tok-offline", status=Host.Status.OFFLINE,
            mode=Host.Mode.FULL_CONTROL, agent_allowlist=None,
        )
        self.assert_error(
            self.deploy({"host_ids": [str(offline.id)]}), 400,
            "Host offline is not online",
        )
        monitor = Host.objects.create(
            hostname="monitor", agent_token="tok-monitor", status=Host.Status.ONLINE,
            mode=Host.Mode.MONITOR, agent_allowlist=None,
        )
        self.assert_error(
            self.deploy({"host_ids": [str(monitor.id)]}), 400,
            "Host monitor is in monitor mode",
        )
        tagged = self.make_definition(TARGET_TAG)
        self.assert_error(
            self.deploy(definition=tagged), 400,
            "Host h1 doesn't carry any of the required target_tags (['required']). Host tags: (none).",
        )

    def test_refusal_authorization_and_dispatch_errors(self):
        refusing = Host.objects.create(
            hostname="refusing", agent_token="tok-refusing", status=Host.Status.ONLINE,
            mode=Host.Mode.MANAGED, agent_allowlist=["hunt_file"],
        )
        response = self.deploy({"host_ids": [str(refusing.id)]})
        self.assert_error(response, 400, "every selected host would refuse this task")
        self.assertEqual(response.json()["skipped"][0]["hostname"], "refusing")

        with patch("apps.tasks.authz.run_denied", return_value=Response({"error": "denied"}, status=403)):
            self.assert_error(self.deploy(), 403, "denied")
        with patch("apps.tasks.dispatch.task_params", side_effect=SpecError("params failed")):
            self.assert_error(self.deploy(), 400, "params failed")

    def test_successful_dispatch_still_returns_a_run(self):
        response = self.deploy()
        self.assertEqual(response.status_code, 201, response.content)
        self.assertEqual(response.json()["skipped"], [])
        self.assertEqual(TaskRun.objects.count(), 1)
        self.assertEqual(Task.objects.count(), 1)
