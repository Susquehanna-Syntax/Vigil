"""Removing a container for good: the built-in task, what Vigil drops once the
host says it is gone, and clearing up after one that went some other way."""

from types import SimpleNamespace
from unittest.mock import patch

from django.contrib.auth import get_user_model
from django.test import TestCase
from rest_framework.test import APIClient

from apps.accounts.models import Role, UserProfile
from apps.hosts.container_history import record_container_task
from apps.hosts.models import (
    ContainerImageHistory, ContainerRollback, ContainerStack, DockerContainer, Host,
)
from apps.stacks.models import (
    ContainerUpdatePolicy, ContainerUpdateRun, ManagedStack, StackRevision,
)
from apps.tasks.models import TaskDefinition
from vigil import hooks


class _Case(TestCase):
    def setUp(self):
        self.host = Host.objects.create(hostname="h1", agent_token="a" * 64)
        self.other = Host.objects.create(hostname="h2", agent_token="b" * 64)
        self.policy = ContainerUpdatePolicy.objects.create(name="nightly")
        for host, name in ((self.host, "web"), (self.host, "db"), (self.other, "web")):
            ContainerImageHistory.objects.create(host=host, container_name=name, image_id="sha256:1")
            ContainerRollback.objects.create(host=host, container_name=name, image="x")
            for state in ("succeeded", "running"):
                ContainerUpdateRun.objects.create(policy=self.policy, host=host, container=name, state=state)

    def client_as(self, role):
        user = get_user_model().objects.create_user(role, password="pw")
        UserProfile.objects.create(user=user, role=role)
        client = APIClient()
        client.force_authenticate(user)
        return client

    def kept(self, host, name):
        """(images, rollbacks, update runs) still recorded."""
        by_name = {"host": host, "container_name": name}
        return (ContainerImageHistory.objects.filter(**by_name).count(),
                ContainerRollback.objects.filter(**by_name).count(),
                ContainerUpdateRun.objects.filter(host=host, container=name).count())


class RemoveTaskTests(_Case):
    def finish(self, status="ok", removed=True, **params):
        record_container_task(SimpleNamespace(
            host=self.host,
            params={"steps": [{"id": "remove", "action": "remove_container",
                               "params": {"container_name": "web", **params}}]},
            result_data={"steps": [{"id": "remove", "status": status, "result": {"removed": removed}}]}))
        return self.kept(self.host, "web")

    def test_the_built_in_task_is_high_risk_and_forgets(self):
        task = TaskDefinition.objects.get(name="Remove container", owner=None)
        self.assertEqual(task.risk_level, "high")
        [step] = task.parsed_spec["actions"]
        self.assertEqual((step["params"]["volumes"], step["params"]["forget"]), ("true", "true"))

    def test_history_goes_only_when_the_host_says_it_is_gone(self):
        self.assertEqual(self.finish(status="failed", forget="true"), (1, 1, 2))
        self.assertEqual(self.finish(removed=False, forget="true"), (1, 1, 2))
        self.assertEqual(self.finish(), (1, 1, 2), "a script that replaces a container keeps its history")
        self.assertEqual(self.finish(forget="true"), (0, 0, 1), "an update still running is left to finish")
        self.assertEqual(self.kept(self.host, "db"), (1, 1, 2))
        self.assertEqual(self.kept(self.other, "web"), (1, 1, 2))


class ForgetTests(_Case):
    def forget(self, client, name="web", host=None):
        query = f"?name={name}" if name else ""
        return client.delete(f"/api/v1/hosts/{(host or self.host).id}/containers/history/{query}")

    def test_a_container_that_is_gone(self):
        with patch.object(hooks, "emit") as emit:
            response = self.forget(self.client_as(Role.OPERATOR))
        self.assertEqual((response.status_code, response.json()), (200, {"deleted": 3}))
        self.assertEqual(self.kept(self.host, "web"), (0, 0, 1))
        self.assertEqual(self.kept(self.other, "web"), (1, 1, 2))
        self.assertEqual(emit.call_args.args, ("container_history_forgotten",))

    def test_one_that_is_still_there_is_not_forgotten(self):
        DockerContainer.objects.create(host=self.host, name="web", container_id="c1", state="exited")
        self.assertEqual(self.forget(self.client_as(Role.OPERATOR)).status_code, 409)
        self.assertEqual(self.kept(self.host, "web"), (1, 1, 2))

    def test_who_may(self):
        self.assertEqual(self.forget(self.client_as(Role.VIEWER)).status_code, 403)
        self.assertIn(self.forget(APIClient()).status_code, (401, 403))
        self.assertEqual(self.forget(self.client_as(Role.OPERATOR), name="").status_code, 400)
        with patch("vigil.scoping.host_in_scope", return_value=False):
            self.assertEqual(self.forget(self.client_as(Role.ADMIN)).status_code, 404)
        self.assertEqual(self.kept(self.host, "web"), (1, 1, 2))


class DeleteStackTests(_Case):
    def setUp(self):
        super().setUp()
        self.stack = ManagedStack.objects.create(host=self.host, name="shop", compose_yaml="services: {}")
        StackRevision.objects.create(stack=self.stack, number=1, compose_yaml="services: {}")
        ContainerStack.objects.create(host=self.host, project="shop", ownership="managed")

    def delete(self):
        response = self.client_as(Role.ADMIN).delete(f"/api/v1/stacks/{self.stack.id}/")
        self.assertEqual(response.status_code, 204)
        self.assertFalse(StackRevision.objects.exists())

    def test_a_stack_that_is_down_leaves_the_list(self):
        self.delete()
        self.assertFalse(ContainerStack.objects.exists())

    def test_one_that_still_runs_is_no_longer_vigils(self):
        DockerContainer.objects.create(host=self.host, name="web", container_id="c1", stack="shop")
        self.delete()
        self.assertEqual(ContainerStack.objects.get().ownership, "external")
