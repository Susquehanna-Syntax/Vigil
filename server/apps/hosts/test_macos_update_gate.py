"""An agent that does not know ``macos_update_scan`` is refused, not failed.

The scan is a task like any other, so the feature gate at check-in is what
keeps it off an old agent: the task fails with a message naming the feature
before it is ever handed down. Hosts whose agent reports ``macos_updates`` get
it dispatched normally.
"""
import secrets

from django.test import TestCase
from rest_framework.test import APIClient

from apps.hosts.models import Host
from apps.tasks.models import Task

_CHECKIN = "/api/v1/checkin"


def _make_task(host, *, action="macos_update_scan", params=None, **kw):
    return Task.objects.create(host=host, action=action, params=params or {},
                               state=Task.State.PENDING,
                               nonce=secrets.token_hex(32), **kw)


class MacosScanFeatureGateTests(TestCase):
    def setUp(self):
        self.client = APIClient()

    def _host(self, name, features):
        return Host.objects.create(hostname=name, agent_token=f"tok-{name}",
                                   status=Host.Status.ONLINE, mode="managed",
                                   agent_features=features)

    def _checkin(self, host):
        return self.client.post(_CHECKIN, {"hostname": host.hostname}, format="json",
                                HTTP_AUTHORIZATION=f"Bearer {host.raw_agent_token}")

    def test_scan_to_a_host_without_the_feature_is_refused(self):
        host = self._host("mac-old", ["signed_v2"])
        task = _make_task(host)
        self.assertEqual(self._checkin(host).status_code, 200)
        task.refresh_from_db()
        self.assertEqual(task.state, Task.State.FAILED)
        self.assertIn("macos_updates", task.result_output)
        self.assertIn("update the agent", task.result_output.lower())

    def test_a_multi_step_task_is_refused_by_its_scan_step(self):
        host = self._host("mac-old-2", ["signed_v2"])
        task = _make_task(host, action="_script",
                          params={"steps": [{"action": "check_service"},
                                            {"action": "macos_update_scan"}]})
        self._checkin(host)
        task.refresh_from_db()
        self.assertEqual(task.state, Task.State.FAILED)
        self.assertIn("macos_updates", task.result_output)

    def test_a_host_with_the_feature_keeps_the_task_pending(self):
        host = self._host("mac-new", ["signed_v2", "macos_updates"])
        task = _make_task(host)
        self._checkin(host)
        task.refresh_from_db()
        self.assertNotEqual(task.state, Task.State.FAILED)

    def test_a_step_that_guards_itself_by_feature_is_not_refused(self):
        # The scheduled patch task ships the scan with a when: predicate that
        # tests the feature itself, so an old agent skips that one step and
        # still runs the rest of the run. Refusing the whole task here would
        # stop patching on every host until its agent was updated.
        host = self._host("mac-patch", ["signed_v2"])
        task = _make_task(host, action="_script",
                          params={"steps": [
                              {"action": "run_package_updates"},
                              {"action": "macos_update_scan",
                               "when": 'agent.os in ("macos", "darwin") '
                                       'and "macos_updates" in agent.features'}]})
        self._checkin(host)
        task.refresh_from_db()
        self.assertNotEqual(task.state, Task.State.FAILED)
        self.assertNotIn("Refused", task.result_output or "")

    def test_a_step_guarded_only_by_os_is_still_refused(self):
        # A when: that only names the OS does not promise the action exists:
        # a Mac whose agent predates the scan would still fail the step.
        host = self._host("mac-old-3", ["signed_v2"])
        task = _make_task(host, action="_script",
                          params={"steps": [
                              {"action": "macos_update_scan",
                               "when": 'agent.os in ("macos", "darwin")'}]})
        self._checkin(host)
        task.refresh_from_db()
        self.assertEqual(task.state, Task.State.FAILED)
        self.assertIn("macos_updates", task.result_output)

    def test_a_guard_that_does_not_require_the_feature_is_refused(self):
        host = self._host("mac-or", ["signed_v2"])
        for when in ('agent.os == "darwin" or "macos_updates" in agent.features',
                     '"macos_updates" not in agent.features'):
            task = _make_task(host, action="_script", params={"steps": [
                {"action": "macos_update_scan", "when": when}]})
            self._checkin(host)
            task.refresh_from_db()
            self.assertEqual(task.state, Task.State.FAILED, when)

    def test_an_agent_that_reported_no_features_is_refused(self):
        host = self._host("mac-quiet", [])
        task = _make_task(host)
        self._checkin(host)
        task.refresh_from_db()
        self.assertEqual(task.state, Task.State.FAILED)

    def test_install_to_a_host_without_the_feature_is_refused(self):
        host = self._host("mac-old-install", ["signed_v2"])
        task = _make_task(host, action="macos_update_install",
                          params={"labels": "macOS 14.5"})
        self.assertEqual(self._checkin(host).status_code, 200)
        task.refresh_from_db()
        self.assertEqual(task.state, Task.State.FAILED)
        self.assertIn("macos_updates", task.result_output)

    def test_a_step_that_guards_install_by_feature_is_not_refused(self):
        host = self._host("mac-patch-install", ["signed_v2"])
        task = _make_task(host, action="_script",
                          params={"steps": [
                              {"action": "run_package_updates"},
                              {"action": "macos_update_install",
                               "when": 'agent.os in ("macos", "darwin") '
                                       'and "macos_updates" in agent.features',
                               "params": {"labels": "macOS 14.5"}}]})
        self._checkin(host)
        task.refresh_from_db()
        self.assertNotEqual(task.state, Task.State.FAILED)
        self.assertNotIn("Refused", task.result_output or "")

    def test_a_guard_naming_the_action_by_name_is_not_refused(self):
        # The shipped install step asks twice: once for the feature the pair
        # of actions shares and once for its own action name. The first still
        # speaks for the step at check-in.
        host = self._host("mac-patch-names", ["signed_v2"])
        task = _make_task(host, action="_script", params={"steps": [
            {"action": "run_package_updates"},
            {"action": "macos_update_install",
             "when": 'agent.os in ("macos", "darwin") '
                     'and "macos_updates" in agent.features '
                     'and "macos_update_install" in agent.features',
             "params": {"labels": "macOS 14.5"}}]})
        self._checkin(host)
        task.refresh_from_db()
        self.assertNotEqual(task.state, Task.State.FAILED)
        self.assertNotIn("Refused", task.result_output or "")

    def test_an_ungated_action_is_never_refused(self):
        host = self._host("lin-1", ["signed_v2"])
        task = _make_task(host, action="restart_service",
                          params={"service_name": "nginx"})
        self._checkin(host)
        task.refresh_from_db()
        self.assertNotEqual(task.state, Task.State.FAILED)
