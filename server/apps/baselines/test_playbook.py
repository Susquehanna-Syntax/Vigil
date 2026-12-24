"""A baseline that has a playbook: who gets it, when it runs again, and when Vigil gives up."""

import uuid
from datetime import timedelta
from importlib import import_module
from unittest.mock import Mock, patch

from django.db import connection
from django.utils.timezone import now

from apps.accounts.permissions import Role
from apps.playbooks.models import Playbook, PlaybookStep
from apps.tasks.models import Task, TaskDefinition, TaskRun

from .apply import MAX_AT_ONCE, apply_playbooks, on_task_finished
from .models import Baseline, BaselineHost
from .targeting import baseline_hosts
from .test_baselines import FIREWALL, OLD_FILE, URL, _Case, _client, _host


class _PlaybookCase(_Case):
    def setUp(self):
        super().setUp()
        code = patch("apps.baselines.views.require_totp_confirmation", return_value=None)
        self.totp = code.start()
        self.addCleanup(code.stop)
        self.playbook = self.playbook_of("Harden SSH")

    def playbook_of(self, name, *, risk="standard", **fields):
        playbook = Playbook.objects.create(name=name, created_by=self.user, **fields)
        definition = TaskDefinition.objects.create(name=f"{name} step", risk_level=risk, yaml_source="", parsed_spec={
            "risk": risk, "actions": [{"type": "restart_service", "params": {"service_name": "ssh"}}]})
        PlaybookStep.objects.create(playbook=playbook, definition=definition, order=0)
        return playbook

    def make(self, **fields):
        return super().make(**{"playbook": str(self.playbook.pk), **fields})

    def runs(self, host=None):
        return Task.objects.filter(run__source=TaskRun.Source.BASELINE, host=host or self.host)

    def end_run(self, state=Task.State.COMPLETED, host=None):
        task = self.runs(host).latest("created_at")
        task.state = state
        task.save()
        on_task_finished(task=task, host=task.host)

    def state(self, made, host="web-1"):
        rows = self.client.get(f"{URL}{made['id']}/results/").json()["hosts"]
        return next(row["state"] for row in rows if row["hostname"] == host)


class FirstRunTests(_PlaybookCase):
    def test_each_covered_host_gets_it_once_and_new_ones_too(self):
        _host("lab-1", tags=["lab"])
        made = self.make(rules=[])
        self.assertEqual(self.state(made), "waiting")
        self.assertEqual(apply_playbooks(), 1)
        self.assertEqual(self.state(made), "running")
        self.assertEqual(apply_playbooks(), 0)
        self.end_run()
        self.assertEqual((self.state(made), apply_playbooks()), ("good", 0))
        late = _host("web-9", tags=["office"])
        self.assertEqual(apply_playbooks(), 1)
        run = self.runs(late).get().run
        self.assertEqual((str(run.baseline_id), run.requested_by), (made["id"], self.user))

    def test_a_failed_first_run_waits_for_someone(self):
        made = self.make(rules=[])
        apply_playbooks()
        self.end_run(Task.State.FAILED)
        self.assertEqual((self.state(made), apply_playbooks()), ("failed", 0))
        url = f"{URL}{made['id']}/fix/"
        self.assertEqual(self.client.post(url, {"hosts": [str(self.host.pk)]}, format="json").json(), {"dispatched": 1})
        self.assertEqual(apply_playbooks(), 1)

    def test_an_approved_host_does_not_wait_for_the_sweep(self):
        from vigil import hooks

        from .apps import wire

        self.make(rules=[])
        wire()
        hooks.emit("host_approved", host=self.host)
        self.assertEqual(self.runs().count(), 1)

    def test_one_that_is_off_runs_nothing(self):
        self.make(rules=[], enabled=False)
        self.assertEqual(apply_playbooks(), 0)

    def test_the_limit_holds_for_one_sweep(self):
        for n in range(3):
            _host(f"more-{n}", tags=["office"])
        self.make(rules=[])
        self.assertEqual((apply_playbooks(limit=3), apply_playbooks(limit=3)), (3, 1))


class DriftTests(_PlaybookCase):
    def setUp(self):
        super().setUp()
        self.made = self.make(mode="enforce", rules=[FIREWALL], max_tries=3)
        self.baseline = Baseline.objects.get()
        self.report("compliant")
        apply_playbooks()
        self.end_run()
        self.report("compliant")

    def drift(self, *, at=None):
        """The scheduled check comes round and finds the firewall off."""
        from .tasks import run_due_baselines

        at = at or now()
        Baseline.objects.update(last_run_at=at - timedelta(days=1, minutes=1))
        run_due_baselines(at=at)
        self.report("drift")

    def alerts(self):
        from apps.alerts.models import Alert

        return list(Alert.objects.filter(rule__name="Baseline drift").values_list("severity", "state"))

    def test_drift_runs_it_again_and_looks_whether_that_was_enough(self):
        self.drift()
        self.assertEqual((self.state(self.made), self.alerts()), ("running", []))
        self.assertEqual(apply_playbooks(), 1)
        checks = Task.objects.filter(action="baseline_check")
        before = checks.count()
        self.end_run()
        self.assertEqual(checks.count(), before + 1)
        self.report("compliant")
        self.assertEqual((self.state(self.made), self.alerts()), ("good", []))
        self.assertEqual(BaselineHost.objects.get().tries, 0)
        # The agent is never asked to change the rule by itself as well.
        self.assertFalse(Task.objects.filter(action="baseline_apply").exists())

    def test_it_gives_up_after_the_last_try_and_says_so(self):
        self.drift()
        for _ in range(3):
            self.assertEqual(apply_playbooks(), 1)
            self.end_run()
            self.report("drift")
        self.assertEqual(apply_playbooks(), 0)
        self.assertEqual((self.state(self.made), self.alerts()), ("stuck", [("critical", "firing")]))
        self.drift()
        self.assertEqual(apply_playbooks(), 0)
        # Someone asking for it starts the count again.
        self.client.post(f"{URL}{self.made['id']}/fix/", {"hosts": [str(self.host.pk)]}, format="json")
        self.assertEqual(apply_playbooks(), 1)
        self.end_run()
        self.report("compliant")
        self.assertEqual(self.alerts(), [("critical", "resolved")])

    def test_check_now_and_report_only_change_nothing(self):
        self.client.post(f"{URL}{self.made['id']}/run/")
        self.report("drift")
        self.assertEqual((apply_playbooks(), self.alerts()), (0, [("warning", "firing")]))
        self.client.patch(f"{URL}{self.made['id']}/", {"mode": "audit"}, format="json")
        self.report("drift")
        self.drift()
        self.assertEqual((apply_playbooks(), self.state(self.made)), (0, "drift"))

    def test_nothing_runs_when_it_was_switched_off_after_the_check_went_out(self):
        self.drift()
        self.client.patch(f"{URL}{self.made['id']}/", {"enabled": False}, format="json")
        self.client.patch(f"{URL}{self.made['id']}/", {"enabled": True}, format="json")
        self.assertEqual(apply_playbooks(), 0)

    def test_a_host_that_is_off_or_in_maintenance_is_fixed_afterwards(self):
        from apps.alerts.models import MaintenanceWindow

        self.drift()
        type(self.host).objects.update(status="offline")
        self.assertEqual(apply_playbooks(), 0)
        type(self.host).objects.update(status="online")
        window = MaintenanceWindow.objects.create(
            name="Rack move", starts_at=now() - timedelta(hours=1), ends_at=now() + timedelta(hours=1))
        self.assertEqual(apply_playbooks(), 0)
        window.delete()
        self.assertEqual(apply_playbooks(), 1)

    def test_only_so_many_are_fixed_at_once(self):
        hosts = [_host(f"many-{n:02}", tags=["office"]) for n in range(MAX_AT_ONCE + 4)]
        run = TaskRun.objects.create(playbook=self.playbook, source=TaskRun.Source.BASELINE, baseline=self.baseline)
        done = [Task(host=host, run=run, action="_script", state=Task.State.COMPLETED, nonce=uuid.uuid4().hex)
                for host in hosts]
        Task.objects.bulk_create(done)
        BaselineHost.objects.bulk_create([BaselineHost(baseline=self.baseline, host=host, wanted=True) for host in hosts])
        self.assertEqual((apply_playbooks(), apply_playbooks()), (MAX_AT_ONCE, 0))
        # One that is switched off does not hold up the others.
        first = self.runs().model.objects.filter(run__baseline=self.baseline, state=Task.State.PENDING).first().host
        type(first).objects.filter(pk=first.pk).update(status="offline")
        self.assertEqual(apply_playbooks(), 1)

    def test_a_playbook_that_cannot_run_ends_in_an_alert(self):
        TaskDefinition.objects.update(risk_level="high")
        PlaybookStep.objects.update(definition_snapshot=None)
        for _ in range(3):
            self.drift()
            self.assertEqual(apply_playbooks(), 0)
        self.drift()
        self.assertEqual(self.alerts(), [("critical", "firing")])


class SavingTests(_PlaybookCase):
    def test_who_it_covers(self):
        lab = _host("lab-1", tags=["lab"])
        for fields, names in (({"target": "all"}, ["lab-1", "web-1"]), ({"target_tags": []}, ["lab-1", "web-1"]),
                              ({"target": "tags", "target_tags": ["LAB"]}, ["lab-1"]),
                              ({"target": "hosts", "target_hosts": [str(lab.pk)]}, ["lab-1"])):
            with self.subTest(fields=fields):
                Baseline.objects.all().delete()
                self.client.post(URL, {"name": "x", "rules": [], **fields}, format="json")
                self.assertEqual([host.hostname for host in baseline_hosts(Baseline.objects.get(), capable_only=False)], names)

    def test_choices_that_name_nothing_are_refused(self):
        asks = self.playbook_of("Asks", inputs=[{"id": "domain", "type": "text", "required": True}])
        gone = self.playbook_of("Gone", archived_at=now())
        for fields in ({"target": "tags", "target_tags": []}, {"target": "hosts"}, {"target": "site"}, {"target": "x"},
                       {"max_tries": 100}, {"playbook": "x"}, {"playbook": str(uuid.uuid4())},
                       {"playbook": str(asks.pk)}, {"playbook": str(gone.pk)}):
            with self.subTest(fields=fields):
                self.assertEqual(self.client.post(URL, {"name": "x", **fields}, format="json").status_code, 400)
        self.assertFalse(Baseline.objects.exists())

    def test_what_takes_a_code(self):
        risky = self.playbook_of("Risky", risk="high", allow_high_risk=True)
        self.totp.return_value = "Enter a code"
        self.assertEqual(self.client.post(URL, {"name": "x", "playbook": str(self.playbook.pk)}, format="json").status_code, 201)
        self.assertEqual(self.client.post(URL, {"name": "y", "playbook": str(risky.pk)}, format="json").status_code, 401)
        self.assertEqual(self.client.post(
            URL, {"name": "y", "playbook": str(risky.pk), "enabled": False}, format="json").status_code, 201)
        url = f"{URL}{Baseline.objects.get(name='x').pk}/fix/"
        self.assertEqual(self.client.post(url, {"hosts": [str(self.host.pk)]}, format="json").status_code, 401)
        self.assertFalse(BaselineHost.objects.exists())

    def test_fix_now_reaches_only_covered_hosts_and_only_admins_may_ask(self):
        made = self.make(rules=[])
        lab = _host("lab-1", tags=["lab"])
        url, body = f"{URL}{made['id']}/fix/", {"hosts": [str(lab.pk)]}
        self.assertEqual(self.client.post(url, body, format="json").json(), {"dispatched": 0})
        operator, _ = _client("op", Role.OPERATOR)
        self.assertEqual(operator.post(url, body, format="json").status_code, 403)

    def test_without_a_playbook_fix_now_asks_the_agent(self):
        made = self.make(playbook=None, rules=[FIREWALL, OLD_FILE])
        self.report("compliant", "drift")
        url, body = f"{URL}{made['id']}/fix/", {"hosts": [str(self.host.pk)]}
        self.assertEqual(self.client.post(url, body, format="json").json(), {"dispatched": 0})
        type(self.host).objects.update(agent_features=["baselines", "baselines_enforce"], agent_allow_baseline_enforce=True)
        self.assertEqual(self.client.post(url, body, format="json").json(), {"dispatched": 1})
        [rule] = Task.objects.get(action="baseline_apply").params["rules"]
        self.assertEqual(rule["kind"], "file_absent")


class OldSwitchTests(_PlaybookCase):
    """``auto_enroll`` of the playbook API works as it did, for one more release."""

    def patch_playbook(self, **fields):
        response = self.client.patch(f"/api/v1/playbooks/{self.playbook.pk}/", fields, format="json")
        self.assertEqual(response.status_code, 200, response.content)
        return response.json()

    def test_on_makes_a_baseline_and_off_switches_it_off(self):
        self.assertTrue(self.patch_playbook(auto_enroll=True, completion_tag="done", target_tags=["office"])["auto_enroll"])
        baseline = Baseline.objects.get()
        self.assertEqual((baseline.name, baseline.target, baseline.target_tags), ("Harden SSH", "tags", ["office"]))
        self.patch_playbook(target_tags=["lab"])
        baseline.refresh_from_db()
        self.assertEqual(baseline.target_tags, ["lab"])
        self.assertFalse(self.patch_playbook(auto_enroll=False)["auto_enroll"])
        self.patch_playbook(auto_enroll=True)
        self.assertEqual(Baseline.objects.filter(enabled=True).count(), 1)

    def test_deleting_or_archiving_the_playbook_switches_its_baselines_off(self):
        made = self.make()
        self.client.post(f"/api/v1/playbooks/{self.playbook.pk}/archive/", {}, format="json")
        self.assertFalse(Baseline.objects.get(pk=made["id"]).enabled)
        Baseline.objects.update(enabled=True)
        self.client.delete(f"/api/v1/playbooks/{self.playbook.pk}/")
        baseline = Baseline.objects.get(pk=made["id"])
        self.assertEqual((baseline.enabled, baseline.playbook), (False, None))


class UpgradeTests(_PlaybookCase):
    def test_playbooks_that_enrolled_themselves_become_baselines(self):
        """The step itself, on today's tables: the squashed history cannot be
        walked back to the version that still had the column."""
        step = import_module("apps.baselines.migrations.0004_playbooks_that_enrolled_themselves")
        Playbook.objects.filter(pk=self.playbook.pk).update(completion_tag="done", target_tags=["office"])
        enrolling = [Playbook.objects.get(pk=self.playbook.pk), self.playbook_of("Untagged")]
        old_playbooks = Mock()
        old_playbooks.objects.filter.return_value = enrolling
        Baseline.objects.create(name="Everywhere", target="tags")
        old = Mock()
        old.get_model = lambda app, name: old_playbooks if name == "Playbook" else Baseline

        step.forwards(old, Mock(connection=connection))
        old_playbooks.objects.filter.assert_called_once_with(auto_enroll=True, archived_at__isnull=True)
        made = {b.name: (b.enabled, b.target, b.target_tags, b.playbook and b.playbook.name)
                for b in Baseline.objects.all()}
        self.assertEqual(made, {
            "Harden SSH": (True, "tags", ["office"], "Harden SSH"),
            # It only ever ran on hosts being approved: it must not start on all the others now.
            "Untagged": (False, "all", [], "Untagged"),
            "Everywhere": (True, "all", [], None)})
