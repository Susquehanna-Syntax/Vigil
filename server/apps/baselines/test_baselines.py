"""Configuration-baseline models, validation, API and scheduling."""
import json
import uuid
from datetime import UTC, datetime, timedelta
from unittest.mock import patch

from django.contrib.auth import get_user_model
from django.test import TestCase
from rest_framework.test import APIClient

from apps.accounts.models import Role, UserProfile
from apps.hosts.models import Host
from apps.tasks.models import Task


def _client(username="baseline-admin", role=Role.ADMIN):
    user = get_user_model().objects.create_user(username, password="pw")
    UserProfile.objects.create(user=user, role=role)
    client = APIClient()
    client.force_authenticate(user=user)
    return client, user


def _host(name, *, tags=None, features=None, mode=Host.Mode.MANAGED):
    return Host.objects.create(
        hostname=name, tags=tags or [], mode=mode, status=Host.Status.ONLINE,
        agent_token=uuid.uuid4().hex, agent_features=features or [],
    )


class RuleValidationTests(TestCase):
    def test_each_kind_has_a_valid_schema(self):
        from .validation import clean_rule

        valid = [
            ("file_content", {"path": "/etc/hosts", "sha256": "a" * 64,
                              "owner": "root", "group": "root", "mode": "0644"}),
            ("file_absent", {"path": "/tmp/old"}),
            ("line_in_file", {"path": "/etc/hosts", "line": "127.0.0.1 localhost",
                              "present": True}),
            ("sysctl", {"key": "net.ipv4.ip_forward", "value": "1"}),
            ("service", {"name": "sshd", "state": "running", "enabled": True}),
            ("package", {"name": "curl", "present": True, "min_version": "8.0"}),
            ("registry_value", {"hive": "HKLM", "path": "Software\\Vigil",
                                "name": "Enabled", "type": "REG_DWORD", "data": "1"}),
            ("user_present", {"name": "root"}),
            ("user_absent", {"name": "old"}),
            ("firewall_enabled", {}),
        ]
        for kind, params in valid:
            with self.subTest(kind=kind):
                self.assertEqual(clean_rule(kind, params)["kind"], kind)

    def test_bad_params_are_refused(self):
        from .validation import BaselineError, clean_rule

        bad = [
            ("file_content", {}),
            ("file_content", {"path": "/etc/hosts"}),
            ("file_absent", {"path": "etc/hosts"}),
            ("file_absent", {"path": "//server/share/x"}),
            ("file_absent", {"path": "\\\\server\\share\\x"}),
            ("file_absent", {"path": "/??/UNC/server/share/x"}),
            ("sysctl", {"key": "--system", "value": "1"}),
            ("sysctl", {"key": "-w", "value": "1"}),
            ("user_absent", {"name": "bob/delete"}),
            ("user_present", {"name": "-x"}),
            ("file_content", {"path": "/x", "text": "a\x00b"}),
            ("file_content", {"path": "/x", "text": "a" * 70000}),
            ("service", {"name": "x"}),
            ("registry_value", {"hive": "HKCU", "path": "x", "type": "REG_SZ", "data": "x"}),
            ("registry_value", {"hive": "HKLM", "path": "\\sam\\SAM", "type": "REG_SZ", "data": "x"}),
            ("file_content", {"path": "/x", "sha256": "not-a-hash"}),
            ("file_absent", {}),
            ("line_in_file", {"path": "/x", "line": "x", "present": "yes"}),
            ("sysctl", {"key": "x"}),
            ("service", {"name": "x", "state": "paused"}),
            ("package", {"name": "x", "present": "yes"}),
            ("registry_value", {"hive": "HKLM"}),
            ("user_present", {}),
            ("firewall_enabled", {"unexpected": True}),
            ("not_a_kind", {}),
        ]
        for kind, params in bad:
            with self.subTest(kind=kind, params=params):
                with self.assertRaises(BaselineError):
                    clean_rule(kind, params)


class BaselineModelTests(TestCase):
    def test_result_is_latest_per_host_and_rule_and_observed_is_capped(self):
        from .models import Baseline, BaselineResult, BaselineRule

        baseline = Baseline.objects.create(name="hardening")
        rule = BaselineRule.objects.create(
            baseline=baseline, order=0, kind="file_absent", params={"path": "/tmp/x"})
        host = _host("result-host")
        BaselineResult.objects.create(host=host, rule=rule, state="drift",
                                      observed={"path": "/tmp/x"})
        BaselineResult.objects.update_or_create(
            host=host, rule=rule,
            defaults={"state": "compliant", "observed": {"path": "/tmp/x"}})
        self.assertEqual(BaselineResult.objects.filter(host=host, rule=rule).count(), 1)
        self.assertEqual(BaselineResult.objects.get(host=host, rule=rule).state, "compliant")
        large = BaselineResult.objects.get(host=host, rule=rule)
        large.observed = {"text": "x" * 10000}
        large.save()
        self.assertLessEqual(len(json.dumps(large.observed).encode()), 4096)


URL = "/api/v1/config-baselines/"
FIREWALL = {"kind": "firewall_enabled", "params": {}, "os": "any"}
OLD_FILE = {"kind": "file_absent", "params": {"path": "/tmp/old"}, "os": "linux"}


class _Case(TestCase):
    def setUp(self):
        self.client, self.user = _client()
        self.host = _host("web-1", tags=["office"], features=["baselines"])

    def make(self, **fields):
        response = self.client.post(URL, {"name": "Office", "target_tags": ["Office"],
                                          "rules": [FIREWALL, OLD_FILE], **fields}, format="json")
        self.assertEqual(response.status_code, 201, response.content)
        return response.json()

    def report(self, *states, host=None, observed=None):
        """The host's answer to the newest check it was sent."""
        from .results import record_baseline_results

        task = Task.objects.filter(host=host or self.host, action="baseline_check").latest("created_at")
        task.result_output = json.dumps([
            {"id": rule["id"], "state": state, "observed": observed or {}}
            for rule, state in zip(task.params["rules"], states)])
        task.state = Task.State.COMPLETED
        task.save()
        return record_baseline_results(task)


class BaselineApiTests(_Case):
    def test_saving_checks_the_covered_hosts_and_the_page_shows_what_they_say(self):
        _host("lab-1", tags=["lab"], features=["baselines"])
        old = _host("web-2", tags=["office"])
        made = self.make()
        self.assertEqual([t.host_id for t in Task.objects.filter(action="baseline_check")], [self.host.pk])
        self.assertEqual(self.report("compliant", "drift", observed={"present": True}), 2)
        row = self.client.get(f"{URL}{made['id']}/").json()
        self.assertEqual((row["good"], row["hosts"]), (0, 2))
        hosts = {h["hostname"]: h for h in self.client.get(f"{URL}{made['id']}/results/").json()["hosts"]}
        self.assertEqual(set(hosts), {"web-1", "web-2"})
        self.assertTrue(hosts[old.hostname]["needs_agent"])
        self.assertEqual((hosts["web-1"]["state"], hosts[old.hostname]["state"]), ("drift", "unknown"))
        self.assertEqual({r["state"] for r in hosts["web-1"]["results"]}, {"compliant", "drift"})

    def test_a_rule_that_stays_keeps_its_results(self):
        made = self.make()
        self.report("compliant", "drift")
        kept, _ = made["rules"]
        after = self.client.patch(f"{URL}{made['id']}/", {
            "rules": [{**OLD_FILE, "params": {"path": "/tmp/other"}}, FIREWALL]}, format="json").json()
        self.assertEqual(after["rules"][1]["id"], kept["id"])
        self.assertEqual((after["good"], after["hosts"]), (1, 1))

    def test_a_host_it_no_longer_covers_does_not_count(self):
        made = self.make()
        self.report("compliant", "drift")
        after = self.client.patch(f"{URL}{made['id']}/", {"target_tags": ["lab"]}, format="json").json()
        self.assertEqual(after["hosts"], 0)

    def test_each_check_says_where_it_holds(self):
        _host("web-2", tags=["office"])
        _host("lab-1", tags=["lab"])
        made = self.make()
        self.report("compliant", "drift", observed={"present": True})
        rows = self.client.get(f"{URL}rules/").json()["results"]
        self.assertEqual([(r["kind"], r["passed"], r["failed"], r["hosts"]) for r in rows],
                         [("firewall_enabled", 1, 0, 2), ("file_absent", 0, 1, 2)])
        self.assertEqual({r["baseline"] for r in rows}, {made["id"]})
        [firewall, old_file] = self.client.get(f"{URL}rules/?host={self.host.pk}").json()["results"]
        self.assertEqual((firewall["state"], old_file["state"], old_file["observed"]),
                         ("compliant", "drift", {"present": True}))
        for name, rules in (("web-2", [None, None]), ("lab-1", [])):
            other = Host.objects.get(hostname=name)
            answer = self.client.get(f"{URL}rules/?host={other.pk}").json()["results"]
            self.assertEqual([r["state"] for r in answer], rules)
        viewer, _ = _client("viewer", Role.VIEWER)
        self.assertEqual(viewer.get(f"{URL}rules/").status_code, 403)
        self.assertEqual(self.client.get(f"{URL}rules/?host=nonsense").status_code, 400)

    def test_check_now_does_not_queue_twice(self):
        made = self.make()
        self.assertEqual(self.client.post(f"{URL}{made['id']}/run/").json()["dispatched"], 0)
        self.report("compliant", "compliant")
        self.assertEqual(self.client.post(f"{URL}{made['id']}/run/").json()["dispatched"], 1)

    def test_only_admins(self):
        made = self.make()
        for role in (Role.VIEWER, Role.OPERATOR):
            client, _ = _client(f"user-{role}", role)
            for call in (client.get(URL), client.get(f"{URL}{made['id']}/results/"),
                         client.post(URL, {"name": "x"}, format="json"),
                         client.post(f"{URL}{made['id']}/run/"), client.delete(f"{URL}{made['id']}/")):
                self.assertEqual(call.status_code, 403)
        self.assertEqual(self.client.delete(f"{URL}{made['id']}/").status_code, 204)

    def test_a_bad_rule_is_named_and_nothing_is_saved(self):
        from .models import Baseline

        response = self.client.post(URL, {"name": "Bad", "rules": [FIREWALL, {
            "kind": "service", "params": {"name": "x", "state": "bad"}}]}, format="json")
        self.assertEqual(response.status_code, 400)
        self.assertIn("Rule 2", response.json()["detail"])
        self.assertFalse(Baseline.objects.exists())

    def test_the_old_playbook_address_still_answers_for_playbooks(self):
        self.make()
        self.assertNotIn("Office", self.client.get("/api/v1/baselines/").content.decode())


class BaselineSchedulerTests(_Case):
    def sweep(self, at):
        from .tasks import run_due_baselines

        return run_due_baselines(at=at)

    def test_it_runs_once_after_each_scheduled_time(self):
        from .models import Baseline

        made = self.make(cron_hour="2", cron_minute="3", cron_dow="1-5")
        self.report("compliant", "compliant")
        monday = datetime(2027, 1, 4, 2, 0, tzinfo=UTC)
        Baseline.objects.filter(pk=made["id"]).update(last_run_at=monday)
        self.assertEqual(self.sweep(monday), 0)
        self.assertEqual(self.sweep(monday + timedelta(minutes=5)), 1)      # 02:03 fell in between
        self.report("compliant", "compliant")
        self.assertEqual(self.sweep(monday + timedelta(minutes=10)), 0)
        self.assertEqual(self.sweep(monday - timedelta(days=1)), 0)
        saturday = monday + timedelta(days=5)
        Baseline.objects.filter(pk=made["id"]).update(last_run_at=saturday)
        self.assertEqual(self.sweep(saturday + timedelta(minutes=5)), 0)

    def test_one_that_is_off_does_not_run(self):
        from .models import Baseline

        made = self.make(enabled=False)
        Baseline.objects.filter(pk=made["id"]).update(last_run_at=datetime(2027, 1, 4, 1, tzinfo=UTC))
        self.assertEqual(self.sweep(datetime(2027, 1, 4, 2, 5, tzinfo=UTC)), 0)
        self.assertFalse(Task.objects.exists())


class BaselineIngestTests(_Case):
    def test_only_the_rules_that_were_sent_and_known_states(self):
        from .models import BaselineResult
        from .results import record_baseline_results

        self.make()
        other = self.make(name="Other", target_tags=["lab"])
        task = Task.objects.get()
        good, bad = (rule["id"] for rule in task.params["rules"])
        task.result_output = json.dumps([
            {"id": other["rules"][0]["id"], "state": "compliant"}, {"id": bad, "state": "fine"},
            {"id": good, "state": "drift", "observed": {"value": "a\x00b"}}, "junk", {"id": ["x"]}])
        self.assertEqual(record_baseline_results(task), 1)
        self.assertEqual(BaselineResult.objects.get().observed, {"value": "a?b"})

    def test_a_report_that_cannot_be_stored_does_not_fail_the_task(self):
        from .results import record_baseline_results

        self.make()
        task = Task.objects.get()
        task.result_output = json.dumps({"results": 1})
        self.assertEqual(record_baseline_results(task), 0)
        task.params = {"baseline_id": "x", "rules": [{}]}
        self.assertEqual(record_baseline_results(task), 0)


class EnforceTests(_Case):
    DUE = datetime(2027, 1, 4, 2, 5, tzinfo=UTC)

    def setUp(self):
        super().setUp()
        self.host.agent_features = ["baselines", "baselines_enforce"]
        self.host.agent_allow_baseline_enforce = True
        self.host.save()
        code = patch("apps.baselines.views.require_totp_confirmation", return_value=None)
        self.totp = code.start()
        self.addCleanup(code.stop)
        self.made = self.make(mode="enforce")
        self.report("compliant", "compliant")

    def scheduled(self, *states):
        """Run the schedule and answer its check; returns the fix it led to."""
        from .models import Baseline
        from .tasks import run_due_baselines

        Baseline.objects.update(last_run_at=self.DUE - timedelta(minutes=10))
        self.assertEqual(run_due_baselines(at=self.DUE), 1)
        self.report(*states)
        return Task.objects.filter(action="baseline_apply").order_by("-created_at").first()

    def fixed(self, task, **row):
        from .results import record_baseline_results

        task.result_output = json.dumps([{
            "id": task.params["rules"][0]["id"], "state": "compliant", "changed": True, "before": {"present": True},
            "after": {"present": False}, "error": "", **row}])
        task.state = Task.State.COMPLETED
        task.save()
        record_baseline_results(task)

    def alerts(self):
        from apps.alerts.models import Alert

        return list(Alert.objects.filter(rule__name="Baseline drift").values_list("severity", "state"))

    def changes(self):
        return self.client.get(f"{URL}{self.made['id']}/changes/").json()["results"]

    def test_the_scheduled_check_leads_to_a_fix_of_what_drifted_only(self):
        fix = self.scheduled("compliant", "drift")
        self.assertEqual([rule["kind"] for rule in fix.params["rules"]], ["file_absent"])
        self.assertIn("vigiladmin", fix.params["managed_admins"])
        self.assertEqual((fix.host, fix.risk_level), (self.host, Task.RiskLevel.HIGH))
        self.assertEqual(self.alerts(), [])
        self.fixed(fix)
        self.assertEqual(self.alerts(), [])
        row = self.client.get(f"{URL}{self.made['id']}/").json()
        self.assertEqual((row["good"], row["hosts"]), (1, 1))
        [change] = self.changes()
        self.assertEqual((change["hostname"], change["before"], change["error"]), ("web-1", {"present": True}, ""))

    def test_a_save_or_check_now_only_looks(self):
        self.client.post(f"{URL}{self.made['id']}/run/")
        self.report("compliant", "drift")
        self.assertFalse(Task.objects.filter(action="baseline_apply").exists())
        self.assertEqual(self.alerts(), [("warning", "firing")])

    def test_only_a_host_that_allows_it_is_changed(self):
        for fields in ({"agent_allow_baseline_enforce": False}, {"agent_features": ["baselines"]}):
            with self.subTest(fields=fields):
                type(self.host).objects.filter(pk=self.host.pk).update(**fields)
                self.assertIsNone(self.scheduled("compliant", "drift"))
                self.assertEqual(self.alerts(), [("warning", "firing")])

    def test_nothing_is_fixed_when_it_was_switched_off_after_the_check_went_out(self):
        from .models import Baseline
        from .tasks import run_due_baselines

        for fields in ({"mode": "audit"}, {"enabled": False}, {"target_tags": ["lab"]}):
            with self.subTest(fields=fields):
                Baseline.objects.update(last_run_at=self.DUE - timedelta(minutes=10), mode="enforce",
                                        enabled=True, target_tags=["office"])
                run_due_baselines(at=self.DUE)
                Baseline.objects.update(**fields)
                self.report("compliant", "drift")
                self.assertFalse(Task.objects.filter(action="baseline_apply").exists())

    def test_a_fix_that_fails_is_critical_and_the_next_good_check_ends_it(self):
        self.fixed(self.scheduled("compliant", "drift"), state="drift", changed=False, error="disk full")
        self.assertEqual(self.alerts(), [("critical", "firing")])
        self.assertEqual(self.changes()[0]["error"], "disk full")
        self.scheduled("compliant", "compliant")
        self.assertEqual(self.alerts(), [("critical", "resolved")])

    def test_a_task_the_host_refused_is_critical(self):
        from .results import record_baseline_results

        fix = self.scheduled("compliant", "drift")
        fix.state, fix.result_output = Task.State.FAILED, "baseline_apply is refused"
        fix.save()
        record_baseline_results(fix)
        self.assertEqual(self.alerts(), [("critical", "firing")])

    def test_drift_is_reported_when_the_last_fix_never_came_back(self):
        fix = self.scheduled("compliant", "drift")
        Task.objects.filter(pk=fix.pk).update(state=Task.State.EXPIRED)
        self.scheduled("compliant", "drift")
        self.assertEqual(self.alerts(), [("warning", "firing")])

    def test_the_alert_ends_with_the_baseline_or_its_hold_on_the_host(self):
        for end in (lambda: self.client.patch(f"{URL}{self.made['id']}/", {"target_tags": ["lab"]}, format="json"),
                    lambda: self.client.delete(f"{URL}{self.made['id']}/")):
            self.client.patch(f"{URL}{self.made['id']}/", {"target_tags": ["office"]}, format="json")
            self.report("compliant", "drift")
            self.assertIn(("warning", "firing"), self.alerts())
            end()
            self.assertNotIn(("warning", "firing"), self.alerts())

    def test_every_save_of_one_that_fixes_takes_a_code(self):
        from .models import Baseline

        self.totp.return_value = "Enter a code"
        url = f"{URL}{self.made['id']}/"
        for fields in ({"rules": [FIREWALL]}, {"target_tags": []}, {"name": "x"}):
            response = self.client.patch(url, fields, format="json")
            self.assertEqual((response.status_code, response.json()["needs_totp"]), (401, True))
        self.assertEqual(len(self.client.get(url).json()["rules"]), 2)
        # Turning it off does not, and turning it back on does.
        self.assertEqual(self.client.patch(url, {"mode": "audit"}, format="json").status_code, 200)
        self.assertEqual(self.client.patch(url, {"mode": "enforce"}, format="json").status_code, 401)
        self.assertEqual(self.client.post(URL, {"name": "n", "mode": "enforce"}, format="json").status_code, 401)
        self.assertEqual(self.client.patch(url, {"mode": "both"}, format="json").status_code, 400)
        self.assertEqual(Baseline.objects.get().mode, "audit")
