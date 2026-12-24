"""The Patching tab: compiled steps, deferral, decisions, reboots and drift."""
from datetime import timedelta
from unittest import mock

from django.test import TestCase
from django.utils.timezone import now

from apps.software.models import PendingUpdate, UpdateDecision
from apps.tasks.models import Task

from .compile import compile_policy
from .drift import policy_drift
from .models import PolicyChange, UpdatePolicy
from .patch import eligible_kbs, macos_eligible_labels, patch_changes, patch_steps
from .run import run_policy
from .test_drift import make_host
from .test_policy_api import admin_client
from .test_run import _TOTP, make_policy


def pending(host, key, days_ago=0, kind="windows", classification="Security Updates"):
    stamp = now() - timedelta(days=days_ago)
    return PendingUpdate.objects.create(host=host, kind=kind, key=key, title=key,
                                        classification=classification,
                                        first_seen=stamp, last_seen=now())


def steps_by_id(policy):
    return {s["id"]: s for s in patch_steps(policy)}


class PatchStepTests(TestCase):
    def setUp(self):
        self.host = make_host("win-1")

    def test_off_means_no_steps(self):
        self.assertEqual(patch_steps(make_policy(rules=[])), [])

    def test_deferral_decides_the_include_list(self):
        pending(self.host, "KB1", days_ago=10)
        pending(self.host, "KB2", days_ago=2)
        UpdateDecision.objects.create(kind="windows", key="KB2", decision="approved")
        pending(self.host, "KB3", days_ago=30)
        UpdateDecision.objects.create(kind="windows", key="KB3", decision="declined")
        policy = make_policy(rules=[], patch_enabled=True, deferral_days=7,
                             windows_classifications=["Security Updates"])
        self.assertEqual(eligible_kbs(policy), ["KB1", "KB2"])
        wu = steps_by_id(policy)["windows_updates"]
        self.assertEqual(wu["params"], {"classifications": "Security Updates",
                                        "include_kb": "KB1,KB2",
                                        "exclude_kb": "KB3"})
        self.assertEqual(wu["when"], 'agent.os == "windows"')

    def test_nothing_eligible_installs_nothing_on_windows(self):
        pending(self.host, "KB9", days_ago=1)
        ids = steps_by_id(make_policy(rules=[], patch_enabled=True, deferral_days=7))
        self.assertNotIn("windows_updates", ids,
                         "an empty include_kb would mean every update to the agent")
        self.assertIn("linux_updates", ids)

    def test_no_deferral_needs_no_include_list(self):
        wu = steps_by_id(make_policy(rules=[], patch_enabled=True, deferral_days=0))
        self.assertNotIn("include_kb", wu["windows_updates"]["params"])

    def test_reboot_modes(self):
        never = steps_by_id(make_policy(name="n", rules=[], patch_enabled=True,
                                        deferral_days=0, reboot="never"))
        self.assertNotIn("reboot", never)
        in_window = steps_by_id(make_policy(name="w", rules=[], patch_enabled=True,
                                            deferral_days=0, reboot="in_window"))
        self.assertIn("steps.windows_updates.result.reboot_required == True",
                      in_window["reboot"]["when"])
        self.assertNotIn("defer_limit", in_window["reboot"]["params"])
        ask = steps_by_id(make_policy(name="a", rules=[], patch_enabled=True,
                                      deferral_days=0, reboot="ask"))
        self.assertTrue(ask["reboot"]["params"]["notify"])
        self.assertGreater(ask["reboot"]["params"]["defer_limit"], 0)

    def test_linux_updates_mode(self):
        sec = steps_by_id(make_policy(name="s", rules=[], patch_enabled=True))
        self.assertEqual(sec["linux_updates"]["params"], {"security_only": True})
        every = steps_by_id(make_policy(name="e", rules=[], patch_enabled=True,
                                        linux_updates="all"))
        self.assertEqual(every["linux_updates"]["params"], {"security_only": False})

    def test_macos_shares_the_package_step(self):
        ids = steps_by_id(make_policy(name="m", rules=[], patch_enabled=True,
                                      deferral_days=0))
        pkg = ids["linux_updates"]
        self.assertIn("macos", pkg["when"])
        self.assertIn("linux", pkg["when"], "Linux hosts keep matching the step")
        self.assertNotIn("windows", pkg["when"])
        self.assertEqual(pkg["type"], "run_package_updates")
        self.assertEqual(pkg["params"], {"security_only": True},
                         "security_only is a Linux knob; the agent ignores it elsewhere")
        self.assertEqual(ids["windows_updates"]["when"], 'agent.os == "windows"',
                         "no Windows step ever runs on macOS")

    def test_compiled_task_validates_and_is_high_risk_with_a_reboot(self):
        pending(self.host, "KB1", days_ago=10)
        UpdateDecision.objects.create(kind="windows", key="KB7", decision="declined")
        policy = make_policy(patch_enabled=True, deferral_days=7, reboot="in_window",
                             windows_classifications=["Security Updates", "Drivers"])
        definition = compile_policy(policy)
        self.assertEqual(definition.risk_level, "high")
        self.assertEqual([a["id"] for a in definition.parsed_spec["actions"]],
                         ["app-1", "windows_updates", "reboot", "linux_updates",
                          "macos_updates"])
        self.assertEqual(definition.parsed_spec["actions"][1]["params"],
                         {"classifications": "Security Updates,Drivers",
                          "include_kb": "KB1", "exclude_kb": "KB7"})
        quiet = compile_policy(make_policy(name="q", patch_enabled=True, reboot="never"))
        self.assertEqual(quiet.risk_level, "standard")

    def test_macos_hosts_are_scanned_for_apple_updates(self):
        ids = steps_by_id(make_policy(name="u", rules=[], patch_enabled=True,
                                      deferral_days=0))
        scan = ids["macos_updates"]
        self.assertEqual(scan["type"], "macos_update_scan")
        self.assertEqual(
            scan["when"],
            'agent.os in ("macos", "darwin") and "macos_updates" in agent.features '
            'and "macos_update_scan" in agent.features')
        self.assertEqual(scan["params"], {})

    def test_apple_updates_are_claimed_as_installs(self):
        mac = make_host("mac-1")
        pending(mac, "macOS Sonoma 14.5", days_ago=10, kind="macos")
        policy = make_policy(name="p", rules=[], patch_enabled=True, deferral_days=0)
        changes = patch_changes(policy, [mac.pk])
        self.assertEqual(list(changes), [str(mac.pk)])
        row = changes[str(mac.pk)][0]
        self.assertEqual(row["update"], "macOS Sonoma 14.5")
        self.assertEqual(row["kind"], "macos")
        self.assertEqual(row["action"], "install_update")

    def test_macos_eligible_labels_use_deferral_and_decisions(self):
        mac = make_host("mac-elig")
        pending(mac, "Apple 1", days_ago=10, kind="macos")
        pending(mac, "Apple 2", days_ago=1, kind="macos")
        pending(mac, "Apple 3", days_ago=10, kind="macos")
        UpdateDecision.objects.create(kind="macos", key="Apple 3", decision="declined")
        policy = make_policy(name="m1", rules=[], patch_enabled=True,
                             deferral_days=7, reboot="never")
        self.assertEqual(macos_eligible_labels(policy), ["Apple 1"])

        UpdateDecision.objects.create(kind="macos", key="Apple 2", decision="approved")
        policy = make_policy(name="m2", rules=[], patch_enabled=True,
                             deferral_days=7, reboot="never")
        self.assertEqual(macos_eligible_labels(policy), ["Apple 1", "Apple 2"])

    def test_a_stored_label_with_a_comma_never_reaches_a_policy(self):
        # Rows from before the intake check, or written some other way.
        mac = make_host("mac-comma")
        pending(mac, "Fine", days_ago=10, kind="macos")
        pending(mac, "Fine,Declined", days_ago=10, kind="macos")
        UpdateDecision.objects.create(kind="macos", key="Declined", decision="declined")
        policy = make_policy(name="m3", rules=[], patch_enabled=True,
                             deferral_days=7, reboot="never")
        self.assertEqual(macos_eligible_labels(policy), ["Fine"])

    def test_macos_policy_install_step_carries_eligible_labels(self):
        mac = make_host("mac-install")
        pending(mac, "Security Update 2024-004", days_ago=10, kind="macos")
        pending(mac, "macOS 14.5", days_ago=10, kind="macos")
        pending(mac, "Too New", days_ago=1, kind="macos")
        pending(mac, "Declined", days_ago=10, kind="macos")
        UpdateDecision.objects.create(kind="macos", key="Declined", decision="declined")
        policy = make_policy(name="install-apple", rules=[], patch_enabled=True,
                             deferral_days=7, reboot="never")
        ids = steps_by_id(policy)
        install = ids["macos_update_install"]
        self.assertEqual(install["type"], "macos_update_install")
        self.assertEqual(
            install["when"],
            'agent.os in ("macos", "darwin") and "macos_updates" in agent.features '
            'and "macos_update_install" in agent.features')
        self.assertEqual(install["params"],
                         {"labels": "Security Update 2024-004,macOS 14.5"})

    def test_macos_policy_install_step_is_absent_with_no_eligible_labels(self):
        make_host("mac-empty")
        ids = steps_by_id(make_policy(name="empty-apple", rules=[], patch_enabled=True,
                                      deferral_days=7, reboot="in_window"))
        self.assertNotIn("macos_update_install", ids)
        self.assertNotIn("reboot_macos", ids)

    def test_macos_reboot_step_follows_install_reboot_required(self):
        mac = make_host("mac-reboot")
        pending(mac, "Apple 1", days_ago=10, kind="macos")
        policy = make_policy(name="reboot-apple", rules=[], patch_enabled=True,
                             deferral_days=0, reboot="in_window")
        ids = steps_by_id(policy)
        install_id = "macos_update_install"
        reboot = ids["reboot_macos"]
        self.assertEqual(reboot["type"], "reboot")
        self.assertEqual(reboot["params"], {
            "delay_seconds": 300, "notify": True,
            "notify_message": "Updates were installed. This computer restarts in 5 minutes.",
        })
        self.assertEqual(
            reboot["when"],
            'agent.os in ("macos", "darwin") and '
            f'steps.{install_id}.result.reboot_required == True')

    def test_windows_classifications_do_not_filter_apple_changes(self):
        mac = make_host("mac-preview")
        pending(mac, "Apple 1", days_ago=10, kind="macos")
        policy = make_policy(name="classification-apple", rules=[], patch_enabled=True,
                             deferral_days=0, windows_classifications=["Security Updates"],
                             reboot="never")
        changes = patch_changes(policy, [mac.pk])
        self.assertEqual([c["update"] for c in changes[str(mac.pk)]], ["Apple 1"])

    def test_macos_changes_honor_deferral_and_declines(self):
        mac = make_host("mac-preview-2")
        pending(mac, "Apple Deferred", days_ago=1, kind="macos")
        pending(mac, "Apple Declined", days_ago=10, kind="macos")
        UpdateDecision.objects.create(kind="macos", key="Apple Declined",
                                      decision="declined")
        policy = make_policy(name="filter-apple", rules=[], patch_enabled=True,
                             deferral_days=7, reboot="never")
        self.assertEqual(patch_changes(policy, [mac.pk]), {})


class PatchDriftAndRunTests(TestCase):
    def setUp(self):
        self.client, self.user = admin_client()
        self.win = make_host("win-1")
        self.lin = make_host("lin-1")
        pending(self.win, "KB1", days_ago=10)
        pending(self.win, "KB5", days_ago=10, classification="Drivers")
        pending(self.lin, "curl", kind="linux", classification="dpkg")

    def test_pending_updates_join_drift(self):
        # Both kinds of pending row are drift when the policy installs all;
        # under security-only the Linux half is not, below.
        policy = make_policy(rules=[], patch_enabled=True, deferral_days=7, linux_updates="all",
                             windows_classifications=["Security Updates"], reboot="never")
        drift = {r["hostname"]: r["changes"] for r in policy_drift(policy)["hosts"]}
        self.assertEqual([c["update"] for c in drift["win-1"]], ["KB1"])
        self.assertEqual([c["update"] for c in drift["lin-1"]], ["curl"])
        UpdateDecision.objects.create(kind="windows", key="KB1", decision="declined")
        drift = {r["hostname"]: r["changes"] for r in policy_drift(policy)["hosts"]}
        self.assertEqual(drift.keys(), {"lin-1"}, "a declined update is not drift")

    def test_linux_rows_count_as_drift_when_the_policy_installs_all(self):
        policy = make_policy(name="all", rules=[], patch_enabled=True,
                             deferral_days=7, windows_classifications=["Security Updates"],
                             reboot="never", linux_updates="all")
        changes = patch_changes(policy, [self.lin.pk])[str(self.lin.pk)]
        self.assertEqual([c["update"] for c in changes], ["curl"])
        self.assertEqual(changes[0]["want"], "")

    def test_security_only_policy_does_not_count_linux_rows_as_drift(self):
        # The issue's repro: a Linux row has no security marker, so it names
        # nothing the security-only step would install. Reporting those rows
        # kept lin-1 drifted however often the policy ran.
        pending(self.lin, "bash", kind="linux", classification="dpkg")
        policy = make_policy(rules=[], patch_enabled=True, deferral_days=7,
                             windows_classifications=["Security Updates"], reboot="never")
        self.assertEqual(patch_changes(policy, [self.lin.pk]), {},
                         "no Linux row is drift under security-only")
        self.assertNotIn("lin-1", {r["hostname"] for r in policy_drift(policy)["hosts"]})

    def test_approve_mode_queues_nothing_for_a_linux_host_with_only_packages(self):
        # The issue's other half: under security-only, approve mode filed a
        # change for every Linux host each window — one that can never be
        # cleared, because the rows cannot name what the step would install.
        policy = make_policy(name="approve-me", rules=[], patch_enabled=True,
                             deferral_days=7, windows_classifications=["Security Updates"],
                             reboot="never",
                             approval_mode=UpdatePolicy.ApprovalMode.APPROVE)
        linux = make_host("lin-2")   # its only pending rows are packages
        pending(linux, "bash", kind="linux", classification="dpkg")
        result = run_policy(policy, user=self.user)
        self.assertEqual(result.get("queued", 0), 1, "win-1 is still drifted by KB1")
        self.assertEqual([c.host.hostname for c in PolicyChange.objects.all()], ["win-1"])

    def test_a_reboot_policy_refuses_to_run_until_opted_in(self):
        policy = make_policy(rules=[], patch_enabled=True, deferral_days=0,
                             linux_updates="all", reboot="in_window")
        result = run_policy(policy, user=self.user)
        self.assertIn("high risk", result["error"])
        self.assertFalse(Task.objects.exists())

        with mock.patch(_TOTP, return_value="bad"):
            resp = self.client.put(f"/api/v1/policies/{policy.id}/",
                                   {"allow_high_risk": True}, format="json")
        self.assertEqual(resp.status_code, 401)
        with mock.patch(_TOTP, return_value=None):
            resp = self.client.put(f"/api/v1/policies/{policy.id}/",
                                   {"allow_high_risk": True, "totp": "1"}, format="json")
        self.assertTrue(resp.json()["allow_high_risk"])
        self.assertTrue(resp.json()["high_risk"])
        policy.refresh_from_db()
        result = run_policy(policy, user=self.user)
        self.assertEqual(result["dispatched"], 2)
        task = Task.objects.filter(host=self.win).get()
        self.assertEqual(task.risk_level, "high")
