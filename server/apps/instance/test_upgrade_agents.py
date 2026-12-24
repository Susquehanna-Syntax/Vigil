"""The mig.2 fleet checks: agents and agent containers that 2027.1 breaks.

Every check here answers `n/a` when its milestone has not merged onto this
base — these tests pin both the honest `n/a` and the behaviour the wizard
will show once #66/#67/#90 land, which the gate helpers let a test simulate.
"""

from datetime import timedelta
from unittest import mock

from django.contrib.auth.models import User
from django.test import TestCase
from django.utils import timezone

from apps.hosts.models import Host, HostInventory
from apps.instance import upgrade
from apps.tasks.scripthash import legacy_hash, script_hash

_NEW_CHECKS = ("agent_keys", "agent_window", "agent_containers_state",
               "script_approvals", "agents_offline")


def _host(name: str, *, agent_version: str = "2026.12.0",
          seen_days_ago: float = 1.0, **extra) -> Host:
    return Host.objects.create(
        hostname=name, agent_token=f"tok-{name}",
        status=Host.Status.ONLINE, mode="managed",
        agent_version=agent_version,
        last_checkin=timezone.now() - timedelta(days=seen_days_ago),
        **extra)


def _agent_runtime(host: Host, container: bool,
                   persistent: bool | None) -> None:
    HostInventory.objects.create(
        host=host,
        custom_columns={"runtime": {"container": container,
                                    "data_dir_persistent": persistent}})


class AgentCheckRegistrationTests(TestCase):
    def test_the_new_checks_are_registered_in_the_agents_area(self):
        registered = dict(upgrade.registered())
        for check_id in _NEW_CHECKS:
            self.assertIn(check_id, registered)
            self.assertEqual(registered[check_id], "agents")


class TheReleaseAnswersEveryAgentCheckTests(TestCase):
    """#66, #67 and #90 ship in this release, so none of their checks may still
    say it does not apply — on the real settings and columns, nothing mocked."""

    def test_no_agent_check_is_n_a(self):
        _host("quiet-01", seen_days_ago=10)
        for name in ("agent_keys", "agent_window", "script_approvals",
                     "agent_containers_state", "agents_offline"):
            with self.subTest(name):
                self.assertNotEqual(getattr(upgrade, name)(name).status, upgrade.NA)

    def test_the_window_is_the_declared_one(self):
        _host("old-01", agent_version="2025.1.0")
        result = upgrade.agent_window("agent_window")
        self.assertEqual([i["name"] for i in result.items], ["old-01"])


class EveryOfferedFixExistsTests(TestCase):
    def test_a_button_is_either_a_known_fix_or_the_upgrade_dialog(self):
        _host("old-01", agent_version="2025.1.0")
        offered = {c.fix_id for c in upgrade.run_checks() if c.fix_id}
        self.assertIn(upgrade.UPGRADE_AGENTS, offered)
        self.assertLessEqual(offered, {*upgrade.FIXES, upgrade.UPGRADE_AGENTS})

    def test_the_command_does_not_offer_the_dialog(self):
        from io import StringIO

        from django.core.management import call_command

        _host("old-01", agent_version="2025.1.0")
        out = StringIO()
        call_command("upgrade_check", stdout=out)
        self.assertIn("Agents without a registered key", out.getvalue())
        self.assertNotIn("--fix upgrade_agents", out.getvalue())


class AgentKeysTests(TestCase):
    """#66: 2027.1 tolerates bearer-only agents; 2027.2 will not."""

    def test_bearer_only_hosts_are_listed(self):
        host = _host("bearer-01")
        older = _host("too-quiet", seen_days_ago=45)
        with mock.patch.object(upgrade, "_agent_keys_present",
                               return_value=True):
            result = upgrade.agent_keys("agent_keys")
        self.assertEqual(result.status, upgrade.ACTION)
        self.assertEqual(result.count, 1)
        self.assertEqual(result.fix_id, "upgrade_agents")
        self.assertIn("later release refuses them", result.detail)
        item = result.items[0]
        self.assertEqual(set(item),
                         {"host_id", "name", "site", "agent_version",
                          "last_seen"})
        self.assertEqual(item["host_id"], str(host.pk))
        self.assertEqual(item["name"], "bearer-01")
        self.assertEqual(item["agent_version"], "2026.12.0")
        timezone.datetime.fromisoformat(item["last_seen"])
        names = [i["name"] for i in result.items]
        self.assertNotIn(older.hostname, names)

    def test_a_host_with_a_registered_key_is_not_listed(self):
        _host("keyed-01", agent_key_id="0123456789abcdef")
        _host("bearer-01")
        result = upgrade.agent_keys("agent_keys")
        self.assertEqual([i["name"] for i in result.items], ["bearer-01"])

    def test_a_fleet_that_is_not_talking_is_clean(self):
        _host("too-quiet", seen_days_ago=45)
        with mock.patch.object(upgrade, "_agent_keys_present",
                               return_value=True):
            result = upgrade.agent_keys("agent_keys")
        self.assertEqual(result.status, upgrade.OK)
        self.assertEqual(result.count, 0)

    def test_items_are_capped_but_the_count_is_not(self):
        for n in range(3):
            _host(f"bearer-{n:03d}")
        with mock.patch.object(upgrade, "_agent_keys_present",
                               return_value=True), \
                mock.patch.object(upgrade, "ITEM_CAP", 2):
            result = upgrade.agent_keys("agent_keys")
        self.assertEqual(result.count, 3)
        self.assertEqual(len(result.items), 2)


class AgentWindowTests(TestCase):
    """#67: versions compare numerically, so 2026.10.0 is above 2026.9.0."""

    def test_hosts_below_the_window_are_listed(self):
        _host("old-01", agent_version="2026.8.1")
        _host("current-01", agent_version="2026.10.0")
        _host("edge-01", agent_version="2026.9.0")
        _host("too-quiet", agent_version="2026.1.0", seen_days_ago=45)
        with mock.patch.object(upgrade, "_supported_agent_minimum",
                               return_value="2026.9.0"):
            result = upgrade.agent_window("agent_window")
        self.assertEqual(result.status, upgrade.ACTION)
        self.assertEqual(result.count, 1)
        self.assertEqual(result.fix_id, "upgrade_agents")
        self.assertEqual([i["name"] for i in result.items], ["old-01"])

    def test_a_fleet_inside_the_window_is_clean(self):
        _host("current-01", agent_version="2026.10.0")
        with mock.patch.object(upgrade, "_supported_agent_minimum",
                               return_value="2026.9.0"):
            result = upgrade.agent_window("agent_window")
        self.assertEqual(result.status, upgrade.OK)


class AgentContainersStateTests(TestCase):
    """A re-created container starts blank: the agent's state rides the root."""

    def test_ephemeral_state_is_an_action(self):
        _agent_runtime(_host("pod-01"), True, False)
        result = upgrade.agent_containers_state("agent_containers_state")
        self.assertEqual(result.status, upgrade.ACTION)
        self.assertEqual([i["name"] for i in result.items], ["pod-01"])
        self.assertIn("signing key", result.detail)

    def test_the_fix_mounts_a_named_volume_at_the_configured_data_dir(self):
        _agent_runtime(_host("pod-01"), True, False)
        result = upgrade.agent_containers_state("agent_containers_state")
        self.assertIn("vigil-agent-state:/var/lib/vigil-agent",
                      result.fix_text)

    def test_persistent_or_unknown_state_is_fine(self):
        _agent_runtime(_host("pod-01"), True, True)
        _agent_runtime(_host("pod-02"), True, None)
        _agent_runtime(_host("bare-01"), False, None)
        _host("no-inventory-01")
        result = upgrade.agent_containers_state("agent_containers_state")
        self.assertEqual(result.status, upgrade.OK)
        self.assertEqual(result.count, 0)

    def test_an_agent_that_stops_reporting_is_not_an_offender(self):
        _host("gone-01", seen_days_ago=100)
        HostInventory.objects.create(host=Host.objects.get(hostname="gone-01"),
                                     custom_columns={})
        result = upgrade.agent_containers_state("agent_containers_state")
        self.assertEqual(result.count, 0)


class ScriptApprovalsTests(TestCase):
    """#90: an approval covers the body and the shell. A run that carried the
    body-only hash was approved the old way, which a later release refuses."""

    BODY = "echo hi\n"

    def _run(self, host: Host, *, sha: str, body: str = BODY,
             days_ago: float = 1.0, state: str = "completed"):
        from apps.tasks.models import Task

        task = Task.objects.create(
            host=host, action="script", nonce=f"nonce-{Task.objects.count()}", state=state,
            params={"script": body, "shell": "bash", "script_sha256": sha})
        Task.objects.filter(pk=task.pk).update(
            created_at=timezone.now() - timedelta(days=days_ago))

    def _check(self):
        return upgrade.script_approvals("script_approvals")

    def test_a_recent_body_only_run_is_an_action_with_the_new_hash(self):
        host = _host("runner-01")
        self._run(host, sha=legacy_hash(self.BODY))
        result = self._check()
        self.assertEqual(result.status, upgrade.ACTION)
        self.assertEqual(result.count, 1)
        self.assertIn("2027.1 agents still accept these, with a warning; "
                      "the next release refuses them.", result.detail)
        self.assertIn("# runner-01\nvigil-agent allow-script --hash "
                      + script_hash(self.BODY, "bash"), result.fix_text)
        self.assertEqual([i["name"] for i in result.items], ["runner-01"])

    def test_every_script_of_a_host_gets_its_command(self):
        host = _host("runner-01")
        for body in (self.BODY, "uptime\n"):
            self._run(host, sha=legacy_hash(body), body=body)
        result = self._check()
        self.assertEqual(result.count, 1)
        self.assertEqual(result.fix_text.count("allow-script"), 2)

    def test_a_shell_bound_run_is_fine(self):
        self._run(_host("runner-01"), sha=script_hash(self.BODY, "bash"))
        self.assertEqual(self._check().status, upgrade.OK)

    def test_approving_the_new_form_clears_the_old_run(self):
        host = _host("runner-01")
        self._run(host, sha=legacy_hash(self.BODY), days_ago=5)
        self._run(host, sha=script_hash(self.BODY, "bash"))
        self.assertEqual(self._check().status, upgrade.OK)

    def test_a_run_outside_the_window_is_history(self):
        self._run(_host("runner-01"), sha=legacy_hash(self.BODY), days_ago=95)
        self.assertEqual(self._check().count, 0)


class AgentsOfflineTests(TestCase):
    """Quiet hosts are information: they never block the wizard."""

    def test_a_quiet_host_is_listed_as_action_never_blocker(self):
        _host("quiet-01", seen_days_ago=10)
        _host("recent-01", seen_days_ago=2)
        _host("long-gone-01", seen_days_ago=100)
        result = upgrade.agents_offline("agents_offline")
        self.assertEqual(result.status, upgrade.ACTION)
        self.assertEqual(result.count, 1)
        self.assertEqual([i["name"] for i in result.items], ["quiet-01"])
        self.assertIn("come back online", result.detail)

    def test_a_fleet_that_is_talking_is_clean(self):
        _host("recent-01", seen_days_ago=2)
        result = upgrade.agents_offline("agents_offline")
        self.assertEqual(result.status, upgrade.OK)

    def test_an_empty_fleet_is_clean(self):
        result = upgrade.agents_offline("agents_offline")
        self.assertEqual(result.status, upgrade.OK)


class RuntimeIngestionTests(TestCase):
    """The check-in's runtime block is kept in the inventory JSON — no column,
    and no phantom column on the Inventory page either."""

    def setUp(self):
        self.host = Host.objects.create(
            hostname="rt-01", agent_token="tok-rt",
            status=Host.Status.ONLINE, mode="managed")
        self.user = User.objects.create_user(username="wiz", password="x")

    def _checkin(self, payload):
        return self.client.post(
            "/api/v1/checkin", {"hostname": "rt-01", **payload},
            content_type="application/json",
            HTTP_AUTHORIZATION="Bearer tok-rt")

    def _stored(self) -> dict:
        inv = HostInventory.objects.get(host=self.host)
        return inv.custom_columns or {}

    def test_a_reported_runtime_block_is_stored(self):
        resp = self._checkin({"inventory": {"runtime": {
            "container": True, "data_dir_persistent": False}}})
        self.assertEqual(resp.status_code, 200)
        self.assertEqual(self._stored()["runtime"],
                         {"container": True, "data_dir_persistent": False})

    def test_the_stored_shape_is_sanitized(self):
        resp = self._checkin({"inventory": {"runtime": {
            "container": "yes", "data_dir_persistent": "0", "extra": 1}}})
        self.assertEqual(resp.status_code, 200)
        self.assertEqual(self._stored()["runtime"],
                         {"container": True, "data_dir_persistent": None})

    def test_an_absent_runtime_block_leaves_the_previous_one_alone(self):
        self._checkin({"inventory": {"runtime": {
            "container": True, "data_dir_persistent": False}}})
        self._checkin({"inventory": {"os_name": "Debian 13"}})
        self.assertEqual(self._stored()["runtime"]["data_dir_persistent"],
                         False)

    def test_junk_in_the_payload_does_not_break_a_checkin(self):
        resp = self._checkin({"inventory": {"runtime": "not a dict"}})
        self.assertEqual(resp.status_code, 200)
        self.assertNotIn("runtime", self._stored())

    def test_runtime_is_not_offered_as_an_inventory_column(self):
        self.client.force_login(self.user)
        HostInventory.objects.create(host=_host("rack-01"),
                                     custom_columns={"Rack": "B4"})
        HostInventory.objects.create(host=self.host,
                                     custom_columns={"runtime": {
                                         "container": True,
                                         "data_dir_persistent": False}})
        columns = self.client.get("/api/v1/hosts/inventory/").json()[
            "custom_columns"]
        self.assertIn("Rack", columns)
        self.assertNotIn("runtime", columns)


class KeepUtcTimesFixTests(TestCase):
    """The automatic fix holds each schedule at its current UTC instant."""

    def setUp(self):
        from apps.policies.models import UpdatePolicy

        self.policy = UpdatePolicy.objects.create(name="nightly", cron_hour="3")
        self.user = User.objects.create_user("admin-fix", is_staff=True)

    def _apply(self):
        with self.settings(VIGIL_TIMEZONE="Etc/GMT+5"), \
                mock.patch("apps.policies.tasks.sync_periodic_task") as sync:
            detail = upgrade.apply_fix("keep_utc_times", self.user)
        self.policy.refresh_from_db()
        return detail, sync

    def test_shifts_by_plus_offset_and_resyncs_beat(self):
        # UTC-5: hour 3 read as local fires at 08 UTC; local 22 fires at 03 UTC.
        _detail, sync = self._apply()
        self.assertEqual(self.policy.cron_hour, "22")
        sync.assert_called_once()

    def test_second_run_changes_nothing(self):
        self._apply()
        detail, sync = self._apply()
        self.assertEqual(self.policy.cron_hour, "22")
        self.assertIn("Already applied", detail)
        sync.assert_not_called()


class VolumeOwnershipFixTextTests(TestCase):
    """The 2027.1 entrypoint refuses root, so the fix must not go through it."""

    def test_uses_volume_init_when_compose_has_it(self):
        compose = "services:\n  volume-init:\n    image: x\n  web:\n    image: x\n"
        with mock.patch.object(upgrade, "_unwritable_roots",
                               return_value=[(upgrade.Path("/app/media"), 1)]), \
                mock.patch.object(upgrade, "compose_file",
                                  return_value=(None, compose)), \
                mock.patch.object(upgrade.os, "getuid", return_value=1000):
            result = upgrade.volume_ownership("volume_ownership")
        self.assertEqual(result.status, upgrade.BLOCKER)
        self.assertEqual(result.fix_text, "docker compose run --rm volume-init")
