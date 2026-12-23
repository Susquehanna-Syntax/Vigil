"""Which hosts will refuse a task, before it is sent (M7 phase 08).

A managed agent runs only the actions in its local ``allowlist:``; a monitor
agent runs nothing; ``run_command`` needs full_control; the destructive
reprovision actions need ``allow_reprovision``. The agent reports its allowlist
at check-in, so the server can tell an operator which targets would refuse a
task instead of letting the task fail there. The agent stays the authority —
this is a warning, never enforcement.
"""
from __future__ import annotations

#: Every action the agent really runs — a copy of ``_ALL_ACTIONS`` in
#: ``agent/vigil_agent/config.py`` (the server never imports agent code), plus
#: the never-allowlistable ones. ``test_refusals`` checks the two stay equal.
#: Pseudo-actions the server expands or the agent handles itself (``playbook``,
#: ``_script`` …) are not here, so they are never reported as refused.
#: ``run_command``, ``sleep_now`` and ``hibernate_now`` are real actions the
#: agent has too, but deliberately absent: a managed host refuses them whatever
#: its allowlist says, so counting them here would make every task that names
#: one look refused on hosts that will happily run it.
AGENT_ACTIONS = frozenset({
    "volume_remove",
    "volume_prune",
    "network_remove",
    "network_prune",
    "build_cache_prune",
    "image_remove",
    "image_prune",
    "docker_disk_usage",
    "add_firewall_rule",
    "add_tag",
    "add_user_to_group",
    "app_ensure",
    "app_install",
    "app_install_custom",
    "app_inventory",
    "app_pin",
    "app_uninstall",
    "app_upgrade",
    "check_docker_updates",
    # CIS benchmarking (2027.1): read-only, so an ordinary allowlisted action —
    # a managed host that has `cis_scan` in its allowlist runs it, one that has
    # not refuses, which is what makes this refusal path worth having.
    "cis_scan",
    "baseline_check",
    "check_service",
    "clear_docker_logs",
    "clear_temp_files",
    "container_logs",
    "container_rollback",
    "container_update",
    "copy_file",
    "create_cron_job",
    "create_directory",
    "create_user",
    "delete_cron_job",
    "delete_path",
    "delete_user",
    "set_user_disabled",
    "disable_firewall",
    "disable_service",
    "docker_compose_down",
    "docker_compose_up",
    "edge_apply",
    "enable_firewall",
    "enable_service",
    "execute_script",
    "fetch_file",
    "hunt_content",
    "hunt_file",
    "hunt_package",
    "hunt_port",
    "hunt_process",
    "hunt_registry",
    "hunt_service",
    "install_package",
    "jackil_note",
    "jackil_resolve",
    "jackil_ticket",
    "list_firewall_rules",
    "macos_update_scan",
    "macos_update_install",
    "move_file",
    "pull_image",
    "reboot",
    "recreate_container",
    "reload_service",
    "remove_container",
    "remove_firewall_rule",
    "remove_package",
    "remove_tag",
    "recovery_keys_collect",
    "reprovision_preflight",
    "request_nessus_scan",
    "request_network_scan",
    "resolve_alert",
    "restart_container",
    "restart_service",
    "run_package_updates",
    "run_trivy_scan",
    "raise_alert",
    "send_notification",
    "set_firewall_policy",
    "set_hibernate",
    "set_hostname",
    "set_lid_action",
    "set_permissions",
    "set_power_plan",
    "sleep_now",
    "hibernate_now",
    "set_display_timeout",
    "set_sleep_timeout",
    "start_container",
    "stack_deploy",
    "stack_read",
    "stack_remove",
    "stack_restart",
    "stack_update",
    "start_service",
    "stop_container",
    "stop_service",
    "trivy_db_update",
    "ssh_keys_apply",
    "update_agent",
    "update_container",
    "update_package",
    "upload_file",
    "windows_update_install",
    "windows_update_scan",
    # wake_on_lan (2027.1 wol.1a): the server's refuse-before-deploy warning is
    # meaningless without it — the Wake task names this action, and an absent
    # entry here would silently never warn for a managed host that refuses it.
    "wake_on_lan",
    "write_file",
    "run_command",
    "reprovision_stage",
    "reprovision_commit",
    "reprovision_cleanup",
    # lock.1b: the agent's lockdown actions. Real actions in the agent
    # (actions/lockdown.py) but not in its config._ALL_ACTIONS, which
    # test_refusals subtracts them against.
    "device_lock",
    "device_unlock",
    "device_wipe",
    "local_admin_rotate",
    "baseline_apply",
    # The agent only reports these; Vigil carries them out (vigil_steps.py).
    "run_backup",
    "restore_backup",
    "rotate_password",
    "collect_recovery_keys",
    "rotate_recovery_keys",
    "scan_benchmark",
    "check_baseline",
    "fix_baseline",
    "disable_account",
    "enable_account",
    "lock_device",
    "unlock_device",
    "request_wipe",
    "wake_host",
})
_REPROVISION = frozenset({"reprovision_stage", "reprovision_commit", "reprovision_cleanup"})
#: lock.1b: gated on their own agent.yml opt-ins, not the allowlist, exactly
#: like the reprovision trio above.
_DEVICE_LOCK = frozenset({"device_lock", "device_unlock"})
_DEVICE_WIPE = frozenset({"device_wipe"})
_RECOVERY = frozenset({"recovery_keys_collect"})
_LOCAL_ADMIN = frozenset({"local_admin_rotate"})
_BASELINE = frozenset({"baseline_apply"})


def refused_actions(host, action_types: set[str]) -> list[str]:
    """Sorted actions in *action_types* this host's agent will refuse.

    ``[]`` when the agent has never reported an allowlist: unknown is not the
    same as refused, and an old agent must not look broken.
    """
    if host.agent_runs_as_root is False and host.mode != "monitor":
        # Its service is still the monitor-mode unit: it can run nothing (QA-08).
        return sorted(set(action_types) & AGENT_ACTIONS)
    if host.agent_allowlist is None:
        return []
    mode = host.mode
    allowed = set(host.agent_allowlist or [])
    refused = []
    for action in sorted(set(action_types) & AGENT_ACTIONS):
        if action in _REPROVISION:
            ok = host.agent_allow_reprovision and mode != "monitor"
        elif action in _DEVICE_LOCK:
            ok = host.agent_allow_device_lock and mode != "monitor"
        elif action in _DEVICE_WIPE:
            ok = host.agent_allow_device_wipe and mode != "monitor"
        elif action in _RECOVERY:
            ok = host.agent_allow_recovery_escrow and mode != "monitor"
        elif action in _LOCAL_ADMIN:
            ok = host.agent_allow_local_admin and mode != "monitor"
        elif action in _BASELINE:
            ok = host.agent_allow_baseline_enforce and mode != "monitor"
        elif mode == "monitor":
            ok = False
        elif mode == "full_control":
            ok = True
        elif action == "run_command":
            ok = False
        else:
            ok = action in allowed
        if not ok:
            refused.append(action)
    return refused


def task_action_types(parsed_spec: dict) -> set[str]:
    """Every action type a deploy of this spec asks the agent to run: each
    action's ``type`` plus each ``relevant:`` probe's type."""
    types = {a.get("type") for a in (parsed_spec or {}).get("actions") or [] if a.get("type")}

    def walk(node):
        if isinstance(node, dict):
            if "probe" in node and isinstance(node["probe"], dict):
                types.add(node["probe"].get("type"))
            for item in node.get("items") or []:
                walk(item)

    walk((parsed_spec or {}).get("relevant"))
    types.discard(None)
    return types


def refusals_for(hosts, parsed_spec: dict) -> list[dict]:
    """``[{"host_id", "hostname", "actions"}]`` for each host that would refuse."""
    needed = task_action_types(parsed_spec)
    out = []
    for host in hosts:
        actions = refused_actions(host, needed)
        if actions:
            out.append({"host_id": str(host.id), "hostname": host.hostname, "actions": actions})
    return out
