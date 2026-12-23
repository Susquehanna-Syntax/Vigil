"""The action registry: every action a task can run, its params, risk and outputs.

Split out of ``spec.py`` (which validates and resolves task YAML) so the data
that every new action touches lives in one small file. ``spec.py`` re-exports
everything here, so ``from apps.tasks.spec import ACTION_REGISTRY`` keeps working.
"""

from __future__ import annotations

from typing import Any

# ── Action registry ──────────────────────────────────────────────────────────
#
# Keep this list in lockstep with ``agent/vigil_agent/executor.py``. Each entry
# records required params, a risk tier, and a human label for the UI.

#: Action types that were renamed. A community file published before the rename,
#: and any YAML an operator saved locally, keeps working: the old name resolves
#: to the new one on the way in and is rewritten in place, so everything
#: downstream — validation, expansion, export — only ever sees the new name.
LEGACY_ACTION_ALIASES: dict[str, str] = {
    "baseline": "playbook",
}

ACTION_REGISTRY: dict[str, dict[str, Any]] = {
    # ── Composition (server-side; expanded before signing, never sent to agents) ──
    "playbook": {
        "label": "Run playbook",
        "risk": "standard",
        "required": ["name"],
        "optional": ["inputs"],
        "outputs": {},  # expanded server-side, never executed by the agent
    },
    # ── Service management ──────────────────────────────────────────────────
    "restart_service": {
        "label": "Restart service",
        "risk": "standard",
        "required": ["service_name"],
        "optional": [],
        "outputs": {"active": "bool"},
    },
    "start_service": {
        "label": "Start service",
        "risk": "standard",
        "required": ["service_name"],
        "optional": [],
        "outputs": {"active": "bool"},
    },
    "stop_service": {
        "label": "Stop service",
        "risk": "standard",
        "required": ["service_name"],
        "optional": [],
        "outputs": {"active": "bool"},
    },
    "reload_service": {
        "label": "Reload service",
        "risk": "standard",
        "required": ["service_name"],
        "optional": [],
        "outputs": {"active": "bool"},
    },
    "enable_service": {
        "label": "Enable service",
        "risk": "low",
        "required": ["service_name"],
        "optional": [],
        "outputs": {"enabled": "bool"},
    },
    "disable_service": {
        "label": "Disable service",
        "risk": "standard",
        "required": ["service_name"],
        "optional": [],
        "outputs": {"enabled": "bool"},
    },
    "check_service": {
        "label": "Check service status",
        "risk": "low",
        "required": ["service_name"],
        "optional": ["expect"],
        "outputs": {"active": "bool", "state": "str"},
    },
    # ── Container management ────────────────────────────────────────────────
    "restart_container": {
        "label": "Restart container",
        "risk": "standard",
        "required": ["container_name"],
        "optional": [],
        "outputs": {"running": "bool"},
    },
    "start_container": {
        "label": "Start container",
        "risk": "low",
        "required": ["container_name"],
        "optional": [],
        "outputs": {"running": "bool"},
    },
    "stop_container": {
        "label": "Stop container",
        "risk": "standard",
        "required": ["container_name"],
        "optional": [],
        "outputs": {"running": "bool"},
    },
    "pull_image": {
        "label": "Pull container image",
        "risk": "low",
        "required": ["image"],
        "optional": [],
        "outputs": {"image_id": "str"},
    },
    # Applies a freshly pulled image: docker restart alone keeps the container
    # on its original image, so image updates require recreation. The agent
    # carries the container's user-supplied config over and rolls back to the
    # original container if the replacement fails to start.
    "recreate_container": {
        "label": "Recreate container (apply new image)",
        "risk": "standard",
        "required": ["container_name"],
        "optional": ["image"],
        "outputs": {"updated": "bool", "old_image_id": "str", "new_image_id": "str"},
    },
    "update_container": {
        "label": "Update container (pull + apply new image)",
        "risk": "standard",
        "required": ["container_name"],
        "optional": [],
        "outputs": {"updated": "bool", "old_image_id": "str", "new_image_id": "str"},
    },
    "remove_container": {
        "label": "Remove container",
        "risk": "high",
        "required": ["container_name"],
        "optional": ["volumes", "forget"],
        "outputs": {"removed": "bool"},
    },
    "docker_compose_up": {
        "label": "Docker Compose up",
        "risk": "standard",
        "required": ["compose_file"],
        "optional": ["services", "build"],  # comma-separated service names; build: true adds --build
        "outputs": {"compose_file": "str"},
    },
    "docker_compose_down": {
        "label": "Docker Compose down",
        "risk": "standard",
        "required": ["compose_file"],
        "optional": [],
        "outputs": {"compose_file": "str"},
    },
    "stack_restart": {
        "label": "Restart a compose stack",
        "risk": "standard",
        "required": ["project"],
        "optional": [],
        "outputs": {"project": "str"},
    },
    "stack_update": {
        "label": "Update a compose stack (pull, then up)",
        "risk": "standard",
        "required": ["project"],
        "optional": [],
        "outputs": {"project": "str"},
    },
    "container_logs": {
        "label": "Read a container's logs (and live-tail them)",
        "risk": "low",
        "required": ["container_name"],
        "optional": ["tail", "session"],
        "outputs": {"lines": "int"},
    },
    "stack_deploy": {
        "label": "Deploy a Vigil-managed compose stack",
        "risk": "high",
        "required": ["project", "compose", "working_dir"],
        "optional": ["env_ticket", "revision", "compose_file",
                     "source_ticket", "source_sha256", "source_commit", "build"],
        "outputs": {"project": "str", "revision": "int"},
    },
    "stack_remove": {
        "label": "Take down a Vigil-managed compose stack",
        "risk": "standard",
        "required": ["project", "working_dir"],
        "optional": ["delete_files"],
        "outputs": {"project": "str", "files_deleted": "bool"},
    },
    "stack_read": {
        "label": "Read an existing compose stack for adoption",
        "risk": "standard",
        "required": ["project", "adopt_ticket"],
        "optional": [],
        "outputs": {"project": "str", "would_recreate": "int"},
    },
    "container_rollback": {
        "label": "Roll a container back to an earlier image",
        "risk": "standard",
        "required": ["container_name", "image"],
        "optional": [],
        "outputs": {"rolled_back": "bool", "image": "str"},
    },
    "edge_apply": {
        "label": "Load the host's edge proxy config (managed Caddy)",
        "risk": "high",
        "required": ["config"],
        "optional": ["services", "network", "socket", "dns_ticket", "edge"],
        "outputs": {"loaded": "bool", "certificate_names": "str", "dns_entries": "int"},
    },
    "container_update": {
        "label": "Update a container, roll back if the new build is unhealthy",
        "risk": "standard",
        "required": ["container_name"],
        "optional": ["health_wait_seconds"],
        "outputs": {"updated": "bool", "healthy": "bool", "rolled_back": "bool",
                    "via": "str", "old_image_id": "str", "new_image_id": "str",
                    "old_image_digest": "str", "new_image_digest": "str"},
    },
    "docker_disk_usage": {
        "label": "Measure container storage (images, volumes, build cache)",
        "risk": "low",
        "required": [],
        "optional": [],
        "outputs": {"images_size": "int", "volumes_size": "int", "reclaimable": "int", "summary": "str"},
    },
    "image_remove": {
        "label": "Remove an image no container uses",
        "risk": "standard",
        "required": ["image"],
        "optional": [],
        "outputs": {"removed": "bool"},
    },
    "image_prune": {
        "label": "Prune dangling (or all unused) images",
        "risk": "standard",
        "required": [],
        "optional": ["all"],
        "outputs": {"removed": "int", "space_reclaimed": "int"},
    },
    "volume_remove": {
        "label": "Remove a volume and its data",
        "risk": "high",
        "required": ["volume"],
        "optional": [],
        "outputs": {"removed": "bool"},
    },
    "volume_prune": {
        "label": "Prune volumes no container uses, and their data",
        "risk": "high",
        "required": [],
        "optional": ["all"],
        "outputs": {"removed": "int", "space_reclaimed": "int"},
    },
    "network_remove": {
        "label": "Remove a network no container uses",
        "risk": "standard",
        "required": ["network"],
        "optional": [],
        "outputs": {"removed": "bool"},
    },
    "network_prune": {
        "label": "Prune networks no container uses",
        "risk": "standard",
        "required": [],
        "optional": [],
        "outputs": {"removed": "int", "space_reclaimed": "int"},
    },
    "build_cache_prune": {
        "label": "Prune unused build cache",
        "risk": "standard",
        "required": [],
        "optional": [],
        "outputs": {"removed": "int", "space_reclaimed": "int"},
    },
    "clear_docker_logs": {
        "label": "Truncate Docker logs",
        "risk": "low",
        "required": [],
        "optional": ["container_name"],
        "outputs": {"truncated": "bool"},
    },
    # Forces an immediate Docker Hub digest re-check instead of waiting out
    # the agent's docker_check_interval — outdated-image alerts fire or
    # resolve on the next check-in (~1 min). Read-only: HEAD requests only,
    # never a pull.
    "check_docker_updates": {
        "label": "Check Docker images for updates now",
        "risk": "low",
        "required": [],
        "optional": [],
        "outputs": {"checked": "int", "outdated": "int"},
    },
    # ── File / directory operations ─────────────────────────────────────────
    "write_file": {
        "label": "Write file",
        "risk": "high",
        "required": ["path", "content"],
        "optional": ["mode"],
        "outputs": {"path": "str", "bytes": "int"},
    },
    "create_directory": {
        "label": "Create directory",
        "risk": "low",
        "required": ["path"],
        "optional": ["owner", "group", "mode"],
        "outputs": {"path": "str"},
    },
    "delete_path": {
        "label": "Delete path",
        "risk": "high",
        "required": ["path"],
        "optional": ["recursive"],
        "outputs": {"path": "str", "recursive": "bool"},
    },
    "copy_file": {
        "label": "Copy file",
        "risk": "standard",
        "required": ["src", "dest"],
        "optional": [],
        "outputs": {"src": "str", "dest": "str"},
    },
    "move_file": {
        "label": "Move file",
        "risk": "standard",
        "required": ["src", "dest"],
        "optional": [],
        "outputs": {"src": "str", "dest": "str"},
    },
    "set_permissions": {
        "label": "Set permissions",
        "risk": "standard",
        "required": ["path"],
        "optional": ["owner", "group", "mode"],
        "outputs": {"path": "str"},
    },
    # ── Staged file transfer (issue #98 phase 1) ─────────────────────────────
    # The bytes live on the server in a staged upload; the task names a
    # one-time ticket the agent redeems in pieces. A hand-written task with
    # this action is the escape hatch; pushes queue it per host themselves.
    "fetch_file": {
        "label": "Fetch staged file",
        "risk": "high",
        "required": ["ticket_id", "sha256", "size", "dest"],
        "optional": ["chunk_bytes", "mode", "owner", "group"],
        "outputs": {"path": "str", "bytes": "int", "sha256": "str"},
    },
    # Phase 2 reads the other way: a pull queues this per request, and the
    # agent refuses sensitive paths and anything over the size_limit before
    # it PUTs its first chunk.
    "upload_file": {
        "label": "Upload file to server",
        "risk": "standard",
        "required": ["path", "ticket_id"],
        "optional": ["size_limit", "chunk_bytes"],
        "outputs": {"path": "str", "bytes": "int", "sha256": "str"},
    },
    # ── Package management ──────────────────────────────────────────────────
    "install_package": {
        "label": "Install package",
        "risk": "standard",
        "required": ["package_name"],
        "optional": [],
        "outputs": {"package": "str", "manager": "str", "installed_version": "str"},
    },
    "remove_package": {
        "label": "Remove package",
        "risk": "standard",
        "required": ["package_name"],
        "optional": [],
        "outputs": {"package": "str", "manager": "str"},
    },
    "update_package": {
        "label": "Update package",
        "risk": "standard",
        "required": ["package_name"],
        "optional": [],
        "outputs": {"package": "str", "manager": "str", "installed_version": "str"},
    },
    "run_package_updates": {
        "label": "Run system updates",
        "risk": "standard",
        "required": [],
        "optional": ["security_only"],
        "outputs": {"manager": "str", "security_only": "bool"},
    },
    # ── Windows Update ──────────────────────────────────────────────────────
    "windows_update_scan": {
        "label": "Scan for Windows updates",
        "risk": "low",
        "required": [],
        "optional": ["classifications", "include_kb", "exclude_kb", "severity_floor"],
        "outputs": {"count": "int"},
    },
    "windows_update_install": {
        "label": "Install Windows updates",
        "risk": "standard",
        "required": [],
        "optional": ["classifications", "include_kb", "exclude_kb", "severity_floor"],
        "outputs": {"installed_count": "int", "failed_count": "int", "reboot_required": "bool"},
    },
    # ── Apple software update ───────────────────────────────────────────────
    "macos_update_scan": {
        "label": "Scan for Apple updates",
        "risk": "low",
        "required": [],
        "optional": [],
        "outputs": {"count": "int"},
    },
    "macos_update_install": {
        "label": "Install Apple updates",
        "risk": "standard",
        "required": ["labels"],
        # No restart: that is the reboot action's, with its own approval.
        "optional": [],
        "outputs": {"installed_count": "int", "failed_count": "int",
                    "reboot_required": "bool"},
    },
    # ── System ──────────────────────────────────────────────────────────────
    "clear_temp_files": {
        "label": "Clear /tmp",
        "risk": "low",
        "required": [],
        "optional": ["older_than_days"],
        "outputs": {"removed": "int", "skipped": "int"},
    },
    "execute_script": {
        "label": "Execute script (allowlisted file or hash-approved body)",
        "risk": "high",
        "required": [],
        "optional": ["script_name", "shell", "script"],
        "outputs": {"exit_code": "int"},
    },
    "reboot": {
        "label": "Reboot host",
        "risk": "high",
        "required": [],
        "optional": ["delay_seconds", "notify", "notify_message",
                     "defer_limit", "defer_minutes"],
        "outputs": {"delay_seconds": "int", "deferral_active": "bool"},
    },
    "run_command": {
        "label": "Run shell command",
        "risk": "high",
        "required": ["command"],
        "optional": ["timeout"],
        "outputs": {"exit_code": "int"},
    },
    "set_hostname": {
        "label": "Set hostname",
        "risk": "standard",
        "required": ["hostname"],
        "optional": [],
        "outputs": {"hostname": "str"},
    },
    # ── Power ───────────────────────────────────────────────────────────────
    "set_sleep_timeout": {
        "label": "Set sleep timeout",
        "risk": "standard",
        "required": ["ac_minutes"],
        "optional": ["dc_minutes"],
        "outputs": {"ac_minutes": "int", "dc_minutes": "int"},
    },
    "set_display_timeout": {
        "label": "Set display timeout",
        "risk": "standard",
        "required": ["ac_minutes"],
        "optional": ["dc_minutes"],
        "outputs": {"ac_minutes": "int", "dc_minutes": "int"},
    },
    "set_hibernate": {
        "label": "Turn hibernation on or off",
        "risk": "standard",
        "required": ["enabled"],
        "optional": [],
        "outputs": {"enabled": "bool"},
    },
    "set_power_plan": {
        "label": "Set power plan",
        "risk": "standard",
        "required": ["plan"],
        "optional": [],
        "outputs": {"plan": "str"},
    },
    "set_lid_action": {
        "label": "Set lid close action",
        "risk": "standard",
        "required": ["ac"],
        "optional": ["dc"],
        "outputs": {"ac": "str", "dc": "str"},
    },
    "sleep_now": {
        "label": "Sleep now",
        "risk": "high",
        "required": [],
        "optional": ["delay_seconds"],
        "outputs": {"delay_seconds": "int"},
    },
    "hibernate_now": {
        "label": "Hibernate now",
        "risk": "high",
        "required": [],
        "optional": ["delay_seconds"],
        "outputs": {"delay_seconds": "int"},
    },
    # ── Networking ──────────────────────────────────────────────────────────
    "add_firewall_rule": {
        "label": "Add firewall rule",
        "risk": "high",
        "required": ["port", "protocol"],
        "optional": ["action", "source", "interface"],
        "outputs": {"port": "str", "protocol": "str", "action": "str"},
    },
    "remove_firewall_rule": {
        "label": "Remove firewall rule",
        "risk": "high",
        "required": ["port", "protocol"],
        # `rule_id`: the rule's unique identifier (Windows Name/InstanceID),
        # required in practice on Windows -- netsh has no action filter, so
        # WindowsBackend.remove_rule refuses to remove by port/protocol
        # alone (it would delete every inbound rule sharing that port), and
        # deliberately does not accept `name` (DisplayName) as a substitute
        # identifier either, since DisplayName is not guaranteed unique.
        # `name` is carried for display/back-compat only. ufw and
        # firewall-cmd ignore both.
        "optional": ["action", "source", "name", "rule_id"],
        "outputs": {"port": "str", "protocol": "str", "action": "str"},
    },
    # Read-only, so low risk: it changes nothing and the Firewall tab needs it
    # on every view. The write actions above stay high.
    "list_firewall_rules": {
        "label": "List firewall rules",
        "risk": "low",
        "required": [],
        "optional": [],
        "outputs": {"supported": "bool", "enabled": "bool", "rule_count": "int"},
    },
    "set_firewall_policy": {
        "label": "Set firewall default policy",
        "risk": "high",
        "required": ["direction", "policy"],
        "optional": [],
        "outputs": {"direction": "str", "policy": "str"},
    },
    "enable_firewall": {
        "label": "Enable the firewall",
        "risk": "high",
        "required": [],
        "optional": [],
        "outputs": {"enabled": "bool"},
    },
    "disable_firewall": {
        "label": "Disable the firewall",
        "risk": "high",
        "required": [],
        "optional": [],
        "outputs": {"enabled": "bool"},
    },
    # ── User management ────────────────────────────────────────────────────
    "create_user": {
        "label": "Create user",
        "risk": "high",
        "required": ["username"],
        "optional": ["groups", "shell"],  # groups: comma-separated
        "outputs": {"username": "str"},
    },
    "delete_user": {
        "label": "Delete user",
        "risk": "high",
        "required": ["username"],
        "optional": ["remove_home"],
        "outputs": {"username": "str"},
    },
    "add_user_to_group": {
        "label": "Add user to group",
        "risk": "standard",
        "required": ["username", "group"],
        "optional": [],
        "outputs": {"username": "str", "group": "str"},
    },
    # ── Cron ────────────────────────────────────────────────────────────────
    "create_cron_job": {
        "label": "Create cron job",
        "risk": "standard",
        "required": ["schedule", "command"],
        "optional": ["user"],
        "outputs": {"user": "str"},
    },
    "delete_cron_job": {
        "label": "Delete cron job",
        "risk": "standard",
        "required": ["pattern"],
        "optional": ["user"],
        "outputs": {"user": "str", "removed": "int"},
    },
    # ── Self-management ─────────────────────────────────────────────────────
    "update_agent": {
        "label": "Update Vigil agent",
        "risk": "standard",
        "required": [],
        "optional": ["platform"],
        "outputs": {"version": "str"},
    },
    # ── Reprovisioning (docs/reprovisioning.md) ────────────────────────────
    #
    # The three destructive actions are NOT reachable via full_control or the
    # allowlist: the agent gates them on allow_reprovision alone (§4.1). Keep
    # this block in lockstep with vigil_agent.config.REPROVISION_ACTIONS —
    # apps/reprovision/test_registry.py asserts the two agree.
    "reprovision_preflight": {
        "label": "Check rebuild readiness",
        "risk": "low",
        "required": [],
        "optional": ["disk_target", "os_family"],
        "outputs": {},  # a reprovision step's only useful fact is its status; the job record carries the rest
    },
    "reprovision_stage": {
        "label": "Stage OS installer",
        "risk": "high",
        "required": ["job_id", "kernel_url", "initrd_url",
                     "kernel_sha256", "initrd_sha256"],
        "optional": [],
        "outputs": {},  # a reprovision step's only useful fact is its status; the job record carries the rest
    },
    "reprovision_commit": {
        "label": "Boot into OS installer (WIPES DISK)",
        "risk": "high",
        "required": ["job_id", "cmdline"],
        "optional": [],
        "outputs": {},  # a reprovision step's only useful fact is its status; the job record carries the rest
    },
    # High in the registry even though it only deletes staged files: the
    # agent gates it on allow_reprovision, and the risk tier drives the
    # server-side confirmation UI. Keeping the tier aligned with the gate
    # avoids a task the server thinks is casual but the agent treats as armed.
    "reprovision_cleanup": {
        "label": "Remove staged installer files",
        "risk": "high",
        "required": ["job_id"],
        "optional": [],
        "outputs": {},  # a reprovision step's only useful fact is its status; the job record carries the rest
    },
    # ── Vulnerability scanning ─────────────────────────────────────────────
    # ── Host tagging ────────────────────────────────────────────────────────
    #
    # Tags live on the server, not the host, so these are marker actions in
    # the same shape as request_nessus_scan: the agent reports the step, and
    # the server applies the change on completion.
    #
    # The tags come from the task the SERVER stored and signed, never from
    # what the agent sends back. A compromised agent can therefore only claim
    # success on a tag an operator already authorized in the definition — it
    # cannot choose the tag. That is why this can be low risk while the
    # ``agent:`` namespace stays reserved for tags an agent asserts about
    # itself at check-in.
    #
    # Sending them through the agent rather than applying them at dispatch is
    # what makes them conditional: a ``when`` predicate is evaluated on the
    # host, so "tag it role:docker if Docker is actually installed" works.
    "add_tag": {
        "label": "Add host tag",
        "risk": "low",
        "required": ["tags"],
        "optional": [],
        "outputs": {"tags": "str"},
    },
    "remove_tag": {
        "label": "Remove host tag",
        "risk": "low",
        "required": ["tags"],
        "optional": [],
        "outputs": {"tags": "str"},
    },
    # ── Alerts and notifications ────────────────────────────────────────────
    #
    # Markers again: the agent reports the step and the server acts when the
    # result arrives. severity, key and channel come from the task the server
    # stored and signed, never from what the agent sends back — a compromised
    # agent can reword an alert it is told to raise, but cannot choose its
    # severity, its key or where it goes. The message is the one param the
    # report supplies, because only the agent can resolve the step references
    # it may contain; the server caps it and stores it as plain text.
    "raise_alert": {
        "label": "Raise an alert",
        "risk": "low",
        "required": ["severity", "message"],
        "optional": ["key"],
        "outputs": {"message": "str"},
    },
    "resolve_alert": {
        "label": "Resolve an alert",
        "risk": "low",
        "required": ["key"],
        "optional": [],
        "outputs": {"key": "str"},
    },
    "send_notification": {
        "label": "Send a notification",
        "risk": "low",
        "required": ["message"],
        "optional": ["channel"],
        "outputs": {"message": "str"},
    },
    # ── Jackil helpdesk ─────────────────────────────────────────────────────
    #
    # Markers in the same shape: the agent reports the step, the server works
    # the ticket when the result arrives. key, priority and status come from
    # the task it signed; the free text (title, description, body, note) comes
    # from the agent's report, capped and stored as plain text. A ticket is
    # keyed by host + key, so a playbook that runs every night finds last
    # night's ticket instead of opening another. When Jackil is not enabled
    # the steps log a warning and do nothing.
    "jackil_ticket": {
        "label": "Open a helpdesk ticket",
        "risk": "low",
        "required": ["title", "key"],
        "optional": ["description", "priority"],
        "outputs": {"title": "str"},
    },
    "jackil_note": {
        "label": "Note on a helpdesk ticket",
        "risk": "low",
        "required": ["key", "body"],
        "optional": [],
        "outputs": {"body": "str"},
    },
    "jackil_resolve": {
        "label": "Resolve a helpdesk ticket",
        "risk": "low",
        "required": ["key"],
        "optional": ["note", "status"],
        "outputs": {"key": "str"},
    },
    # ── Steps Vigil carries out itself (vigil_steps.py) ──────────────────────
    #
    # Markers as well: the agent reports the step, and the server then does what the
    # page of that feature does, for the person who started the task. That needs
    # sealed secrets or a choice only Vigil can make, so the task names what to do
    # and never holds how.
    "run_backup": {
        "label": "Run a backup",
        "risk": "high",
        "required": ["backup"],
        "optional": [],
        "outputs": {"requested": "bool"},
    },
    "restore_backup": {
        "label": "Restore a backup",
        "risk": "high",
        "required": ["backup"],
        "optional": ["target"],
        "outputs": {"requested": "bool"},
    },
    "rotate_password": {
        "label": "Change a local admin password",
        "risk": "high",
        "required": ["account"],
        "optional": [],
        "outputs": {"requested": "bool"},
    },
    "collect_recovery_keys": {
        "label": "Collect the recovery keys",
        "risk": "low",
        "required": [],
        "optional": [],
        "outputs": {"requested": "bool"},
    },
    "rotate_recovery_keys": {
        "label": "Change the recovery keys",
        "risk": "high",
        "required": [],
        "optional": [],
        "outputs": {"requested": "bool"},
    },
    "scan_benchmark": {
        "label": "Scan against the CIS benchmark",
        "risk": "high",
        "required": [],
        "optional": [],
        "outputs": {"requested": "bool"},
    },
    "check_baseline": {
        "label": "Check a baseline",
        "risk": "low",
        "required": ["baseline"],
        "optional": [],
        "outputs": {"requested": "bool"},
    },
    "fix_baseline": {
        "label": "Put a baseline right",
        "risk": "high",
        "required": ["baseline"],
        "optional": [],
        "outputs": {"requested": "bool"},
    },
    "disable_account": {
        "label": "Turn a local account off",
        "risk": "high",
        "required": ["username"],
        "optional": [],
        "outputs": {"requested": "bool"},
    },
    "enable_account": {
        "label": "Turn a local account on",
        "risk": "high",
        "required": ["username"],
        "optional": [],
        "outputs": {"requested": "bool"},
    },
    "lock_device": {
        "label": "Lock a lost device",
        "risk": "high",
        "required": ["message"],
        "optional": [],
        "outputs": {"requested": "bool"},
    },
    "unlock_device": {
        "label": "Unlock a device",
        "risk": "high",
        "required": [],
        "optional": [],
        "outputs": {"requested": "bool"},
    },
    "request_wipe": {
        "label": "Ask for a device to be wiped",
        "risk": "high",
        "required": [],
        "optional": [],
        "outputs": {"requested": "bool"},
    },
    "wake_host": {
        "label": "Wake a machine",
        "risk": "low",
        "required": ["host"],
        "optional": [],
        "outputs": {"requested": "bool"},
    },
    # The agent emits a "please scan me" marker; the server picks it up
    # on task completion and creates a VulnScan(requested). The actual
    # scan is launched by the central Nessus instance, not the agent.
    "request_nessus_scan": {
        "label": "Request Nessus vulnerability scan",
        "risk": "low",
        "required": [],
        "optional": [],
        "outputs": {"requested": "bool"},
    },
    # Engine-agnostic alias — uses whichever network scanner the server
    # picks based on operator preference (Nessus or Greenbone). When
    # both are configured the server consults Host.preferred_scanners
    # (and falls back to Nessus). v1 server-side wiring still creates a
    # NESSUS VulnScan; the dispatcher routing lands with PR #5.
    "request_network_scan": {
        "label": "Request network vulnerability scan",
        "risk": "low",
        "required": [],
        "optional": ["engine"],  # "nessus" | "greenbone" | "" (server picks)
        "outputs": {"engine": "str"},
    },
    # Trivy is agent-local — the agent runs `trivy fs --format json …`
    # and ships the JSON back in the task output. The server's task-
    # completion handler hands that JSON to TrivyScanner.ingest_report,
    # which writes VulnFinding rows and triggers a score recompute.
    "run_trivy_scan": {
        "label": "Run Trivy vulnerability scan",
        "risk": "low",
        "required": [],
        "optional": ["scope"],  # "fs" (default — scan root filesystem) | "rootfs" | "image:<name>"
        "outputs": {"vulnerabilities": "int"},
    },
    "trivy_db_update": {
        "label": "Update Trivy vulnerability database",
        "risk": "low",
        "required": [],
        "optional": [],
        "outputs": {"updated": "bool"},
    },
    # ── Hunts (read-only) ────────────────────────────────────────────────────
    #
    # Hunt actions discover: they walk a scope and report what they find,
    # changing nothing on the host. The walk runs in a low-priority thread
    # with hard result/timeout caps, so even a full-disk hunt cannot
    # starve the host or the task.
    "hunt_file": {
        "label": "Hunt: files on disk",
        "risk": "low",
        "required": [],
        "optional": ["name", "paths", "scope", "sha256", "min_size", "max_size",
                     "modified_within_days", "older_than_days", "hash",
                     "version_lt", "version_lte", "version_gt", "version_gte",
                     "version_eq", "max_results", "timeout", "stays_open"],
        "outputs": {"matched": "bool", "count": "int", "truncated": "bool"},
    },
    "hunt_package": {
        "label": "Hunt: installed packages",
        "risk": "low",
        "required": ["name"],
        "optional": ["version_lt", "version_lte", "version_gt", "version_gte", "version_eq",
                     "manager", "max_results", "timeout", "stays_open"],
        "outputs": {"matched": "bool", "count": "int", "truncated": "bool"},
    },
    "hunt_process": {
        "label": "Hunt: running processes",
        "risk": "low",
        "required": [],
        "optional": ["name", "cmdline", "user", "max_results", "timeout", "stays_open"],
        "outputs": {"matched": "bool", "count": "int", "truncated": "bool"},
    },
    "hunt_port": {
        "label": "Hunt: listening ports",
        "risk": "low",
        "required": [],
        "optional": ["port", "protocol", "process", "max_results", "timeout", "stays_open"],
        "outputs": {"matched": "bool", "count": "int", "truncated": "bool"},
    },
    "hunt_service": {
        "label": "Hunt: services",
        "risk": "low",
        "required": ["name"],
        "optional": ["state", "start_mode", "max_results", "timeout", "stays_open"],
        "outputs": {"matched": "bool", "count": "int", "truncated": "bool"},
    },
    "hunt_registry": {
        "label": "Hunt: registry keys and values",
        "risk": "low",
        "required": ["key"],
        "optional": ["value", "data", "view", "max_results", "timeout",
                     "stays_open"],
        "outputs": {"matched": "bool", "count": "int", "truncated": "bool"},
    },
    "hunt_content": {
        "label": "Hunt: text inside files",
        "risk": "standard",
        "required": ["pattern"],
        "optional": ["name", "paths", "scope", "max_file_size", "return",
                     "max_results", "timeout", "stays_open"],
        "outputs": {"matched": "bool", "count": "int", "truncated": "bool"},
    },
    # ── Apps ────────────────────────────────────────────────────────────────
    "app_inventory": {
        "label": "Refresh software inventory",
        "risk": "low",
        "required": [],
        "optional": [],
        "outputs": {"count": "int", "outdated": "int", "unmanaged": "int",
                    "errors": "int"},
    },
    "app_install": {
        "label": "Install an app",
        "risk": "standard",
        "required": ["app"],
        "optional": ["source", "version"],
        "outputs": {"installed_version": "str", "source": "str"},
    },
    "app_upgrade": {
        "label": "Upgrade an app (or every outdated app)",
        "risk": "standard",
        "required": [],
        "optional": ["app", "source"],
        "outputs": {"upgraded": "int", "failed": "int"},
    },
    "app_uninstall": {
        "label": "Uninstall an app",
        "risk": "standard",
        "required": ["app"],
        "optional": ["source"],
        "outputs": {"removed": "bool"},
    },
    "app_pin": {
        "label": "Pin an app at its version",
        "risk": "standard",
        "required": ["app"],
        "optional": ["source", "version", "unpin"],
        "outputs": {"pinned_version": "str", "pinned": "bool"},
    },
    "app_install_custom": {
        "label": "Install from a URL (hash-checked)",
        "risk": "high",
        "required": ["url", "sha256"],
        "optional": ["args", "app", "kind"],
        "outputs": {"installed_version": "str", "sha256": "str"},
    },
    "app_ensure": {
        "label": "Ensure an app's state (present, latest, pinned, absent)",
        "risk": "standard",
        "required": ["app", "state"],
        "optional": ["source", "version"],
        "outputs": {"changed": "bool", "action": "str", "version_before": "str",
                    "version_after": "str"},
    },
}


#: Actions of the agent that only Vigil itself queues, each with the action a task
#: uses instead. They carry sealed secrets or a list only Vigil can make, so the spec
#: parser and the step signer refuse them by name.
STARTED_BY: dict[str, str] = {
    "volume_backup": "run_backup",
    "folder_backup": "run_backup",
    "volume_restore": "restore_backup",
    "folder_restore": "restore_backup",
    "local_admin_rotate": "rotate_password",
    "recovery_keys_collect": "collect_recovery_keys",
    "cis_scan": "scan_benchmark",
    "baseline_check": "check_baseline",
    "baseline_apply": "fix_baseline",
    "set_user_disabled": "disable_account",
    "device_lock": "lock_device",
    "device_unlock": "unlock_device",
    "device_wipe": "request_wipe",
    "wake_on_lan": "wake_host",
}

#: SSH key sets are kept in place all the time, so there is nothing to start.
SERVER_ONLY_ACTIONS = frozenset(STARTED_BY) | {"ssh_keys_apply"}


def only_by_hand(definition) -> str:
    """Why *definition* can't be in something that runs by itself or that others can
    set off, or "". A wipe takes two people: whoever asks has to be the one there."""
    if any(step.get("type") == "request_wipe" for step in (definition.parsed_spec or {}).get("actions") or []):
        return ("a wipe is asked for by a person, one machine at a time; "
                "it can't be in a playbook, an automation or a rollout")
    return ""


def server_only_error(action: str) -> str:
    """Why *action* cannot be in a task, and what can."""
    instead = f"; use {STARTED_BY[action]} instead" if action in STARTED_BY else ""
    return f"{action!r} is queued by Vigil itself and can't be used in a task{instead}"


def action_outputs(action_type: str) -> dict[str, str]:
    """Declared outputs of an action; every step also has an implicit `status`."""
    return dict(ACTION_REGISTRY.get(action_type, {}).get("outputs", {}))
