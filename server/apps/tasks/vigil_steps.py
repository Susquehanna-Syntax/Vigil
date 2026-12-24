"""Steps that Vigil carries out itself, so that what a page does a task can do too.

Backing up, changing a password or locking a device needs things that do not belong
in a task somebody can read: sealed passwords, encryption keys, the choice of a
neighbour that can wake a machine. A task therefore only says *what* to do. The agent
reports the step, and then the function here does what the button on the page does,
through the same code, for the person who started the task.

Every function in ``STEPS`` gets the host, that person and the params of the signed
task. It asks for the same role as its page, returns one line that says what was
started, or raises ``NotDone`` with the reason. The step, and with it the task, then
counts as failed. What the agent reports decides only *that* a step ran, never what
it does.
"""

from __future__ import annotations

import logging

from django.db import transaction

from vigil import hooks, scoping

logger = logging.getLogger(__name__)


class NotDone(Exception):
    """Why Vigil did not do it, in one sentence for the person who asked."""


# ── Who may ──────────────────────────────────────────────────────────────────


def _need_admin(user, host) -> None:
    from apps.accounts.permissions import is_admin_of

    if not is_admin_of(user, host):
        raise NotDone(f"{user.username} is not an admin of {host.hostname}")


def _need(user, host, module: str, action: str) -> None:
    from apps.accounts.permissions import can

    if not can(user, scoping.scope_of(host), module, action):
        raise NotDone(f"{user.username} may not do this on {host.hostname}")


# ── Backups ──────────────────────────────────────────────────────────────────


def _backup_plan(host, name: str):
    from apps.stacks.models import VolumeBackupPolicy

    plans = [plan for plan in VolumeBackupPolicy.objects.filter(host=host).select_related("stack", "store")
             if plan.label.casefold() == name.casefold()]
    if not plans:
        raise NotDone(f"{host.hostname} has no backup called {name}")
    if len(plans) > 1:
        raise NotDone(f"{host.hostname} has more than one backup called {name}")
    return plans[0]


def run_backup(host, user, params) -> str:
    from apps.stacks import backups

    _need_admin(user, host)
    plan = _backup_plan(host, params["backup"])
    try:
        task = backups.start_backup(plan, user)
    except backups.BackupError as exc:
        raise NotDone(str(exc)) from exc
    hooks.emit("volume_backup_started", policy=plan, user=user, task=task)
    return f"started the backup {plan.label}"


def restore_backup(host, user, params) -> str:
    """The newest copy, always beside what is in use. Replacing it is for the page,
    where somebody types its name."""
    from apps.remote.models import os_family
    from apps.stacks import backups
    from apps.stacks.backup_views import checked_folders

    _need_admin(user, host)
    plan = _backup_plan(host, params["backup"])
    newest = {}
    for copy in plan.backups.filter(state="success").order_by("created_at"):
        newest[copy.volume] = copy
    if not newest:
        raise NotDone(f"the backup {plan.label} has no finished copy yet")
    target = params.get("target", "")
    if target and (plan.stack or len(newest) > 1):
        raise NotDone("a folder to restore to can be named only for a backup of one folder")
    try:
        target = checked_folders([target], os_family(host.os))[0] if target else ""
        restores = [backups.start_restore(copy, user, target=target) for copy in newest.values()]
    except (ValueError, backups.BackupError) as exc:
        raise NotDone(str(exc)) from exc
    for restore in restores:
        hooks.emit("volume_restore_started", restore=restore, user=user, task=restore.task)
    return f"started restoring {plan.label} to {', '.join(restore.target for restore in restores)}"


# ── Passwords and recovery keys ──────────────────────────────────────────────


def rotate_password(host, user, params) -> str:
    from apps.localadmin import rotation

    _need_admin(user, host)
    looked_after = {name.casefold(): (name, policy) for name, policy in rotation.policies_for(host).items()}
    name, policy = looked_after.get(params["account"].casefold(), ("", None))
    if policy is None:
        raise NotDone(f"Vigil does not look after an account called {params['account']} on {host.hostname}")
    if policy.same_everywhere:
        raise NotDone(f"{name} has one password on all its machines; change it on the Credentials page")
    try:
        task = rotation.rotate(host, policy, user)
    except rotation.RotationRefused as exc:
        raise NotDone(str(exc)) from exc
    hooks.emit("local_admin_rotated", host=host, user=user, task=task)
    return f"sent a new password for {name}"


def _recovery_keys(host, user, action: str):
    from apps.escrow import views as escrow

    _need_admin(user, host)
    try:
        return escrow.start(host, user, action)
    except escrow.EscrowNotAllowed as exc:
        raise NotDone(str(exc)) from exc


def collect_recovery_keys(host, user, params) -> str:
    _recovery_keys(host, user, "collect")
    return "asked for the recovery keys"


def rotate_recovery_keys(host, user, params) -> str:
    _recovery_keys(host, user, "rotate")
    return "started changing the recovery keys"


# ── Compliance ───────────────────────────────────────────────────────────────


def scan_benchmark(host, user, params) -> str:
    from apps.compliance.schedule import dispatch_scan

    _need(user, host, "tasks", "run")
    try:
        dispatch_scan(host, user=user)
    except ValueError as exc:
        raise NotDone(str(exc)) from exc
    return "started the CIS benchmark scan"


def _baseline(host, user, name: str):
    from apps.baselines.models import Baseline
    from apps.baselines.targeting import covered_by

    _need_admin(user, host)
    known = scoping.filter_by_site_field(Baseline.objects.filter(name__iexact=name, enabled=True), user)
    found = [baseline for baseline in known
             if covered_by(baseline, host) and not scoping.write_denied(user, baseline)]
    if not found:
        raise NotDone(f"no baseline called {name} is on for {host.hostname}")
    if len(found) > 1:
        raise NotDone(f"{host.hostname} has more than one baseline called {name}")
    return found[0]


def check_baseline(host, user, params) -> str:
    from apps.baselines.targeting import dispatch_baseline

    baseline = _baseline(host, user, params["baseline"])
    if not dispatch_baseline(baseline, user=user, only=host):
        raise NotDone(f"{baseline.name} has nothing to check, is being checked already, "
                      "or this agent does not allow it")
    return f"started checking {baseline.name}"


def fix_baseline(host, user, params) -> str:
    from apps.baselines.targeting import can_fix
    from apps.baselines.views import fix_now

    baseline = _baseline(host, user, params["baseline"])
    if not baseline.playbook and not can_fix(host):
        raise NotDone("this machine's agent does not let a baseline change it")
    if not fix_now(baseline, [host], user):
        return f"{baseline.name}: nothing to put right"
    return f"started putting {baseline.name} right"


# ── Accounts ─────────────────────────────────────────────────────────────────


def _change_account(host, user, name: str, action: str) -> str:
    from apps.accounts.local import change_accounts

    _need_admin(user, host)
    changed, skipped = change_accounts(user, action, {(host.pk, name)})
    if not changed:
        raise NotDone(skipped[0]["reason"] if skipped else f"{host.hostname} has not reported an account {name}")
    return f"turning {name} {'off' if action == 'disable' else 'on'}"


def disable_account(host, user, params) -> str:
    return _change_account(host, user, params["username"], "disable")


def enable_account(host, user, params) -> str:
    return _change_account(host, user, params["username"], "enable")


# ── Lost devices ─────────────────────────────────────────────────────────────


def _lockdown(host, user, action: str, message: str = "") -> None:
    from apps.hosts.views import lockdown

    _need(user, host, "hosts", "update_agent")
    if why := lockdown.agent_refusal(host, action):
        raise NotDone(why)
    if lockdown.live_task(host, action):
        raise NotDone("this is already on its way")
    lockdown.start(host, user, action, message)


def lock_device(host, user, params) -> str:
    _lockdown(host, user, "device_lock", params["message"])
    return "locking this device"


def unlock_device(host, user, params) -> str:
    _lockdown(host, user, "device_unlock")
    return "unlocking this device"


def request_wipe(host, user, params) -> str:
    """Only asks. A second admin still has to approve it, on the machine's page.

    ``_do`` lets it through only from a task somebody sent by hand (BY_HAND)."""
    from apps.hosts.views import lockdown

    _need_admin(user, host)
    _need(user, host, "hosts", "update_agent")
    if why := lockdown.wipe_refusal(host):
        raise NotDone(why)
    if lockdown.pending_wipe_approval(host):
        raise NotDone("a wipe of this machine is already waiting for approval")
    lockdown.request_wipe(host, user)
    return "asked for this machine to be wiped; another admin has to approve it"


def wake_host(host, user, params) -> str:
    """Any machine can carry this step: Vigil picks the neighbours that send the packet."""
    from apps.hosts.models import Host
    from apps.hosts.views._common import wake_offline_host

    name = params["host"]
    found = [other for other in Host.objects.filter(hostname__iexact=name)
             if scoping.host_in_scope(user, other)]
    if len(found) != 1:
        raise NotDone(f"there is {'more than one' if found else 'no'} machine called {name}")
    _need(user, found[0], "hosts", "edit")
    answer = wake_offline_host(found[0], user=user)
    if answer["status"] != "sent" or not answer["via"]:
        raise NotDone(answer["message"])
    return f"{found[0].hostname}: {answer['message']}"


# ── Carrying them out ────────────────────────────────────────────────────────

STEPS = {step.__name__: step for step in (
    run_backup, restore_backup, rotate_password, collect_recovery_keys, rotate_recovery_keys,
    scan_benchmark, check_baseline, fix_baseline, disable_account, enable_account,
    lock_device, unlock_device, request_wipe, wake_host)}


#: Steps that need the person themselves. An automation runs in the name of whoever
#: made it, also after somebody else changed it: that one could then approve alone
#: what looks like another admin's request.
BY_HAND = {"request_wipe"}


def _sent_by_hand(run) -> bool:
    return (run is not None and run.source == run.Source.MANUAL and run.definition_id is not None
            and not (run.automation_id or run.playbook_id or run.baseline_id or run.rollout_id))


def carry_out(task) -> None:
    """Do every step of ours that ran in *task*, whose result is set but not saved yet.

    What became of each is added to the output. One that was not done counts as
    failed, so a playbook does not go on as if there were a backup.
    """
    from apps.alerts.task_actions import fired_steps

    lines, failed = [], set()
    for signed, _reported in fired_steps(task, tuple(STEPS)):
        try:
            lines.append(f"[Vigil] {signed['action']}: {_do(task, signed)}")
        except NotDone as exc:
            failed.add(signed["id"])
            lines.append(f"[Vigil] {signed['action']} was not done: {exc}")
    if lines:
        task.result_output = "\n".join([task.result_output or "", *lines]).strip()
    if failed:
        task.state = task.State.FAILED
        for step in task.result_data["steps"]:
            if step["id"] in failed:
                step["status"] = "error"


def _do(task, signed) -> str:
    user = task.requested_by
    if user is None or not user.is_active:
        raise NotDone("the person who started this task has no account any more")
    if signed["action"] in BY_HAND and not _sent_by_hand(task.run):
        raise NotDone("only a task that an admin runs by hand can ask for this")
    params = {name: str(value).strip() for name, value in (signed.get("params") or {}).items()}
    try:
        with transaction.atomic():
            return STEPS[signed["action"]](task.host, user, params)
    except NotDone:
        raise
    except Exception as exc:
        logger.exception("step %s of task %s", signed["action"], task.pk)
        raise NotDone("something went wrong; Vigil's log has the details") from exc
