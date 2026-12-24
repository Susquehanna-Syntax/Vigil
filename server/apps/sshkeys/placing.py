"""Making the hosts match the key sets.

``reconcile`` compares what each host should hold with what it last confirmed, and
queues a task for each difference. It also asks again every few hours, which puts
back a block that somebody edited by hand.
"""

from __future__ import annotations

import hashlib
import json
import logging
import secrets
from datetime import timedelta

from django.db import transaction
from django.utils.timezone import now

from apps.hosts.models import Host
from apps.tasks.models import Task
from apps.tasks.refusals import refused_actions

from .models import SshKeyPlacement, SshKeySet

logger = logging.getLogger(__name__)

ACTION = "ssh_keys_apply"
FEATURE = "ssh_keys"

#: How often a host is asked again when nothing changed, and how long a failure waits.
AGAIN_AFTER = timedelta(hours=6)

_OPEN = (Task.State.BLOCKED, Task.State.PENDING, Task.State.DISPATCHED, Task.State.EXECUTING)


def digest(key_set) -> str:
    return hashlib.sha256(json.dumps([key_set.keys, key_set.exclusive]).encode()).hexdigest()


def refusal(host) -> str:
    """Why the agent on *host* would not place keys, or an empty string."""
    if host.status in (Host.Status.PENDING, Host.Status.REJECTED):
        return "this host is not approved"
    if FEATURE not in (host.agent_features or []):
        return "needs agent 2027.1 on Linux or macOS"
    if refused_actions(host, {ACTION}):
        return "this host's agent does not allow ssh_keys_apply"
    return ""


def _settle(placement) -> bool:
    """Read how the last task ended. True when the host is free for another."""
    task = placement.task
    if placement.sent_at is None:
        return True
    if task is not None and task.state in _OPEN:
        return False
    if task is not None and task.state == Task.State.COMPLETED:
        placement.applied, placement.error = placement.sent, ""
    else:
        placement.applied = None
        lines = (task.result_output or "").strip().splitlines() if task else []
        placement.error = (lines[-1] if lines else "the host did not answer")[:300]
    placement.save(update_fields=["applied", "error"])
    return True


def reconcile() -> int:
    """Queue what is missing, on every host. Returns how many tasks."""
    hosts = list(Host.objects.exclude(status__in=(Host.Status.PENDING, Host.Status.REJECTED)))
    wanted = {}
    for key_set in SshKeySet.objects.filter(enabled=True):
        for host in hosts:
            if key_set.tag in (host.tags or []):
                wanted[(host.pk, key_set.pk, key_set.user)] = (host, key_set)
    for (host_id, set_id, user), (_, key_set) in wanted.items():
        SshKeyPlacement.objects.get_or_create(host_id=host_id, set_id=set_id, user=user,
                                              defaults={"set_name": key_set.name})
    queued = 0
    for pk in SshKeyPlacement.objects.values_list("pk", flat=True):
        try:
            queued += _bring_up_to_date(pk, wanted)
        except Exception:
            logger.exception("ssh keys: placement %s could not be brought up to date", pk)
    return queued


def _bring_up_to_date(pk, wanted) -> bool:
    with transaction.atomic():
        placement = (SshKeyPlacement.objects.select_for_update(of=("self",))
                     .select_related("host", "task").filter(pk=pk).first())
        if placement is None or not _settle(placement):
            return False
        host = placement.host
        _, key_set = wanted.get((host.pk, placement.set_id, placement.user), (None, None))
        target = digest(key_set) if key_set else ""
        if not key_set and (placement.applied == "" or placement.sent_at is None):
            placement.delete()      # gone from the host, or never put there
            return False
        recent = placement.sent_at is not None and placement.sent_at > now() - AGAIN_AFTER
        if placement.sent_at is not None and placement.sent == target and recent:
            return False            # confirmed lately, or failed lately
        if refusal(host):
            return False
        keys = key_set.keys if key_set else []
        placement.task = Task.objects.create(
            host=host, action=ACTION, step_label=f"SSH keys: {placement.set_name}"[:120],
            params={"set_id": str(placement.set_id), "user": placement.user, "keys": keys,
                    "exclusive": bool(key_set and key_set.exclusive)},
            risk_level=Task.RiskLevel.STANDARD, state=Task.State.PENDING, nonce=secrets.token_hex(32))
        placement.sent, placement.sent_at = target, now()
        if key_set:
            placement.set_name = key_set.name
        placement.save()
        return True
