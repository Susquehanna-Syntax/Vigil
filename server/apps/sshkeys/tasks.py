"""Keeping the hosts' SSH keys as the sets say."""

from __future__ import annotations

from celery import shared_task

from vigil import scoping
from vigil.locks import advisory_lock

from .placing import reconcile


@shared_task(name="sshkeys.reconcile")
@scoping.system_job(reason="background job: SSH key sets are applied to every site's hosts")
def reconcile_ssh_keys():
    with advisory_lock("sshkeys.reconcile") as acquired:
        if not acquired:
            return "sshkeys.reconcile already running, skipped"
        return f"{reconcile()} SSH key task(s) queued"
