"""The hourly pass that changes the local admin passwords that are due."""

from __future__ import annotations

import logging

from celery import shared_task

from vigil import scoping
from vigil.locks import advisory_lock

from .models import LocalAdminPolicy
from .rotation import RotationRefused, due, policy_for, refusal, rotate, settle

logger = logging.getLogger(__name__)


@shared_task(name="localadmin.rotate_due")
@scoping.system_job(reason="background job: local admin passwords are changed for every site's hosts")
def rotate_due():
    from apps.hosts.models import Host

    with advisory_lock("localadmin.rotate_due") as acquired:
        if not acquired:
            return "localadmin.rotate_due already running, skipped"
        for host in Host.objects.filter(local_admin_secrets__state__in=("pending", "unconfirmed")).distinct():
            settle(host)
        policies = list(LocalAdminPolicy.objects.filter(enabled=True))
        queued = 0
        for host in Host.objects.filter(agent_allow_local_admin=True) if policies else ():
            policy = policy_for(host, policies)
            if policy is None or refusal(host) or not due(host, policy):
                continue
            try:
                rotate(host)
                queued += 1
            except RotationRefused as exc:
                logger.info("local admin: %s: %s", host.hostname, exc)
            except Exception:
                logger.exception("local admin: could not queue a new password for %s", host.hostname)
        return f"{queued} new local admin password(s) queued"
