"""The hourly pass that changes the local admin passwords that are due."""

from __future__ import annotations

import logging

from celery import shared_task
from django.db.models import F

from vigil import scoping
from vigil.locks import advisory_lock

from .models import LocalAdminPolicy
from .rotation import RotationRefused, due, held, policies_for, refusal, rotate, settle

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
        waiting = {p.pk for p in policies if held(p)}
        queued = 0
        hosts = (Host.objects.filter(agent_allow_local_admin=True).order_by(F("last_checkin").desc(nulls_last=True))
                 .prefetch_related("local_admin_secrets") if policies else ())
        for host in hosts:
            if refusal(host):
                continue
            for account, policy in policies_for(host, policies).items():
                if policy.pk in waiting or not due(host, account, policy):
                    continue
                try:
                    rotate(host, policy)
                    queued += 1
                except RotationRefused as exc:
                    logger.info("local admin: %s: %s", host.hostname, exc)
                except Exception:
                    logger.exception("local admin: could not queue a change for %s", host.hostname)
                else:
                    if policy.proven_at is None:
                        waiting.add(policy.pk)      # one machine first
        return f"{queued} new local admin password(s) queued"
