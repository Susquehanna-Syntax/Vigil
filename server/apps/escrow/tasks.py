"""Celery jobs for recovery-key escrow (esc.1b)."""

from __future__ import annotations

import base64
import logging
import secrets

from celery import shared_task

from apps.hosts.crypto import decrypt_secret, encrypt_secret
from apps.tasks.models import Task
from vigil import scoping
from vigil.locks import advisory_lock

from .ingest import FEATURE

#: Where a rotate's admin password sits in Task.params: sealed, so the task
#: row and the task API never hold it in the clear.
SEALED_PASSWORD = "admin_password_sealed"


def wire_params(task, host=None) -> dict:
    """The params a task is signed and sent with: its stored params, with a
    sealed admin password opened into the field the agent reads, but only
    for a host whose agent still allows escrow. *host* is the check-in's own
    copy of the task's host, so the consent read is the one just reported."""
    params = task.params or {}
    if task.action != "recovery_keys_collect" or SEALED_PASSWORD not in params:
        return params
    wire = {k: v for k, v in params.items() if k != SEALED_PASSWORD}
    if not (host or task.host).agent_allow_recovery_escrow:
        # The host withdrew its consent after the task was queued: the agent
        # will refuse the action, and the password must not travel to it.
        return wire
    wire["admin_password"] = decrypt_secret(base64.b64decode(params[SEALED_PASSWORD]))
    return wire


def public_params(params):
    """Task params as the API shows them: never the sealed password."""
    if isinstance(params, dict) and SEALED_PASSWORD in params:
        return {k: v for k, v in params.items() if k != SEALED_PASSWORD}
    return params

logger = logging.getLogger(__name__)


class EscrowNotAllowed(ValueError):
    """The host's agent has not set allow_recovery_escrow: nothing may be
    queued for it."""

#: States in which a recovery task is still owed an answer; a host sitting
#: on one of these does not need a second task telling it the same thing.
_OPEN_STATES = [Task.State.BLOCKED, Task.State.PENDING, Task.State.DISPATCHED,
                Task.State.EXECUTING]


def queue_recovery_keys(host, requested_by=None, *, action="collect",
                        add_if_missing=False, admin_credentials=None):
    """Queue one ``recovery_keys_collect`` task, signed the ordinary way.

    ``action`` rides in params (collect | rotate | status): one action name
    keeps the agent's allowlist, refusal path and consent rule single, and
    the sub-mode is what the agent script branches on. Admin credentials,
    when the host was rebuilt with a sealed account, go to a rotate only —
    the envelope is encrypted to the host, but a collect has no business
    carrying them.
    """
    if not host.agent_allow_recovery_escrow:
        raise EscrowNotAllowed(
            "this host's agent has not opted in to recovery-key escrow")
    params = {"action": action}
    if add_if_missing:
        params["add_if_missing"] = True
    if admin_credentials:
        # The password is stored sealed; only the signed envelope sent to the
        # agent carries it in the clear (see wire_params).
        params["admin_username"] = admin_credentials.get("admin_username", "")
        password = admin_credentials.get("admin_password") or ""
        if password:
            params[SEALED_PASSWORD] = base64.b64encode(encrypt_secret(password)).decode()
    return Task.objects.create(
        host=host,
        requested_by=requested_by,
        step_label=f"recovery keys: {action}"[:120],
        action="recovery_keys_collect",
        params=params,
        risk_level=(Task.RiskLevel.STANDARD if action == "rotate"
                    else Task.RiskLevel.LOW),
        state=Task.State.PENDING,
        nonce=secrets.token_hex(32),
    )


@shared_task(name="escrow.weekly_collect")
@scoping.system_job(reason="background job: recovery-key collection runs across every site")
def weekly_collect_recovery_keys():
    """Ask every opted-in host for its recovery keys, once a week.

    Opt-in is two-part on purpose: the host must run an agent that
    advertises the feature *and* an operator who set
    ``allow_recovery_escrow: true`` in its agent.yml. A host that already
    has a recovery task in flight is left alone — the beat must not pile
    up duplicates behind a host that is merely slow.
    """
    from apps.hosts.models import Host

    with advisory_lock("escrow.weekly_collect") as acquired:
        if not acquired:
            return "escrow.weekly_collect already running — skipped"
        dispatched = 0
        for host in Host.objects.filter(agent_allow_recovery_escrow=True):
            if FEATURE not in (host.agent_features or []):
                continue
            if Task.objects.filter(host=host, action="recovery_keys_collect",
                                   state__in=_OPEN_STATES).exists():
                continue
            queue_recovery_keys(host, action="collect", add_if_missing=True)
            dispatched += 1
        if dispatched:
            logger.info("Queued recovery-key collection on %d host(s)", dispatched)
        return f"{dispatched} recovery-key collect task(s) queued"
