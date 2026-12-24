"""Replacing a host record when a machine re-enrols.

A host's identity used to be its agent token: the token is handed out fresh
on every install, so reinstalling the agent on a machine we already have made
a second host record, and the fleet showed the device twice. Phase 02 gave
every host a ``machine_id`` — a stable per-machine fingerprint — so an
approval can now move the machine onto its existing record instead.
"""

from django.db import transaction

from vigil import scoping

from .models import Host


def replacement_candidate(pending, lock=False):
    """The already-approved record for the same physical machine, or None.

    Matches on machine_id only: it is never empty-matched (a host whose platform
    gave no fingerprint must not collide with every other such host), never the
    pending row itself, and only against a record an admin already approved
    (online/offline) — a second *pending* row is a duplicate to clear, not a
    record to adopt. *lock* holds the row until the transaction ends.
    """
    if not pending.machine_id:
        return None
    rows = Host.objects.unscoped(
        reason="re-enrolment: the same machine is matched across every site")
    if lock:
        rows = rows.select_for_update(of=("self",))
    return (
        rows.filter(
            machine_id=pending.machine_id,
            status__in=[Host.Status.ONLINE, Host.Status.OFFLINE],
        )
        .exclude(pk=pending.pk)
        .order_by("-last_checkin")
        .first()
    )


def adopt_enrolment(pending, existing):
    """Move the machine's new credentials onto `existing` and drop `pending`.

    The surviving row keeps its id, tags, site assignment and metric history, so
    every dashboard, task and alert that already points at this machine follows
    it. Returns the surviving host.
    """
    # Local imports: apps.metrics and apps.hosts.models are both fine at module
    # level, but keeping them here makes this module importable without Django
    # app registry order assumptions.
    from apps.metrics.models import MetricPoint

    from .agent_keys import MAX_REVOKED, forget_key
    from .models import HostInventory

    # The approving view has already decided this approval is allowed. What
    # follows moves one machine's own rows, and the approver may not see the
    # pending row's site (unassigned until approved): the move must be whole.
    with scoping.system(reason="re-enrolment moves the machine's own history onto its surviving row"), \
            transaction.atomic():
        # Snapshot the live identity and the pending row's pk before the row
        # goes away; the cascade would otherwise drop its history with it.
        pending_pk = pending.pk
        existing_pk = existing.pk
        incoming = {
            "agent_token": pending.agent_token,
            "hostname": pending.hostname,
            "os": pending.os,
            "kernel": pending.kernel,
            "ip_address": pending.ip_address,
            "machine_id": pending.machine_id,
            "agent_version": pending.agent_version,
            "last_checkin": pending.last_checkin,
            "mode": pending.mode,
            # The per-agent key travels with the credentials it authenticates
            # (issue #66): the machine that re-enrolled is the machine whose
            # signatures will count. No key on the new row means no key here —
            # keeping a stale one would point every future signature at an
            # identity nobody on this machine holds.
            "agent_pubkey": pending.agent_pubkey,
            "agent_key_id": pending.agent_key_id,
            "agent_key_registered_at": pending.agent_key_registered_at,
            "agent_key_enrol_open": pending.agent_key_enrol_open,
            "agent_keys_revoked": pending.agent_keys_revoked or [],
        }

        # Reassign history onto the surviving record before the pending row
        # goes away: MetricPoint is a CASCADE FK, so the delete would drop it.
        MetricPoint.objects.filter(host_id=pending_pk).update(host_id=existing_pk)

        if not HostInventory.objects.filter(host_id=existing_pk).exists():
            HostInventory.objects.filter(host_id=pending_pk).update(host_id=existing_pk)

        # Drop the incoming row first so its agent_token stops being
        # unique-constrained before the surviving row takes over the machine's
        # new credentials.
        pending.delete()

        existing.agent_token = incoming["agent_token"]
        existing.hostname = incoming["hostname"]
        existing.os = incoming["os"]
        existing.kernel = incoming["kernel"]
        existing.ip_address = incoming["ip_address"]
        existing.machine_id = incoming["machine_id"]
        existing.agent_version = incoming["agent_version"]
        existing.last_checkin = incoming["last_checkin"]
        existing.mode = incoming["mode"]
        existing.agent_pubkey = incoming["agent_pubkey"]
        existing.agent_key_id = incoming["agent_key_id"]
        existing.agent_key_registered_at = incoming["agent_key_registered_at"]
        existing.agent_key_enrol_open = incoming["agent_key_enrol_open"]
        existing.agent_key_rotation_due = False
        # What was revoked for this machine stays revoked, or registering again
        # with a new token would bring a revoked key back.
        revoked = list(existing.agent_keys_revoked or [])
        revoked += [k for k in incoming["agent_keys_revoked"] if k not in revoked]
        existing.agent_keys_revoked = revoked[-MAX_REVOKED:]
        if existing.agent_key_id in existing.agent_keys_revoked:
            forget_key(existing, enrol_open=True)
        existing.status = Host.Status.ONLINE
        existing.save()

    return existing
