"""Vigil's own actions as a log source: the audit side of the store (Spec 5).

Where the audit log itself lives (the Business audits app), every entry it
records is mirrored into the store by a ``post_save`` signal on its events —
the whole stream, including whatever is audited beyond the hook bus. Without
it (Free), the hook bus carries the same lifecycle events and the handlers
below write the entries instead. ``connect()`` picks one so an event is
never entered twice.

Either path stores actor/action/object only: never payload secrets, and
never the audit row's detail/ip/auth_method (the audit log keeps those).
Failures here are logged, never raised into the audited action.
"""
import logging

from django.db import transaction

from vigil import hooks

logger = logging.getLogger("apps.logs.vigil_source")

STREAM = "audit"
AUDIT_APP = "apps_business.audits"
SIGNAL_UID = "logs.vigil_source.audit_event"


def _write(message: str, fields: dict, severity: int = 6) -> None:
    from django.utils import timezone

    from .models import LogEntry
    entry = LogEntry(source="vigil", stream=STREAM, severity=severity,
                     ts=timezone.now(), message=message, fields=fields)
    entry.normalize_message()
    entry.normalize_fields()
    # Its own savepoint: this runs inside the audited action's transaction, and
    # a failed insert would otherwise take that down with it.
    with transaction.atomic():
        entry.save()


def _username(actor) -> str | None:
    return getattr(actor, "username", None) or (str(actor) if actor else None)


def host_approved(host=None, approved_by=None, **_ignored):
    _write(f"host {host.hostname} approved by {_username(approved_by) or 'unknown'}",
           {"event": "host_approved", "host_id": str(host.pk),
            "actor": _username(approved_by)})


def host_rejected(host=None, rejected_by=None, **_ignored):
    _write(f"host {host.hostname} rejected by {_username(rejected_by) or 'unknown'}",
           {"event": "host_rejected", "host_id": str(host.pk),
            "actor": _username(rejected_by)}, severity=4)


def alert_sent(alert=None, **_ignored):
    title = getattr(alert, "title", "") or getattr(alert, "name", "")
    _write(f"alert {alert.pk} fired: {title}".rstrip(": "),
           {"event": "alert_sent", "alert_id": str(alert.pk)}, severity=4)


def alert_refired(alert=None, **_ignored):
    _write(f"alert {alert.pk} re-fired",
           {"event": "alert_refired", "alert_id": str(alert.pk)}, severity=4)


def alert_resolved(alert=None, **_ignored):
    _write(f"alert {alert.pk} resolved",
           {"event": "alert_resolved", "alert_id": str(alert.pk)})


def task_finished(task=None, host=None, **_ignored):
    state = getattr(task, "state", "") or ""
    where = f" on {host.hostname}" if host is not None else ""
    _write(f"task {task.pk} {getattr(task, 'action', '')} {state}{where}".replace("  ", " "),
           {"event": "task_finished", "task_id": str(task.pk), "state": state},
           severity=3 if state == "failed" else 6)


def instance_settings_changed(names=None, changed_by=None, **_ignored):
    listed = ", ".join(str(n) for n in (names or []))
    _write(f"instance settings changed: {listed} by "
           f"{_username(changed_by) or 'unknown'}",
           {"event": "instance_settings_changed", "names": [str(n) for n in (names or [])],
            "actor": _username(changed_by)})


def device_config_fetched(check=None, **_ignored):
    # The payload carries the fetched configuration text; the store keeps
    # only that a fetch happened — device configs hold device secrets.
    _write(f"device configuration fetched for check {check.pk}",
           {"event": "device_config_fetched", "check_id": str(check.pk)})


def rebuild_requested(job=None, actor=None, **_ignored):
    _write(f"rebuild requested for job {job.pk} by "
           f"{_username(actor) or 'unknown'}",
           {"event": "rebuild_requested", "job_id": str(job.pk),
            "actor": _username(actor)})


def rebuild_state_changed(job=None, previous=None, **_ignored):
    state = str(getattr(job, "state", "") or "")
    _write(f"rebuild job {job.pk} moved {previous or '?'} -> {state}",
           {"event": "rebuild_state_changed", "job_id": str(job.pk),
            "state": state, "previous": str(previous or "")},
           severity=4 if state in ("failed", "expired") else 6)


def rebuild_answer_fetched(job=None, **_ignored):
    # The answer file itself, and the tokens inside it, stay out of the
    # store; the fetch is what gets recorded.
    _write(f"rebuild job {job.pk} answer file fetched",
           {"event": "rebuild_answer_fetched", "job_id": str(job.pk)}, severity=4)


def rebuild_completed(job=None, host=None, **_ignored):
    where = f" on {host.hostname}" if host is not None else ""
    _write(f"rebuild job {job.pk} completed{where}",
           {"event": "rebuild_completed", "job_id": str(job.pk)}, severity=4)


def hunt_text_requested(run=None, actor=None, **_ignored):
    # The step objects in the payload carry matched file contents; only
    # the ids are stored.
    _write(f"AI text hunt requested on run {run.pk} by "
           f"{_username(actor) or 'unknown'}",
           {"event": "hunt_text_requested", "run_id": str(run.pk),
            "actor": _username(actor)}, severity=5)


def stack_saved(stack=None, user=None, revision=None, **_ignored):
    rev = getattr(revision, "number", None)
    _write(f"stack {stack.pk} saved"
           + (f" as revision {rev}" if rev is not None else "")
           + f" by {_username(user) or 'unknown'}",
           {"event": "stack_saved", "stack_id": str(stack.pk),
            "actor": _username(user)})


def stack_deployed(stack=None, user=None, **_ignored):
    _write(f"stack {stack.pk} deployed by {_username(user) or 'unknown'}",
           {"event": "stack_deployed", "stack_id": str(stack.pk),
            "actor": _username(user)})


def stack_env_revealed(stack=None, user=None, **_ignored):
    # The environment names and values stay out: revealing them is the
    # event; reading them back out of the log is not the point.
    _write(f"stack {stack.pk} environment revealed by "
           f"{_username(user) or 'unknown'}",
           {"event": "stack_env_revealed", "stack_id": str(stack.pk),
            "actor": _username(user)}, severity=5)


def stack_revisions_pruned(stack=None, user=None, numbers=None, **_ignored):
    count = len(numbers) if isinstance(numbers, (list, tuple)) else 0
    _write(f"stack {stack.pk} pruned {count} revision(s) by "
           f"{_username(user) or 'unknown'}",
           {"event": "stack_revisions_pruned", "stack_id": str(stack.pk),
            "count": count, "actor": _username(user)})


def git_credential_added(credential=None, user=None, **_ignored):
    # A credential row can carry repo URLs with embedded secrets; only
    # its id is stored.
    _write(f"git credential {credential.pk} added by "
           f"{_username(user) or 'unknown'}",
           {"event": "git_credential_added", "credential_id": str(credential.pk),
            "actor": _username(user)}, severity=5)


HANDLERS = {
    "host_approved": host_approved,
    "host_rejected": host_rejected,
    "alert_sent": alert_sent,
    "alert_refired": alert_refired,
    "alert_resolved": alert_resolved,
    "task_finished": task_finished,
    "instance_settings_changed": instance_settings_changed,
    "device_config_fetched": device_config_fetched,
    "rebuild_requested": rebuild_requested,
    "rebuild_state_changed": rebuild_state_changed,
    "rebuild_answer_fetched": rebuild_answer_fetched,
    "rebuild_completed": rebuild_completed,
    "hunt_text_requested": hunt_text_requested,
    "stack_saved": stack_saved,
    "stack_deployed": stack_deployed,
    "stack_env_revealed": stack_env_revealed,
    "stack_revisions_pruned": stack_revisions_pruned,
    "git_credential_added": git_credential_added,
}


def _on_audit_event(sender=None, instance=None, created=False, **_ignored):
    """Mirror one audit-log row into the store (the Business path)."""
    if not created:
        return
    try:
        action = str(instance.action or "")
        target = str(instance.target or "")
        actor = (str(instance.username or "")
                 or _username(instance.user) or "unknown")
        message = " ".join(part for part in (action, target) if part)
        _write(f"{message} by {actor}" if message else f"audit event by {actor}",
               {"event": "audit_event", "action": action,
                "target": target, "actor": actor})
    except Exception:  # noqa: BLE001 - the audited action must not fail here
        logger.exception("logs vigil source failed to mirror an audit event")


def connect() -> None:
    """Wire the Vigil source, once and one way (called from ready())."""
    from django.apps import apps as django_apps

    if django_apps.is_installed(AUDIT_APP):
        connect_audit()
    else:
        connect_bus()


def connect_bus() -> None:
    """Free-tier path: the handlers subscribe to the event bus directly."""
    for event, handler in HANDLERS.items():
        hooks.subscribe(event, handler)


def connect_audit() -> None:
    """Business path: every audit-log entry mirrors into the store."""
    from django.db.models.signals import post_save

    from apps_business.audits.models import AuditEvent
    post_save.connect(_on_audit_event, sender=AuditEvent,
                      dispatch_uid=SIGNAL_UID)


def disconnect_audit() -> None:
    """Undo ``connect_audit()`` (test helper for exercising one path)."""
    from django.db.models.signals import post_save

    from apps_business.audits.models import AuditEvent
    post_save.disconnect(sender=AuditEvent, dispatch_uid=SIGNAL_UID)
