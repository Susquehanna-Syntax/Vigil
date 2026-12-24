"""In-process event bus — the extension seam for Business code.

Vigil core (Free) is self-contained. Business code (the ``vigil-business``
package, commercial licence, runtime ``has_feature()`` gates) subscribes to
lifecycle events here, in its ``AppConfig.ready()``, instead of patching core
code.

Core emits; ``apps_business`` listens. Core never imports it, so an event
nobody has subscribed to is simply a no-op.

This is deliberately not Django's signal framework: a small, explicitly
documented set of event names is the contract Business code builds against,
and keeping it separate means the contract can't drift as core's internal
signals change.

Handlers are isolated — one raising is logged and swallowed so it can never
break the emitter or sibling handlers.
"""

from __future__ import annotations

import logging
from collections import defaultdict
from typing import Callable

logger = logging.getLogger("vigil.hooks")

# The published event surface. Subscribing to or emitting an unlisted event is
# allowed (so a newer edition can ride ahead of a core release) but warns, so
# typos surface during development.
KNOWN_EVENTS = frozenset({
    "host_approved",     # payload: host, approved_by
    "host_rejected",     # payload: host, rejected_by
    # An admin changed a host's signing key (#66). change is "renewal_requested",
    # "revoked" or "enrolment_allowed"; key_id is the key it was about, or "".
    "agent_key_changed",  # payload: host, user, change, key_id
    "insight_created",   # payload: insight
    # Emitted when Vigil *announces* an alert, not when one changes state.
    # An alert that re-fires inside the flap window is deliberately not
    # announced, and a still-breaching alert is not announced again, so
    # "sent" is once per episode (plus a lapsed acknowledgement). Naming
    # it after the firing edge asked operators to catch a moment that is
    # mostly suppressed.
    "alert_sent",        # payload: alert
    # The other half: an alert re-firing inside the flap window, which is
    # deliberately NOT announced. Nothing is sent, so nobody is paged, but
    # something is still happening to that host and an automation may want
    # to act on it. Expect this to repeat while a threshold sits where a
    # metric lives; ``alert.flap_count`` says how many times.
    "alert_refired",     # payload: alert
    "alert_resolved",    # payload: alert
    "task_completed",    # payload: task
    # A task reached a terminal state (completed, failed, rejected, skipped,
    # not applicable) from an agent's result. Business webhooks subscribe. Kept apart from
    # task_completed, which automations listen for and which is not emitted.
    "task_finished",     # payload: task, host
    # Managed stacks (M11). Business audit subscribes; Free has no listener.
    "client_report_changed",  # payload: report, user (None = on its day), change, month
    "stack_saved",          # payload: stack, user, revision
    "git_credential_added", # payload: credential, user
    "stack_env_revealed",   # payload: stack, user
    "stack_deleted",        # payload: stack, user (its row is already gone)
    "container_history_forgotten",  # payload: host, user, container (a name)
    "stack_deployed",       # payload: stack, user, task
    "stack_revisions_pruned",  # payload: stack, user, numbers
    # The managed edge proxy and its routes (dom.1). Audit subscribes.
    "edge_enabled",         # payload: host, stack, user, task
    "stack_domain_added",   # payload: stack, domain, user, task
    "stack_domain_removed",  # payload: stack, domain, user
    # DNS-01 credentials and route basic auth (dom.2). Audit subscribes; the
    # payloads name rows, never secrets — a revealed token is not audited by
    # value on purpose.
    "dns_credential_added",    # payload: credential, user
    "dns_credential_revealed",  # payload: credential, user
    "stack_domain_auth_added",  # payload: stack, domain, username, user, task
    "container_update_policy_saved",  # payload: policy, user, action
    # Backups of folders and Docker volumes. Audit subscribes.
    "volume_backup_policy_saved",    # payload: policy, user
    "volume_backup_policy_deleted",  # payload: policy, label, stack (or None), policy_id, user, kept_files
    "volume_backup_started",         # payload: policy, user, task
    "volume_backup_downloaded",      # payload: backup, user
    "volume_restore_started",        # payload: restore, user, task
    "backup_store_changed",          # payload: store (its name), user, change
    # Reprovisioning (docs/reprovisioning.md §4.5). Audit subscribes to these
    # rather than reprovision importing apps_business.audits — reprovision is
    # Free, audits is Business, and the bus is the seam for exactly that.
    "rebuild_requested",       # payload: job, actor, ip
    "rebuild_state_changed",   # payload: job, previous, reason
    "rebuild_answer_fetched",  # payload: job, ip, user_agent
    "rebuild_completed",       # payload: job, host
    # Instance settings changed from the UI (apps/instance). The payload
    # carries the NAMES that changed and who changed them, never the
    # values — some of them are credentials.
    "instance_settings_changed",  # payload: names, changed_by
    # A hunt_content step with return: text went out — the step carries
    # matched file contents back to the server. Business audit-logs it; on
    # Free the event simply has no subscriber.
    "hunt_text_requested",  # payload: run, actor, step_ids
    # An SSH device check fetched a configuration (S9 08): the text whose
    # digest matched, at the result's time. Business config backup keeps it;
    # on Free nothing listens and the text is dropped.
    "device_config_fetched",  # payload: check, time, output, sha256
    # Recovery-key escrow (esc.1b). The reveal event names who unsealed a
    # key and when — the plaintext itself never touches the bus.
    "recovery_key_revealed",   # payload: host, user, key_id, volume
    "recovery_keys_rotated",   # payload: host, user, task
    # Local admin passwords: who looked at one, who changed one, who set the
    # rules. Never a password.
    "local_admin_revealed",      # payload: host, user, account, state
    "local_admin_rotated",       # payload: host, user, task
    "local_admin_policy_saved",  # payload: policy, user, change
    "ssh_key_set_changed",       # payload: key_set, user, change
    "backup_job_changed",        # payload: job, user, change
    "baseline_changed",          # payload: baseline, user, change
    "local_account_changed",     # payload: host, user, task, account, action
    # A scheduled AI log review (logs.6) raised an alert.
    "log_review_finding",      # payload: alert, review
})

_subscribers: dict[str, list[Callable]] = defaultdict(list)


def subscribe(event: str, handler: Callable) -> None:
    """Register *handler* to be called on *event*. Idempotent per handler."""
    if event not in KNOWN_EVENTS:
        logger.warning("Subscribing to unknown hook event %r", event)
    if handler not in _subscribers[event]:
        _subscribers[event].append(handler)


def emit(event: str, **payload) -> None:
    """Invoke every subscriber of *event* with *payload*.

    Never raises: a failing handler is logged and the rest still run.
    """
    if event not in KNOWN_EVENTS:
        logger.warning("Emitting unknown hook event %r", event)
    for handler in list(_subscribers.get(event, ())):
        try:
            handler(**payload)
        except Exception:
            logger.exception("Hook handler %r for event %r failed", handler, event)


def subscribers(event: str) -> list[Callable]:
    """Return the handlers registered for *event* (copy)."""
    return list(_subscribers.get(event, ()))


def clear(event: str | None = None) -> None:
    """Drop subscribers — test helper, not for production use."""
    if event is None:
        _subscribers.clear()
    else:
        _subscribers.pop(event, None)
