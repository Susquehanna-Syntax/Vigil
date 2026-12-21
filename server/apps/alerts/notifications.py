import logging
from datetime import timedelta

from . import channels
from .models import DeviceAlert, EscalationPolicy, NotificationChannel

logger = logging.getLogger(__name__)


def _build_payload(alert, event):
    """Build a notification payload dict for an alert event."""
    return {
        "event": event,
        "alert_id": str(alert.id),
        "host": alert.host.hostname,
        "host_id": str(alert.host_id),
        "severity": alert.severity,
        "message": alert.message,
        "metric_value": alert.metric_value,
        "rule": alert.rule.name if alert.rule else None,
        "fired_at": alert.fired_at.isoformat() if alert.fired_at else None,
        "resolved_at": alert.resolved_at.isoformat() if alert.resolved_at else None,
    }


def message_for(payload: dict, host=None) -> "channels.Message":
    """A channel Message from a webhook-style payload: every channel words the
    same facts, and the webhook still receives the payload unchanged."""
    from django.conf import settings

    event = payload.get("event") or "firing"
    severity = str(payload.get("severity") or "info")
    site = ""
    if host is not None:
        from vigil import scoping

        owner = scoping.scope_of(host)
        if owner is not None and not getattr(owner, "is_global", False):
            site = owner.name
    base = getattr(settings, "VIGIL_PUBLIC_URL", "") or ""
    link = ""
    if base and payload.get("host_id"):
        link = f"{base}/hosts/{payload['host_id']}/"
    verb = {"firing": "Alert", "resolved": "Resolved", "notification": "Notice",
            "test": "Test"}.get(event, event.title())
    return channels.Message(
        event=event, severity=severity,
        title=f"{verb}: {payload.get('host') or 'Vigil'}",
        text=str(payload.get("message") or ""),
        host=str(payload.get("host") or ""), site=site,
        value=payload.get("metric_value"), rule=str(payload.get("rule") or ""),
        link=link, payload=payload)


def deliver(channel, message) -> bool:
    """Send *message* through *channel* and record the outcome on the row.

    Never raises: one broken channel must not cost the others their message.
    A channel whose type is unknown or needs a feature this install does not
    have is skipped and says why.
    """
    from django.utils.timezone import now

    from vigil import licensing

    kind = channels.get(channel.kind)
    ok, status = False, ""
    if kind is None:
        status = f"unknown channel type {channel.kind!r}"
    elif kind.feature and not licensing.has_feature(kind.feature):
        status = f"{kind.label} needs a license that includes it"
    else:
        token = channels.allow_private.set(channel.allow_private_targets)
        try:
            kind.send(channels.plain_config(kind, channel.config), message)
            ok, status = True, "delivered"
        except channels.ChannelError as exc:
            status = str(exc)
        except Exception:  # noqa: BLE001 — a channel bug must not stop the rest
            logger.exception("channel %s (%s) failed", channel.pk, channel.kind)
            status = "failed unexpectedly; see the server log"
        finally:
            channels.allow_private.reset(token)
    if ok:
        logger.info("notification sent via %s (%s)", channel.name, channel.kind)
    else:
        logger.error("notification via %s (%s) failed: %s", channel.name, channel.kind, status)
    # Test sends count too: the admin pressing "Send test" wants the row to
    # show whether it works.
    type(channel).objects.filter(pk=channel.pk).update(
        last_ok=ok, last_status=status[:200], last_status_at=now())
    return ok


def _channels_for_host(rows, host):
    """The channels that may hear about *host* (S1 05b, decisions-06 item
    18): global channels, and channels of the host's own site. A Lab alert
    never reaches a West channel. Without a host only global channels hear."""
    from vigil import scoping

    rows = list(rows)
    if host is None:
        return [c for c in rows if scoping.site_id_of(c) is None]
    scoping.prime_site_ids([host])
    return [c for c in rows if scoping.within_site(c, host)]


def _routes_to(channel, alert, host) -> bool:
    """The per-channel routing filters (issue #95): severity, host tags and
    rule ids. Every default means "any", so a channel nobody routed behaves
    exactly as before. Resolved notices run the same filter as the firing
    one, so a channel that heard the firing hears its resolution. The
    severity rank is the automations engine's, not a second copy."""
    from apps.automations import engine

    if not engine.severity_ok(channel, alert):
        return False
    if channel.tags:
        # The host's tag strings are authoritative, as for maintenance windows.
        wanted = {str(t).strip().lower() for t in channel.tags}
        have = {str(t).strip().lower() for t in (getattr(host, "tags", None) or [])}
        if not wanted & have:
            return False
    if channel.rule_ids and alert.rule_id is not None:
        wanted = {str(r) for r in channel.rule_ids}
        if str(alert.rule_id) not in wanted:
            return False
    # A rule-less alert (a task's raise_alert, a device check) names no rule
    # to match, so the rule_ids filter never hides it.
    return True


def _notice_sent(alert, at=None):
    """Record that *alert*'s firing notice went out. That timestamp is where
    the re-notify interval counts from (issue #95 phase 2), so every path that
    sends one writes it: an alert whose notice was never sent has no interval
    running."""
    from django.utils.timezone import now

    alert.notified_at = at or now()
    alert.renotified = {}
    alert.save(update_fields=["notified_at", "renotified"])


def _targets_for(event):
    """Enabled channels that take *event* notices."""
    targets = NotificationChannel.objects.filter(enabled=True)
    if event == "firing":
        return targets.filter(on_firing=True)
    if event == "resolved":
        return targets.filter(on_resolved=True)
    return targets


def channels_for_host_alert(alert, event="firing") -> list:
    """Every channel that hears *alert*'s *event* notice: the site rule first,
    then the routing filters. Both dispatch paths and the re-send pick their
    channels through here, so a channel that heard an alert firing is exactly
    the channel that hears it again."""
    return [c for c in _channels_for_host(_targets_for(event), alert.host)
            if _routes_to(c, alert, alert.host)]


def channels_for_device_alert(alert, event="firing") -> list:
    """The device-alert pair of ``channels_for_host_alert``. A global device
    reaches global channels only; a site's device also reaches its own site's
    channels. site_id_of() is None for both "global" cases, so the comparison
    is exactly that rule. The routing filters are host-bound (tags, rule ids),
    so as in phase 1 they do not apply here."""
    from vigil import scoping

    device_site_id = alert.device.site_id
    return [c for c in _targets_for(event)
            if scoping.site_id_of(c) in (device_site_id, None)]


def _is_device(alert) -> bool:
    return isinstance(alert, DeviceAlert)


def escalation_policy_for(alert):
    """The enabled EscalationPolicy that governs *alert*, or None. A host alert
    matches on its rule; a device alert on its check's kind (the device-alert
    key the policy names). A rule-less host alert or a device alert with no
    check has nothing to match, exactly as it has nothing to re-notify on."""
    if _is_device(alert):
        kind = getattr(alert.device_check, "kind", None) if alert.device_check_id else None
        if not kind:
            return None
        return EscalationPolicy.objects.filter(enabled=True, device_kind=kind).first()
    if alert.rule_id is None:
        return None
    return EscalationPolicy.objects.filter(enabled=True, rule_id=alert.rule_id).first()


def _resolved_channels(alert):
    """The channels that hear *alert*'s resolved notice.

    Without a policy this is exactly the old rule (item 6's compatibility):
    every channel that resolves-notices to. With a policy it drops any channel
    the policy names in a step that this alert never reached — an escalation
    channel nobody paged must not be told a problem it never heard of is over.
    A channel that heard the alert firing, or was escalated to, is kept."""
    base = (channels_for_device_alert(alert, "resolved") if _is_device(alert)
            else channels_for_host_alert(alert, "resolved"))
    policy = escalation_policy_for(alert)
    if policy is None:
        return base
    fired = {str(c.pk) for c in (channels_for_device_alert(alert, "firing")
             if _is_device(alert) else channels_for_host_alert(alert, "firing"))}
    escalated = policy.escalated_channel_ids(getattr(alert, "escalation_step", 0) or 0)
    never = policy.all_channel_ids() - fired - escalated
    return [c for c in base if str(c.pk) not in never]


def send_escalation_step(alert, channel_ids) -> int:
    """Send the current escalation step of *alert* to *channel_ids* and return
    how many heard it (issue #95 phase 3).

    Straight through ``deliver`` on the step's own channel list — not the
    firing dispatch: an escalation channel is named by the policy, ignores the
    channel's ``on_firing`` switch, and is not the alert's first notice (so it
    leaves ``notified_at`` and the event bus alone). The routing filters still
    apply to a host alert; a device alert has no rule to filter on, as its
    firing dispatch also skips them."""
    if _is_device(alert):
        message = message_for(_device_payload(alert, "firing"))
    else:
        message = message_for(_build_payload(alert, "firing"), alert.host)
    from vigil import scoping

    rows = NotificationChannel.objects.filter(pk__in=channel_ids, enabled=True)
    # The site rule again: the rule or the channel can have moved since.
    if _is_device(alert):
        rows = [c for c in rows if scoping.site_id_of(c) in (alert.device.site_id, None)]
    else:
        rows = [c for c in _channels_for_host(rows, alert.host) if _routes_to(c, alert, alert.host)]
    sent = 0
    for channel in rows:
        deliver(channel, message)
        sent += 1
    return sent


def renotify_channels(alert, at) -> list:
    """The channels due for a re-send of *alert*'s firing notice (issue #95
    phase 2): the ones that would have heard it fire, that set an interval, and
    whose interval has passed since the last notice went out.

    An alert whose notice never went out (``notified_at`` is null: held back by
    a parent's outage or a maintenance window) has no interval running. The
    paths that owe that first notice still send it; re-notifying here would page
    over a notice nobody was ever sent.
    """
    if alert.notified_at is None:
        return []
    rows = (channels_for_device_alert(alert) if isinstance(alert, DeviceAlert)
            else channels_for_host_alert(alert))
    return [c for c in rows if c.renotify_minutes
            and at - _last_heard(alert, c) >= timedelta(minutes=c.renotify_minutes)]


def _last_heard(alert, channel):
    """When *channel* last heard *alert*: its own last re-send, or the firing
    notice when it has not re-sent since."""
    from datetime import datetime

    raw = (alert.renotified or {}).get(str(channel.pk))
    try:
        last = datetime.fromisoformat(raw) if raw else None
    except (TypeError, ValueError):
        last = None
    return max(alert.notified_at, last) if last else alert.notified_at


def renotify(alert, at) -> int:
    """Re-send a still-firing alert to the channels that asked to hear it again,
    and start the next interval from this notice. Returns how many heard it."""
    due = renotify_channels(alert, at)
    if not due:
        return 0
    device = isinstance(alert, DeviceAlert)
    payload = _device_payload(alert, "firing") if device else _build_payload(alert, "firing")
    message = message_for(payload, None if device else alert.host)
    heard = dict(alert.renotified or {})
    for channel in due:
        deliver(channel, message)
        heard[str(channel.pk)] = at.isoformat()
    alert.renotified = heard
    alert.save(update_fields=["renotified"])
    return len(due)


def dispatch_device_alert(alert, event="firing"):
    """Send a device alert (S9 04b) to the channels allowed to hear about it.

    The payload has exactly the keys ``_build_payload`` produces, so neither
    the webhook nor the email sender needs to know a device alert exists:
    ``host`` carries the device's name and ``host_id`` is None because there is
    no host. Channels are the same rule as ``_channels_for_host`` — global
    channels, plus channels of the device's own site; a global device (site_id
    None) reaches global channels only.

    Deliberately no ``hooks.emit`` here: every subscriber of "alert_sent" and
    "alert_resolved" reads ``alert.host``, which a device alert does not have.
    Automations and Jackil learn about device alerts in a later phase.
    """
    if event not in ("firing", "resolved"):
        return
    # Named targets, not channels: that is the channel-types module this file
    # sends through (M7).
    targets = (_resolved_channels(alert) if event == "resolved"
               else channels_for_device_alert(alert, event))
    if not targets:
        return

    # The same Message every channel type words a host alert from (M7):
    # host carries the device's name, and no link since there is no host page.
    message = message_for(_device_payload(alert, event))
    for channel in targets:
        deliver(channel, message)
    if event == "firing":
        _notice_sent(alert)


def _device_payload(alert, event):
    """A device alert in the shape every notification sender already reads."""
    return {
        "event": event,
        "alert_id": str(alert.id),
        "host": alert.device.name,
        "host_id": None,
        "device": alert.device.name,
        "device_id": str(alert.device_id),
        "severity": alert.severity,
        "message": alert.message,
        "metric_value": None,
        "rule": None,
        "fired_at": alert.fired_at.isoformat() if alert.fired_at else None,
        "resolved_at": alert.resolved_at.isoformat() if alert.resolved_at else None,
    }


def dispatch_alert_notification(alert, event="firing"):
    """Send notification to all enabled channels for an alert event.

    event: "firing" or "resolved"

    Returns False when the host is in maintenance and nothing was sent, True
    otherwise (whether or not any channel was set up to receive it).
    """
    # Imported here to avoid an import cycle: maintenance imports the models,
    # and this module is imported by tasks, which maintenance does not need.
    from .maintenance import in_maintenance

    if alert.host_id and in_maintenance(alert.host):
        return False

    targets = (_resolved_channels(alert) if event == "resolved"
               else channels_for_host_alert(alert, event))
    message = message_for(_build_payload(alert, event), alert.host)

    for channel in targets:
        deliver(channel, message)
    if event == "firing" and targets:
        _notice_sent(alert)

    # Every alert source funnels through here, so this is the one place the
    # event bus can be fed from. It had two subscribers and no emitter:
    # alert-triggered automations never ran and "alert.fired" never reached
    # the audit log. Handlers are isolated by hooks.emit, so a subscriber
    # raising cannot cost a notification that already went out.
    from vigil import hooks
    hooks.emit("alert_sent" if event == "firing" else "alert_resolved",
               alert=alert)
    return True


#: How many hosts are named in a grouped notice before "and N more".
GROUP_NAMES_SHOWN = 10


def _offline_message(alerts, event) -> "channels.Message":
    """One message for offline *alerts* of one site; for a single alert, the
    message it would have sent on its own."""
    parts = tuple(message_for(_build_payload(a, event), a.host) for a in alerts)
    if len(parts) == 1:
        return parts[0]
    names = sorted(a.host.hostname for a in alerts)
    shown = ", ".join(names[:GROUP_NAMES_SHOWN])
    if len(names) > GROUP_NAMES_SHOWN:
        shown += f" and {len(names) - GROUP_NAMES_SHOWN} more"
    where = f" in {parts[0].site}" if parts[0].site else ""
    what = "stopped checking in" if event == "firing" else "are checking in again"
    payload = _build_payload(alerts[0], event) | {
        "alert_id": None,
        "alert_ids": [str(a.id) for a in alerts],
        "host": f"{len(alerts)} hosts",
        "host_id": None,
        "hosts": names,
        "metric_value": None,
        "message": f"{len(alerts)} hosts{where} {what}: {shown}",
    }
    # The host is given for its site only: with no host_id there is no link.
    message = message_for(payload, alerts[0].host)
    message.parts = parts
    return message


def dispatch_offline_group(alerts, event="firing") -> list:
    """One notice for several offline alerts of hosts of one site.

    event "firing" says the hosts stopped checking in, "resolved" that they
    are checking in again. Hosts in maintenance are left out, as
    dispatch_alert_notification leaves them out. Returns the alerts the notice
    covered (empty when every host was in maintenance and nothing was sent).
    """
    from .maintenance import in_maintenance

    covered = [a for a in alerts if not (a.host_id and in_maintenance(a.host))]
    if not covered:
        return []
    # Each channel hears about the hosts it is routed to, and no others.
    heard = {}
    for alert in covered:
        targets = (_resolved_channels(alert) if event == "resolved"
                   else channels_for_host_alert(alert, event))
        for channel in targets:
            heard.setdefault(channel.pk, (channel, []))[1].append(alert)
    for channel, alerts_for_it in heard.values():
        deliver(channel, _offline_message(alerts_for_it, event))

    # Each alert still feeds the event bus, as one-by-one dispatch does, so
    # alert-triggered automations and the audit log see every host.
    from vigil import hooks
    for alert in covered:
        hooks.emit("alert_sent" if event == "firing" else "alert_resolved",
                   alert=alert)
    return covered
