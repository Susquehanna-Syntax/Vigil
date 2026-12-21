import uuid

from django.conf import settings
from django.core.exceptions import ValidationError
from django.db import models

from apps.hosts.models import DeviceCheck, Host
from vigil import scoping
from vigil.scoping import SiteScopedManager

#: Escalation steps (issue #95 phase 3): a policy has at most this many, each
#: no sooner than a minute and no later than a week after the alert fired.
MAX_STEPS = 10
MIN_AFTER_MINUTES = 1
MAX_AFTER_MINUTES = 10080  # a week


def _steps_of(policy_steps):
    """The ``{"after_minutes", "channel_ids"}`` list of a policy, one bad shape
    at a time: ``(steps, error)``. ``clean()`` and the write serializer share
    this so the two never drift apart."""
    if not isinstance(policy_steps, list):
        return None, "steps must be a list."
    if not 1 <= len(policy_steps) <= MAX_STEPS:
        return None, (f"steps must hold between 1 and {MAX_STEPS} entries.")
    out, previous = [], 0
    for index, raw in enumerate(policy_steps):
        if not isinstance(raw, dict):
            return None, f"step {index} must be an object."
        try:
            after = int(raw.get("after_minutes"))
        except (TypeError, ValueError, OverflowError):
            return None, f"step {index} needs an integer after_minutes."
        if after < MIN_AFTER_MINUTES or after > MAX_AFTER_MINUTES:
            return None, (f"step {index} after_minutes must be between "
                          f"{MIN_AFTER_MINUTES} and {MAX_AFTER_MINUTES}.")
        if after <= previous:
            return None, f"step {index} after_minutes must be greater than the previous step's."
        channel_ids = raw.get("channel_ids")
        if not isinstance(channel_ids, list) or not channel_ids:
            return None, f"step {index} needs a non-empty list of channel_ids."
        parsed = []
        for cid in channel_ids:
            try:
                parsed.append(uuid.UUID(str(cid)))
            except (TypeError, ValueError):
                return None, f"step {index} has a channel id that is not a UUID: {cid!r}."
        out.append({"after_minutes": after, "channel_ids": [str(c) for c in parsed]})
        previous = after
    return out, None


def validate_escalation_policy(rule, device_kind, steps):
    """Raise ``ValidationError`` unless *rule* / *device_kind* is exactly one of
    the two and *steps* is a well-formed, strictly-increasing plan whose
    channels all exist and share the policy's site (issue #95 phase 3).

    The site rule mirrors how a channel is chosen for an alert
    (notifications._channels_for_host): global channels reach every site, a
    site's channel only its own. A policy for every site may only name global
    channels; one on a site's rule may name that site's too."""
    if bool(rule) == bool(device_kind):
        raise ValidationError({"rule": [
            "Set exactly one of rule or device_kind: an escalation policy is "
            "attached to one alert rule or one device-alert kind."]})
    if device_kind and device_kind not in DeviceCheck.Kind.values:
        raise ValidationError({"device_kind": [f"unknown device check {device_kind!r}."]})
    clean, error = _steps_of(steps)
    if error:
        raise ValidationError({"steps": [error]})

    wanted = {cid for step in clean for cid in step["channel_ids"]}
    found = {str(c.pk): c for c in NotificationChannel.objects.filter(pk__in=wanted)}
    missing = wanted - set(found)
    if missing:
        raise ValidationError({"steps": [
            "unknown channel id(s): " + ", ".join(sorted(missing))]})
    # The policy belongs to its rule's site, or to every site.
    policy_site = rule.target_site_id if rule else None
    for channel in found.values():
        if scoping.site_id_of(channel) not in (policy_site, None):
            raise ValidationError({"steps": [
                f"The channel {channel.name} belongs to a site this policy does not cover."]})
    return clean


class AlertRule(models.Model):
    """Defines a condition that triggers an alert."""

    class Severity(models.TextChoices):
        INFO = "info", "Info"
        WARNING = "warning", "Warning"
        CRITICAL = "critical", "Critical"

    id = models.UUIDField(primary_key=True, default=uuid.uuid4, editable=False)
    name = models.CharField(max_length=255)
    category = models.CharField(max_length=50)  # disk, memory, cpu, docker, etc.
    metric = models.CharField(max_length=100)
    operator = models.CharField(max_length=10)  # gt, lt, gte, lte, eq
    threshold = models.FloatField()
    severity = models.CharField(max_length=10, choices=Severity.choices)
    #: Restrict the evaluated series to those carrying every one of these
    #: label key/values (issue #100: one `eventlog/count` series per rule,
    #: labelled `{"rule": name}`). Empty means no filter.
    labels = models.JSONField(default=dict, blank=True)
    duration_seconds = models.IntegerField(default=0)  # sustained for N seconds
    enabled = models.BooleanField(default=True)
    is_default = models.BooleanField(default=True)  # shipped with Vigil vs user-created

    # Scope (issue #96): which hosts a rule applies to. All three empty is
    # every host — exactly the behaviour before scope existed — so the shipped
    # default rules and their tests are unaffected. When set, a host is in
    # scope when it is in ``target_hosts`` (or that is empty), carries at
    # least one of ``target_tags`` (or that is empty), and lives in
    # ``target_site_id`` (or that is null).
    target_tags = models.JSONField(default=list, blank=True)
    #: Null = not narrowed by site. Compared with ``scoping.site_id_of``.
    target_site_id = models.UUIDField(null=True, blank=True, db_index=True)
    target_hosts = models.ManyToManyField(Host, blank=True,
                                          related_name="scoped_alert_rules")

    def __str__(self):
        return f"{self.name} ({self.severity})"


class NotificationChannel(models.Model):
    """A destination for alert notifications.

    ``kind`` names a type in apps.alerts.channels, which says what ``config``
    holds; secret settings are stored encrypted (``enc:`` prefix) and never
    returned by the API.
    """

    class Kind(models.TextChoices):
        """The built-in kinds, for code and tests. The registry in
        apps.alerts.channels is the full list: kind is not a choices field, so
        a new channel type needs no migration."""

        WEBHOOK = "webhook", "Webhook"
        EMAIL = "email", "Email"

    id = models.UUIDField(primary_key=True, default=uuid.uuid4, editable=False)
    name = models.CharField(max_length=255)
    kind = models.CharField(max_length=32)
    config = models.JSONField(default=dict)
    on_firing = models.BooleanField(default=True)
    on_resolved = models.BooleanField(default=True)
    enabled = models.BooleanField(default=True)
    created_at = models.DateTimeField(auto_now_add=True)
    #: Per-channel routing filters (issue #95), applied by
    #: notifications._routes_to. Every default means "any": a channel nobody
    #: edited hears exactly what it heard before.
    min_severity = models.CharField(max_length=10, blank=True, default="",
                                    choices=AlertRule.Severity.choices)
    #: Fire only when the host carries at least one of these tags. Empty = any
    #: host. Strings stay authoritative, like Host.tags and MaintenanceWindow.tags.
    tags = models.JSONField(default=list, blank=True)
    #: Rule UUID strings this channel cares about. Empty = any rule. A rule-less
    #: alert (a task's raise_alert, a device check) always passes.
    rule_ids = models.JSONField(default=list, blank=True)
    #: Re-send a still-FIRING, unacknowledged alert to this channel after this
    #: many minutes with nothing new about it (issue #95 phase 2). Null = off:
    #: the alert is announced once, as it was before.
    renotify_minutes = models.PositiveIntegerField(null=True, blank=True)
    #: May this channel reach private (LAN) addresses? Set when an admin of
    #: the whole install saves its address, cleared when anyone else does.
    allow_private_targets = models.BooleanField(default=False)
    #: The last delivery, test sends included: None until the first.
    last_ok = models.BooleanField(null=True, blank=True)
    last_status = models.CharField(max_length=200, blank=True, default="")
    last_status_at = models.DateTimeField(null=True, blank=True)

    def __str__(self):
        return f"{self.name} ({self.kind})"


class AlertRuleOverride(models.Model):
    """A per-host or per-tag value set for one AlertRule (issue #96, phase 2).

    A DB server at 98% memory is normal while the fleet default is 90%: the
    rule keeps its default and one row says what applies where. Precedence is
    host, then tag, then the rule; a null field inherits the next level down,
    and ``enabled=False`` takes that host out of the rule entirely. Resolved
    per pass by ``tasks.effective_rule`` — changing a row pages nothing itself.
    """

    id = models.UUIDField(primary_key=True, default=uuid.uuid4, editable=False)
    rule = models.ForeignKey(AlertRule, on_delete=models.CASCADE,
                             related_name="overrides")
    #: Set for a host override; null for a tag override.
    host = models.ForeignKey(Host, on_delete=models.CASCADE, null=True,
                             blank=True, related_name="alert_rule_overrides")
    #: Set for a tag override; empty for a host override. Matched against
    #: ``hosts.Host.tags`` case-insensitively, like the rule's own target_tags.
    tag = models.CharField(max_length=120, blank=True)
    threshold = models.FloatField(null=True, blank=True)
    duration_seconds = models.IntegerField(null=True, blank=True)
    #: Null = inherit; False = this host (or these hosts) never fire this rule.
    enabled = models.BooleanField(null=True, blank=True)

    class Meta:
        constraints = [
            models.CheckConstraint(
                check=(models.Q(host__isnull=False) & models.Q(tag=""))
                      | (models.Q(host__isnull=True) & ~models.Q(tag="")),
                name="alertruleoverride_exactly_one_target"),
            # Partial so the empty partner of each row kind cannot collide:
            # host rows all carry tag="" and tag rows all carry host NULL.
            models.UniqueConstraint(fields=["rule", "host"],
                                    condition=models.Q(host__isnull=False),
                                    name="unique_rule_host_override"),
            models.UniqueConstraint(fields=["rule", "tag"],
                                    condition=~models.Q(tag=""),
                                    name="unique_rule_tag_override"),
        ]

    def __str__(self):
        where = self.host_id or f"tag:{self.tag}"
        return f"{self.rule_id} override for {where}"


class Alert(models.Model):
    """An instance of a fired alert."""

    objects = SiteScopedManager(path="host__", app="alerts")

    class State(models.TextChoices):
        FIRING = "firing", "Firing"
        ACKNOWLEDGED = "acknowledged", "Acknowledged"
        RESOLVED = "resolved", "Resolved"

    id = models.UUIDField(primary_key=True, default=uuid.uuid4, editable=False)
    host = models.ForeignKey(Host, on_delete=models.CASCADE, related_name="alerts")
    rule = models.ForeignKey(AlertRule, on_delete=models.SET_NULL, null=True, related_name="alerts")
    state = models.CharField(max_length=20, choices=State.choices, default=State.FIRING)
    severity = models.CharField(max_length=10, choices=AlertRule.Severity.choices)
    message = models.TextField()
    metric_value = models.FloatField(null=True)
    fired_at = models.DateTimeField(auto_now_add=True)
    acknowledged_at = models.DateTimeField(null=True, blank=True)
    # Timed acknowledgement: when set, the ack lapses at this instant and the
    # alert flips back to FIRING (and re-notifies). Null = acknowledged for
    # good — stays quiet until it resolves or is manually un-acknowledged.
    acknowledged_until = models.DateTimeField(null=True, blank=True)
    resolved_at = models.DateTimeField(null=True, blank=True)
    fix_context = models.JSONField(blank=True, default=dict)

    #: Set by a `raise_alert` task action: the author's name for "this problem
    #: on this host", so a repeat run deduplicates against it and a
    #: `resolve_alert` step finds the alert again. Empty for every alert the
    #: metric evaluator opens.
    source_key = models.CharField(max_length=80, blank=True, default="", db_index=True)

    #: How many times this alert has re-fired inside the flap window without
    #: paging again. Zero is the ordinary case; a high number is the signal
    #: that a threshold is set where a metric lives.
    flap_count = models.PositiveIntegerField(default=0)

    #: When the firing notice went out to the channels. Null when nothing was
    #: sent (the host was in maintenance, or the alert predates this field).
    notified_at = models.DateTimeField(null=True, blank=True)
    #: Channel id -> ISO time of that channel's last re-send (issue #95 phase
    #: 2). Each channel keeps its own clock, so a channel re-sending every 10
    #: minutes never restarts the interval of one re-sending every hour.
    #: Cleared whenever a fresh firing notice goes out.
    renotified = models.JSONField(default=dict, blank=True)

    #: The alert resolved somewhere that must not send (an agent's check-in) and
    #: its resolved notice is still owed; the stale-host job sends it.
    resolve_pending = models.BooleanField(default=False, db_index=True)

    #: How many escalation steps of the alert rule's policy have been sent
    #: (issue #95 phase 3). 0 = none yet. The task sends step ``escalation_step``
    #: once its delay past ``fired_at`` has passed, then increments it, so each
    #: step runs exactly once and an acknowledgement (state leaves FIRING) stops
    #: the walk.
    escalation_step = models.PositiveSmallIntegerField(default=0)

    class Meta:
        ordering = ["-fired_at"]

    def __str__(self):
        return f"[{self.severity}] {self.host.hostname}: {self.message}"


class MaintenanceWindow(models.Model):
    """A time when some hosts are expected to be down or noisy: no metric
    alerts fire for them and no notifications go out (apps/alerts/maintenance.py)."""

    class Kind(models.TextChoices):
        ONCE = "once", "One-off"
        WEEKLY = "weekly", "Weekly"

    id = models.UUIDField(primary_key=True, default=uuid.uuid4, editable=False)
    name = models.CharField(max_length=200)
    #: Null = global (every site's hosts, unless hosts or tags narrow it).
    site_id = models.UUIDField(null=True, blank=True, db_index=True)
    kind = models.CharField(max_length=10, choices=Kind.choices, default=Kind.ONCE)
    # one-off
    starts_at = models.DateTimeField(null=True, blank=True)
    ends_at = models.DateTimeField(null=True, blank=True)
    # weekly: Monday = 0 ... Sunday = 6, as datetime.weekday()
    weekdays = models.JSONField(default=list, blank=True)
    start_time = models.TimeField(null=True, blank=True)
    duration_minutes = models.PositiveIntegerField(default=60)
    timezone = models.CharField(max_length=64, default="UTC")
    #: Empty hosts and tags = every host in the window's site.
    hosts = models.ManyToManyField(Host, blank=True, related_name="maintenance_windows")
    tags = models.JSONField(default=list, blank=True)
    enabled = models.BooleanField(default=True)
    created_at = models.DateTimeField(auto_now_add=True)

    def __str__(self):
        return self.name


class LogWatchRule(models.Model):
    """A server-pushed log counting rule (issue #100), delivered in the
    check-in response to hosts that advertise the ``event_watch`` feature.
    The agent counts matching events and reports each rule as an
    ``eventlog/count`` metric point labelled ``{"rule": name}``, which an
    AlertRule with a matching ``labels`` filter alerts on.

    The agent re-validates what it is handed (see
    agent/vigil_agent/collector/eventlog.py); the serializer here normalizes
    params into exactly the shape that validator accepts."""

    class Kind(models.TextChoices):
        EVENTLOG = "eventlog", "Windows Event Log"
        # Phase 2 (issue #100): journald and syslog counts on Linux/FreeBSD.
        LOGWATCH = "logwatch", "Journal / syslog"

    id = models.UUIDField(primary_key=True, default=uuid.uuid4, editable=False)
    #: Matches the agent's `_NAME_RE`: letters, digits, dot, underscore, dash.
    name = models.CharField(max_length=60)
    kind = models.CharField(max_length=20, choices=Kind.choices,
                            default=Kind.EVENTLOG)
    #: Whole host-tag values the rule targets; empty = every host in reach.
    target_tags = models.JSONField(default=list, blank=True)
    #: Null = global (every site's hosts). Same column style as
    #: MaintenanceWindow: not a SiteScopedManager model, read through
    #: scoping.filter_by_site_field and written through site_for_write.
    site_id = models.UUIDField(null=True, blank=True, db_index=True)
    enabled = models.BooleanField(default=True)
    #: eventlog: {log, levels, event_ids, provider, window_minutes} as
    #: normalized by LogWatchRuleSerializer. Other kinds: theirs.
    params = models.JSONField(default=dict, blank=True)
    created_at = models.DateTimeField(auto_now_add=True)

    def __str__(self):
        return self.name


class DeviceAlert(models.Model):
    """A device check failed twice in a row (S9). Separate from Alert, which is host-bound."""

    # The manager's own scope narrowing does the site work: the same `field=`
    # form DeviceCheck uses, following the device's own site_id column.
    objects = SiteScopedManager(field="device__site_id", app="alerts")

    id = models.UUIDField(primary_key=True, default=uuid.uuid4, editable=False)
    device = models.ForeignKey("hosts.UnmanagedDevice", on_delete=models.CASCADE,
                               related_name="alerts")
    device_check = models.ForeignKey("hosts.DeviceCheck", on_delete=models.SET_NULL,
                                     null=True, related_name="alerts")
    state = models.CharField(max_length=20, choices=Alert.State.choices,
                             default=Alert.State.FIRING)
    #: The same three states as a host alert: the API and the page speak one vocabulary.
    State = Alert.State
    severity = models.CharField(max_length=10, default="critical")
    message = models.TextField()
    fired_at = models.DateTimeField(auto_now_add=True)
    acknowledged_at = models.DateTimeField(null=True, blank=True)
    acknowledged_by = models.ForeignKey(settings.AUTH_USER_MODEL, on_delete=models.SET_NULL,
                                        null=True, blank=True, related_name="+")
    resolved_at = models.DateTimeField(null=True, blank=True)
    #: When the firing notice went out, as on Alert: the re-notify interval
    #: (issue #95 phase 2) counts from it. Null when nothing was sent.
    notified_at = models.DateTimeField(null=True, blank=True)
    #: Channel id -> ISO time of that channel's last re-send (see Alert).
    renotified = models.JSONField(default=dict, blank=True)

    #: How many escalation steps of this device kind's policy have been sent
    #: (issue #95 phase 3). Same meaning as ``Alert.escalation_step``; device
    #: alerts escalate through their own device-kind policy.
    escalation_step = models.PositiveSmallIntegerField(default=0)

    class Meta:
        ordering = ["-fired_at"]
        indexes = [
            models.Index(fields=["device", "state"], name="devicealert_device_state"),
            models.Index(fields=["state", "resolved_at"], name="devicealert_state_resolved"),
        ]

    def __str__(self):
        return f"[{self.severity}] {self.device_id}: {self.message}"


class EscalationPolicy(models.Model):
    """An ordered set of escalation steps attached to one alert rule, or to one
    device-alert kind (issue #95 phase 3).

    An alert still FIRING after a step's delay moves to that step's channels;
    each step runs once. Exactly one of ``rule`` or ``device_kind`` is set:
    ``rule`` for a host alert rule, ``device_kind`` (a DeviceCheck kind such as
    ``icmp`` or ``http``) for every DeviceAlert of that kind.

    ``steps`` is a JSON list of ``{"after_minutes": int, "channel_ids": [uuid]}``
    ordered by ``after_minutes`` (strictly increasing, 1-10080). Validation
    lives in :func:`validate_escalation_policy`, run by ``clean()``.
    """

    id = models.UUIDField(primary_key=True, default=uuid.uuid4, editable=False)
    name = models.CharField(max_length=200)
    enabled = models.BooleanField(default=True)
    #: Set for a host-alert policy; null for a device-kind one.
    rule = models.ForeignKey(AlertRule, on_delete=models.CASCADE, null=True, blank=True,
                             related_name="escalation_policies")
    #: A DeviceCheck kind ("icmp", "tcp", "http", "dns"); blank for a rule policy.
    device_kind = models.CharField(max_length=60, blank=True, default="")
    steps = models.JSONField(default=list, blank=True)
    created_at = models.DateTimeField(auto_now_add=True)

    class Meta:
        ordering = ["name"]
        constraints = [
            models.UniqueConstraint(fields=["rule"], name="one_escalation_per_rule"),
            models.UniqueConstraint(fields=["device_kind"], condition=~models.Q(device_kind=""),
                                    name="one_escalation_per_device_kind"),
        ]

    def __str__(self):
        return self.name

    @property
    def target_site_id(self):
        """The site of the policy's rule; None covers every site."""
        return self.rule.target_site_id if self.rule_id else None

    def escalated_channel_ids(self, step_count):
        """The union of channel_ids across the first *step_count* steps: the
        channels an alert following this policy has been escalated to so far."""
        ids = set()
        for step in (self.steps or [])[:step_count]:
            ids.update(str(c) for c in step.get("channel_ids", []))
        return ids

    def all_channel_ids(self):
        """Every channel id named anywhere in the policy, reached or not."""
        ids = set()
        for step in (self.steps or []):
            ids.update(str(c) for c in step.get("channel_ids", []))
        return ids

    def clean(self):
        # Store the validated list back, not the raw input: the beat and the
        # resolved-notice matching both expect integer delays and canonical
        # UUID strings, and callers save this instance right after full_clean.
        self.steps = validate_escalation_policy(self.rule, self.device_kind, self.steps)
        same = (EscalationPolicy.objects.filter(rule=self.rule) if self.rule_id
                else EscalationPolicy.objects.filter(device_kind=self.device_kind))
        if other := same.exclude(pk=self.pk).first():
            raise ValidationError({"rule" if self.rule_id else "device_kind": [
                f"{other.name} already escalates these alerts. Edit that policy."]})
