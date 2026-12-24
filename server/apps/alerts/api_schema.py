"""OpenAPI shapes of the alert endpoints (sprint M5).

Documentation only: the views build their responses by hand or through the
rendering ``AlertSerializer``, and these serializers describe what they return
so the schema has real types. Nothing validates or renders through them.
"""
from rest_framework import serializers


class AlertErrorSerializer(serializers.Serializer):
    error = serializers.CharField()


class AlertRuleRowSerializer(serializers.Serializer):
    """One row of the rule list / editor (``/alerts/rules/``)."""

    id = serializers.CharField()
    name = serializers.CharField()
    category = serializers.CharField()
    severity = serializers.CharField()
    metric = serializers.CharField()
    operator = serializers.CharField()
    threshold = serializers.FloatField()
    duration_seconds = serializers.IntegerField()
    enabled = serializers.BooleanField()
    is_default = serializers.BooleanField()
    target_tags = serializers.ListField(child=serializers.CharField())
    labels = serializers.DictField(child=serializers.CharField(), help_text="Only series carrying every one of these labels, e.g. {\"rule\": \"backup-fail\"} for a log watch rule.")
    target_site_id = serializers.UUIDField(allow_null=True)
    target_hosts = serializers.ListField(child=serializers.UUIDField())


class AlertRuleSerializer(AlertRuleRowSerializer):
    """A single rule, as the editor reads and writes it."""


class AlertRuleWriteSerializer(serializers.Serializer):
    """Create (all core fields required) / update (partial) a rule. The three
    target fields narrow what the rule applies to; all empty is every host."""

    name = serializers.CharField(required=False)
    category = serializers.CharField(required=False)
    metric = serializers.CharField(required=False)
    operator = serializers.CharField(required=False)
    threshold = serializers.FloatField(required=False)
    severity = serializers.CharField(required=False)
    duration_seconds = serializers.IntegerField(required=False)
    enabled = serializers.BooleanField(required=False)
    target_tags = serializers.ListField(child=serializers.CharField(), required=False)
    labels = serializers.DictField(child=serializers.CharField(), required=False, help_text="Only series carrying every one of these labels, e.g. {\"rule\": \"backup-fail\"} for a log watch rule.")
    target_site_id = serializers.UUIDField(required=False, allow_null=True)
    target_hosts = serializers.ListField(child=serializers.UUIDField(), required=False)


class AlertRuleOverrideSerializer(serializers.Serializer):
    """One row of ``/alerts/rules/<id>/overrides/``: a per-host or per-tag
    value layered on the rule. Exactly one of host/tag is set; a null field
    inherits the next level down, and ``enabled=False`` excludes the host."""

    id = serializers.CharField()
    rule = serializers.CharField()
    host = serializers.UUIDField(allow_null=True)
    hostname = serializers.CharField(allow_null=True)
    tag = serializers.CharField(allow_null=True)
    threshold = serializers.FloatField(allow_null=True)
    duration_seconds = serializers.IntegerField(allow_null=True)
    enabled = serializers.BooleanField(allow_null=True)


class AlertRuleOverrideWriteSerializer(serializers.Serializer):
    """Create an override: exactly one of host or tag, plus only the values
    to change there; omitted or null means inherit from the next level."""

    host = serializers.UUIDField(required=False, allow_null=True)
    tag = serializers.CharField(required=False)
    threshold = serializers.FloatField(required=False, allow_null=True)
    duration_seconds = serializers.IntegerField(required=False, allow_null=True)
    enabled = serializers.BooleanField(required=False, allow_null=True)


class AlertRuleBriefSerializer(serializers.Serializer):
    """The rule an alert fired for, nested in the alert. Null when Vigil
    raised the alert itself rather than a metric rule."""

    id = serializers.CharField()
    name = serializers.CharField()
    category = serializers.CharField()
    metric = serializers.CharField()
    operator = serializers.CharField()
    threshold = serializers.FloatField()
    severity = serializers.CharField()


class AlertResponseSerializer(serializers.Serializer):
    """An alert as the API returns it — the rendering serializer's fields."""

    id = serializers.CharField()
    host = serializers.CharField()
    host_hostname = serializers.CharField()
    rule = AlertRuleBriefSerializer(allow_null=True)
    state = serializers.CharField()
    severity = serializers.CharField()
    message = serializers.CharField()
    metric_value = serializers.FloatField(allow_null=True)
    fired_at = serializers.DateTimeField()
    acknowledged_at = serializers.DateTimeField(allow_null=True)
    acknowledged_until = serializers.DateTimeField(allow_null=True)
    resolved_at = serializers.DateTimeField(allow_null=True)
    fix_context = serializers.DictField()


class DeviceAlertResponseSerializer(serializers.Serializer):
    """One open device alert (S9 04b) as the alerts API returns it.

    ``host_id`` has no device-alert equivalent: a device alert belongs to a
    device, not a host, so ``device_id`` carries what ``host`` would elsewhere.
    """

    id = serializers.CharField()
    device_id = serializers.CharField()
    device_name = serializers.CharField()
    check_id = serializers.CharField(allow_null=True)
    state = serializers.CharField()
    severity = serializers.CharField()
    message = serializers.CharField()
    fired_at = serializers.DateTimeField()
    acknowledged_at = serializers.DateTimeField(allow_null=True)
    resolved_at = serializers.DateTimeField(allow_null=True)


class DeviceAlertAcknowledgeSerializer(serializers.Serializer):
    """A device alert after acknowledge — the state it cannot be in twice."""

    id = serializers.CharField()
    state = serializers.CharField()


class AlertBulkRequestSerializer(serializers.Serializer):
    ids = serializers.ListField(child=serializers.CharField())
    action = serializers.ChoiceField(choices=["acknowledge", "unacknowledge"])
    duration_seconds = serializers.IntegerField(
        required=False, help_text="Acknowledgement length; absent means forever.")


class AlertDurationRequestSerializer(serializers.Serializer):
    duration_seconds = serializers.IntegerField(
        required=False, help_text="Acknowledgement length; absent means forever.")


class AlertBulkResultSerializer(serializers.Serializer):
    updated = serializers.IntegerField()
    skipped = serializers.IntegerField()


class EscalationStepSerializer(serializers.Serializer):
    """One escalation step: the delay past ``fired_at`` and the channels that
    hear the alert once it has stayed FIRING that long."""

    after_minutes = serializers.IntegerField()
    channel_ids = serializers.ListField(child=serializers.CharField())


class EscalationPolicySerializer(serializers.Serializer):
    """An escalation policy as the API returns it (issue #95 phase 3). Exactly
    one of ``rule`` / ``device_kind`` is set."""

    id = serializers.CharField()
    name = serializers.CharField()
    enabled = serializers.BooleanField()
    rule = serializers.CharField(allow_null=True,
                                 help_text="Alert rule id for a host-alert policy; null on a device one.")
    device_kind = serializers.CharField(allow_blank=True,
                                        help_text="Device-check kind for a device policy; blank on a rule one.")
    steps = serializers.ListField(child=EscalationStepSerializer())
    created_at = serializers.DateTimeField()
    can_change = serializers.BooleanField(
        help_text="Whether the caller may change it; a policy for every site is an install admin's.")


class EscalationPolicyWriteSerializer(serializers.Serializer):
    """Create or update a policy. ``rule`` and ``device_kind``: exactly one."""

    name = serializers.CharField(required=False, help_text="Required on create.")
    enabled = serializers.BooleanField(required=False)
    rule = serializers.CharField(required=False, allow_null=True,
                                 help_text="Alert rule id; mutually exclusive with device_kind.")
    device_kind = serializers.CharField(required=False, allow_blank=True,
                                        help_text="Device-check kind; mutually exclusive with rule.")
    steps = serializers.ListField(child=serializers.DictField(), required=False,
                                  help_text="1-10 steps, after_minutes strictly increasing, channel ids known.")


class LogWatchRuleRowSerializer(serializers.Serializer):
    """One log watch rule (issue #100) as the API renders it: params already
    normalized to the full shape the agent validates."""

    id = serializers.CharField()
    name = serializers.CharField()
    kind = serializers.ChoiceField(choices=["eventlog", "logwatch"])
    target_tags = serializers.ListField(child=serializers.CharField())
    site_id = serializers.CharField(allow_null=True)
    enabled = serializers.BooleanField()
    params = serializers.DictField(child=serializers.JSONField())


class LogWatchRuleWriteSerializer(serializers.Serializer):
    """A create or full-field update for a log watch rule. ``site_id`` moves
    a rule between sites (null = global, install admins only) and is checked
    by scoping, not by the fields below."""

    name = serializers.CharField(max_length=60)
    kind = serializers.ChoiceField(choices=["eventlog", "logwatch"])
    target_tags = serializers.ListField(child=serializers.CharField(), required=False)
    site_id = serializers.CharField(required=False, allow_null=True)
    enabled = serializers.BooleanField(required=False)
    params = serializers.DictField(
        child=serializers.JSONField(),
        help_text="eventlog: log, levels (1-5, default [1,2]), event_ids, "
                  "provider, window_minutes (default 60). logwatch: unit, "
                  "pattern (Python regex, at most 200 characters), "
                  "window_minutes (1-1440, default 10).")


class LogWatchWatchersSerializer(serializers.Serializer):
    """Hosts that can run the requested rule kind and advertise its feature."""

    hosts = serializers.ListField(child=serializers.CharField())
    count = serializers.IntegerField()
