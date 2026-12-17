"""OpenAPI shapes of the notification channels API (sprint M5/M7).

Documentation only, like every app's api_schema.py: the views build their
responses by hand and these describe them.
"""
from rest_framework import serializers


class AlertChannelFieldSerializer(serializers.Serializer):
    name = serializers.CharField()
    label = serializers.CharField()
    kind = serializers.ChoiceField(choices=["text", "url", "secret", "secret_url", "list", "choice"])
    required = serializers.BooleanField()
    help = serializers.CharField(allow_blank=True)
    choices = serializers.ListField(child=serializers.CharField())
    default = serializers.CharField(allow_blank=True)


class AlertChannelTypeSerializer(serializers.Serializer):
    kind = serializers.CharField()
    label = serializers.CharField()
    fields = AlertChannelFieldSerializer(many=True)
    feature = serializers.CharField(allow_blank=True, help_text="A license feature it needs, if any.")
    available = serializers.BooleanField()


class AlertChannelSerializer(serializers.Serializer):
    id = serializers.UUIDField()
    name = serializers.CharField()
    kind = serializers.CharField()
    kind_label = serializers.CharField()
    config = serializers.DictField(help_text="The type's settings, secrets left out.")
    secrets_set = serializers.ListField(child=serializers.CharField(),
                                        help_text="Secret settings that hold a value.")
    on_firing = serializers.BooleanField()
    on_resolved = serializers.BooleanField()
    enabled = serializers.BooleanField()
    min_severity = serializers.CharField(allow_blank=True,
                                         help_text="Alerts below this severity are skipped; blank is any.")
    tags = serializers.ListField(child=serializers.CharField(),
                                 help_text="The channel hears hosts carrying at least one of these tags; empty is any host.")
    rule_ids = serializers.ListField(child=serializers.CharField(),
                                     help_text="Rule UUID strings this channel hears; empty is every rule, and rule-less alerts always pass.")
    renotify_minutes = serializers.IntegerField(allow_null=True,
                                                help_text="Re-send a still-firing, unacknowledged alert after this many minutes; null is off.")
    site_id = serializers.UUIDField(allow_null=True)
    last_ok = serializers.BooleanField(allow_null=True)
    last_status = serializers.CharField(allow_blank=True)
    last_status_at = serializers.DateTimeField(allow_null=True)
    created_at = serializers.DateTimeField()


class AlertChannelWriteSerializer(serializers.Serializer):
    name = serializers.CharField(required=False)
    kind = serializers.CharField(required=False, help_text="Required on create; cannot change.")
    config = serializers.DictField(required=False,
                                   help_text="A blank secret keeps the stored one.")
    site_id = serializers.UUIDField(required=False, allow_null=True)
    on_firing = serializers.BooleanField(required=False)
    on_resolved = serializers.BooleanField(required=False)
    enabled = serializers.BooleanField(required=False)
    min_severity = serializers.CharField(required=False, allow_blank=True,
                                         help_text="info, warning or critical; blank is any.")
    tags = serializers.ListField(child=serializers.CharField(), required=False)
    rule_ids = serializers.ListField(child=serializers.CharField(), required=False)
    renotify_minutes = serializers.IntegerField(required=False, allow_null=True,
                                                help_text="Whole minutes between re-sends of a still-firing alert; null or blank is off.")


class AlertChannelTestSerializer(serializers.Serializer):
    ok = serializers.BooleanField()
    detail = serializers.CharField(allow_blank=True)
    channel = AlertChannelSerializer()


class MaintenanceWindowSerializer(serializers.Serializer):
    id = serializers.UUIDField()
    name = serializers.CharField()
    site_id = serializers.UUIDField(allow_null=True)
    kind = serializers.ChoiceField(choices=["once", "weekly"])
    starts_at = serializers.DateTimeField(allow_null=True)
    ends_at = serializers.DateTimeField(allow_null=True)
    weekdays = serializers.ListField(child=serializers.IntegerField(),
                                     help_text="Monday is 0, Sunday is 6.")
    start_time = serializers.CharField(allow_null=True, help_text="HH:MM local to timezone.")
    duration_minutes = serializers.IntegerField()
    timezone = serializers.CharField()
    host_ids = serializers.ListField(child=serializers.UUIDField(),
                                     help_text="Empty with no tags means every host in the site.")
    tags = serializers.ListField(child=serializers.CharField())
    enabled = serializers.BooleanField()
    active = serializers.BooleanField(help_text="Whether the window covers time right now.")


class MaintenanceWindowWriteSerializer(serializers.Serializer):
    name = serializers.CharField(required=False, help_text="Required on create.")
    kind = serializers.CharField(required=False, help_text="Required on create: once or weekly.")
    site_id = serializers.UUIDField(required=False, allow_null=True)
    starts_at = serializers.DateTimeField(required=False)
    ends_at = serializers.DateTimeField(required=False)
    weekdays = serializers.ListField(child=serializers.IntegerField(), required=False)
    start_time = serializers.CharField(required=False, help_text="HH:MM local to timezone.")
    duration_minutes = serializers.IntegerField(required=False)
    timezone = serializers.CharField(required=False)
    host_ids = serializers.ListField(child=serializers.UUIDField(), required=False)
    tags = serializers.ListField(child=serializers.CharField(), required=False)
    enabled = serializers.BooleanField(required=False)
