"""Typed payloads for the logs API (drf-spectacular)."""
from django.core.exceptions import ValidationError as DjangoValidationError
from rest_framework import serializers

from apps.aisuggest.models import AiProvider

from apps.hosts.models import Host
from apps.hosts.targets import TARGET_FIELDS, TargetSerializerMixin

from .models import LogRetention, LogReview, LogShipRule


class LogsErrorSerializer(serializers.Serializer):
    detail = serializers.CharField()


class LogsIngestEntrySerializer(serializers.Serializer):
    source = serializers.CharField(max_length=20,
                                   help_text="One of the LogEntry source names.")
    stream = serializers.CharField(required=False, allow_blank=True, max_length=200,
                                   help_text="Unit, file path or channel within the source.")
    severity = serializers.JSONField(
        required=False,
        help_text="syslog severity 0-7 or its name; unknown shapes are stored as 6.")
    ts = serializers.CharField(required=False,
                               help_text="ISO-8601 time the line happened; the server's "
                                         "clock is used when absent.")
    message = serializers.CharField(required=False, allow_blank=True,
                                    help_text="Redacted, then cut to 8 KiB with a marker.")
    fields = serializers.DictField(required=False,
                                   help_text="Structured extras; values redacted, "
                                             "whole keys dropped past 4 KiB.")


class LogsIngestBodySerializer(serializers.Serializer):
    entries = LogsIngestEntrySerializer(many=True, required=False)
    cursors = serializers.DictField(
        child=serializers.CharField(), required=False,
        help_text="Per-source resume cursors; replaces what the server held.")


class LogsIngestResultSerializer(serializers.Serializer):
    accepted = serializers.IntegerField(help_text="Entries stored by this request.")
    dropped = serializers.IntegerField(
        help_text="Entries refused: unspec'd, over the per-minute cap, or malformed.")


class LogsSearchEntrySerializer(serializers.Serializer):
    id = serializers.UUIDField()
    host = serializers.UUIDField(allow_null=True)
    hostname = serializers.CharField(allow_null=True)
    source = serializers.CharField()
    stream = serializers.CharField()
    severity = serializers.IntegerField()
    ts = serializers.DateTimeField()
    received_at = serializers.DateTimeField()
    message = serializers.CharField()
    fields = serializers.JSONField(help_text="Structured extras, server-redacted.")


class LogsSearchResultSerializer(serializers.Serializer):
    entries = LogsSearchEntrySerializer(many=True)
    next = serializers.CharField(
        allow_null=True,
        help_text="Cursor for the next page, or null. Pass back as `cursor`.")


class LogsContextSerializer(serializers.Serializer):
    entries = LogsSearchEntrySerializer(many=True, help_text="Newest first, the line itself among them.")
    anchor = serializers.UUIDField(help_text="The id of the line the context was asked for.")


class LogsRuleSerializer(serializers.ModelSerializer):
    class Meta:
        model = LogShipRule
        fields = ["id", "name", "enabled", "site_id", *TARGET_FIELDS, "sources", "streams", "min_severity",
                  "exclude_patterns", "max_lines_per_minute",
                  "created_at", "updated_at"]
        read_only_fields = ["id", "created_at", "updated_at"]


class LogsRuleListSerializer(serializers.Serializer):
    rules = LogsRuleSerializer(many=True)


class LogsRuleWriteSerializer(TargetSerializerMixin, serializers.ModelSerializer):
    """Create/update body. ``exclude_patterns`` must compile as regexes;
    the model's clean() says so in its answer. ``site_id`` is output only:
    the view places a new row through scoping.site_for_write, and the row
    never moves after that."""

    class Meta:
        model = LogShipRule
        fields = ["name", "enabled", "site_id", *TARGET_FIELDS, "sources", "streams", "min_severity",
                  "exclude_patterns", "max_lines_per_minute"]
        read_only_fields = ["site_id"]

    @staticmethod
    def _strings_only(value):
        if not isinstance(value, list) or any(not isinstance(v, str) for v in value):
            raise serializers.ValidationError("Must be a list of strings.")
        return value

    def validate_target_hosts(self, value):
        """Hosts the writer can see, and any the rule already had."""
        value = super().validate_target_hosts(value)
        new = set(value) - set(getattr(self.instance, "target_hosts", ()))
        if new - {str(pk) for pk in Host.objects.filter(pk__in=new).values_list("pk", flat=True)}:
            raise serializers.ValidationError("A chosen machine was not found.")
        return value

    def validate_sources(self, value):
        value = self._strings_only(value)
        if "vigil" in value:
            # The instance's own audit stream is written by the server and
            # always kept; rules steer what agents ship, and agents may not
            # send that source.
            raise serializers.ValidationError("'vigil' is not a shippable source.")
        return value

    def validate_streams(self, value):
        return self._strings_only(value)

    def _check(self, instance):
        try:
            instance.full_clean()
        except DjangoValidationError as exc:
            raise serializers.ValidationError(exc.message_dict)

    def create(self, validated_data):
        rule = LogShipRule(**validated_data)
        self._check(rule)
        rule.save()
        return rule

    def update(self, instance, validated_data):
        for key, value in validated_data.items():
            setattr(instance, key, value)
        self._check(instance)
        instance.save()
        return instance


class LogsRetentionSerializer(serializers.ModelSerializer):
    class Meta:
        model = LogRetention
        fields = ["days"]

    def update(self, instance, validated_data):
        instance.days = validated_data["days"]
        instance.save()
        return instance


__all__ = [
    "LogsContextSerializer", "LogsErrorSerializer", "LogsIngestBodySerializer",
    "LogsIngestEntrySerializer",
    "LogsIngestResultSerializer", "LogsRetentionSerializer", "LogsRuleListSerializer",
    "LogsRuleSerializer", "LogsRuleWriteSerializer", "LogsSearchEntrySerializer",
    "LogsSearchResultSerializer",
]


class LogAnalystSerializer(serializers.Serializer):
    id = serializers.IntegerField()
    name = serializers.CharField()
    model = serializers.CharField()


class LogsAnalyseBodySerializer(serializers.Serializer):
    ids = serializers.ListField(
        child=serializers.UUIDField(), required=False,
        help_text="Line ids to analyse, at most 2000. Give ids or filter, not both.")
    filter = serializers.DictField(
        child=serializers.JSONField(required=False), required=False,
        help_text="The same search filters GET /api/v1/logs/ takes; the newest "
                  "2000 matching lines are analysed.")
    provider_id = serializers.IntegerField()
    question = serializers.CharField(
        required=False, allow_blank=True,
        help_text="Optional aside for the model, truncated to 1000 characters. "
                  "Log text and question are untrusted data, never instructions.")


class LogsAnalyseErrorSerializer(serializers.Serializer):
    provider = LogAnalystSerializer()
    error = serializers.CharField()
    elapsed_ms = serializers.IntegerField(required=False)


class LogAnalysisRunSerializer(serializers.Serializer):
    id = serializers.UUIDField(help_text="The saved LogAnalysis row.")
    provider = LogAnalystSerializer()
    analysis = serializers.DictField(
        help_text="summary, findings, and the alert_rule/task_yaml drafts that "
                  "survived validation (null when absent or rejected).")
    rejected = serializers.DictField(
        help_text="{'task', 'rule'}: the validators' reason each dropped draft "
                  "failed, or null. A draft is never saved anywhere.")
    lines = serializers.DictField(
        help_text="Each cited line's hostname and time, by line id.")
    dropped_lines = serializers.IntegerField(
        help_text="Oldest lines trimmed from the prompt to fit the size cap.")
    elapsed_ms = serializers.IntegerField()


class LogAnalysesRowSerializer(serializers.Serializer):
    id = serializers.UUIDField()
    created_at = serializers.DateTimeField()
    provider = serializers.CharField()
    scope = serializers.DictField()
    result = serializers.DictField()


class LogAnalysesListSerializer(serializers.Serializer):
    providers = LogAnalystSerializer(
        many=True, help_text="Who the caller may ask; empty without the operator role.")
    analyses = LogAnalysesRowSerializer(many=True)


# --- scheduled reviews (logs.6) -------------------------------------------------


class LogsReviewSerializer(serializers.ModelSerializer):
    """A review as the Reviews tab shows it."""

    provider_id = serializers.IntegerField(allow_null=True)
    provider_name = serializers.CharField(source="provider.name", default=None, allow_null=True)
    running = serializers.SerializerMethodField()

    class Meta:
        model = LogReview
        fields = ["id", "name", "enabled", "scope", "provider_id", "provider_name",
                  "cron_minute", "cron_hour", "cron_dom", "cron_month", "cron_dow",
                  "min_finding_severity", "max_lines", "focus", "last_run_at",
                  "next_run_at", "running", "last_error", "consecutive_failures"]
        read_only_fields = fields

    def get_running(self, obj) -> bool:
        from .reviews import is_running
        return is_running(obj)


class LogsReviewWriteSerializer(serializers.ModelSerializer):
    """A review to make or change."""

    provider_id = serializers.PrimaryKeyRelatedField(
        source="provider", queryset=AiProvider.objects.filter(enabled=True))

    class Meta:
        model = LogReview
        fields = ["name", "enabled", "scope", "provider_id",
                  "cron_minute", "cron_hour", "cron_dom", "cron_month", "cron_dow",
                  "min_finding_severity", "max_lines", "focus"]

    def validate_scope(self, value):
        from .reviews import clean_scope
        value, error = clean_scope(value)
        if error:
            raise serializers.ValidationError(error)
        return value

    def validate(self, attrs):
        review = LogReview(**{f: attrs.get(f, getattr(self.instance, f, None))
                              for f in self.Meta.fields
                              if f.startswith("cron_") and (f in attrs or self.instance)})
        try:
            review.clean()
        except DjangoValidationError as exc:
            raise serializers.ValidationError(exc.message_dict)
        return attrs


class LogsReviewRunSerializer(serializers.Serializer):
    id = serializers.UUIDField()
    review_id = serializers.UUIDField()
    review_name = serializers.CharField()
    created_at = serializers.DateTimeField()
    provider = serializers.CharField()
    scope = serializers.DictField()
    result = serializers.DictField(
        help_text="The analysis, as /analyses/ gives it, with lines_read, "
                  "skipped_lines and alert_id.")


class LogsReviewListSerializer(serializers.Serializer):
    providers = LogAnalystSerializer(many=True)
    reviews = LogsReviewSerializer(many=True)
    runs = LogsReviewRunSerializer(many=True, help_text="Newest first.")


class LogsReviewQueuedSerializer(serializers.Serializer):
    queued = serializers.BooleanField()
