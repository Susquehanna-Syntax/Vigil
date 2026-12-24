from rest_framework import serializers


class BaselineRuleSerializer(serializers.Serializer):
    id = serializers.UUIDField(required=False)
    kind = serializers.CharField()
    params = serializers.DictField()
    os = serializers.CharField(help_text="linux, windows, macos or any")


class BaselineWriteSerializer(serializers.Serializer):
    name = serializers.CharField(max_length=120)
    description = serializers.CharField(required=False, allow_blank=True)
    enabled = serializers.BooleanField(required=False)
    mode = serializers.CharField(required=False, help_text="audit or enforce")
    totp = serializers.CharField(required=False, help_text="A 2FA code, to save one that fixes drift")
    target_tags = serializers.ListField(child=serializers.CharField(), required=False)
    site_id = serializers.UUIDField(required=False, allow_null=True)
    cron_minute = serializers.CharField(required=False)
    cron_hour = serializers.CharField(required=False)
    cron_dow = serializers.CharField(required=False)
    rules = BaselineRuleSerializer(many=True, required=False)


class BaselineSerializer(serializers.Serializer):
    id = serializers.UUIDField()
    name = serializers.CharField()
    description = serializers.CharField(allow_blank=True)
    enabled = serializers.BooleanField()
    mode = serializers.CharField()
    target_tags = serializers.ListField(child=serializers.CharField())
    site_id = serializers.UUIDField(allow_null=True)
    cron_minute = serializers.CharField()
    cron_hour = serializers.CharField()
    cron_dow = serializers.CharField()
    rules = BaselineRuleSerializer(many=True)
    checked = serializers.IntegerField(help_text="Rule results that count, over all hosts")
    compliant = serializers.IntegerField()


class BaselineListSerializer(serializers.Serializer):
    results = BaselineSerializer(many=True)


class BaselineCellSerializer(serializers.Serializer):
    rule_id = serializers.UUIDField()
    state = serializers.CharField(help_text="compliant, drift, error or n/a")
    observed = serializers.DictField()


class BaselineHostSerializer(serializers.Serializer):
    host_id = serializers.UUIDField()
    hostname = serializers.CharField()
    needs_agent = serializers.BooleanField()
    can_fix = serializers.BooleanField(help_text="Its agent.yml sets allow_baseline_enforce")
    checked_at = serializers.DateTimeField(allow_null=True)
    results = BaselineCellSerializer(many=True)


class BaselineResultsSerializer(serializers.Serializer):
    hosts = BaselineHostSerializer(many=True)


class BaselineChangeSerializer(serializers.Serializer):
    host_id = serializers.UUIDField()
    hostname = serializers.CharField()
    kind = serializers.CharField()
    params = serializers.DictField()
    before = serializers.DictField()
    after = serializers.DictField()
    changed = serializers.BooleanField()
    error = serializers.CharField(allow_blank=True)
    created_at = serializers.DateTimeField()


class BaselineChangesSerializer(serializers.Serializer):
    results = BaselineChangeSerializer(many=True)


class BaselineRunSerializer(serializers.Serializer):
    dispatched = serializers.IntegerField()


class BaselineErrorSerializer(serializers.Serializer):
    detail = serializers.CharField()
