from rest_framework import serializers

from apps.hosts.targets import TARGET_FIELDS, TargetSerializerMixin

from .models import Baseline


class BaselineTargetSerializer(TargetSerializerMixin, serializers.ModelSerializer):
    """Which machines a baseline covers."""

    class Meta:
        model = Baseline
        fields = TARGET_FIELDS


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
    totp = serializers.CharField(
        required=False, help_text="A 2FA code, to save one that fixes drift or runs a high-risk playbook")
    target = serializers.ChoiceField(choices=Baseline.Target.choices, required=False)
    target_site = serializers.UUIDField(required=False, allow_null=True)
    target_tags = serializers.ListField(child=serializers.CharField(), required=False)
    target_hosts = serializers.ListField(child=serializers.UUIDField(), required=False)
    playbook = serializers.UUIDField(required=False, allow_null=True, help_text="Run once on each host it covers")
    max_tries = serializers.IntegerField(required=False, help_text="1, 3 or 5 runs on a host that keeps drifting")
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
    target = serializers.CharField(help_text="all, site, tags or hosts")
    target_site = serializers.UUIDField(allow_null=True)
    target_tags = serializers.ListField(child=serializers.CharField())
    target_hosts = serializers.ListField(child=serializers.CharField())
    playbook = serializers.UUIDField(allow_null=True)
    playbook_name = serializers.CharField(allow_blank=True)
    max_tries = serializers.IntegerField()
    site_id = serializers.UUIDField(allow_null=True)
    cron_minute = serializers.CharField()
    cron_hour = serializers.CharField()
    cron_dow = serializers.CharField()
    rules = BaselineRuleSerializer(many=True)
    hosts = serializers.IntegerField(help_text="Machines it covers")
    good = serializers.IntegerField(help_text="Those that are as they should be")
    waiting = serializers.IntegerField(help_text="Those it still has to run on or check")


class BaselineListSerializer(serializers.Serializer):
    results = BaselineSerializer(many=True)


class BaselineRuleStandingSerializer(BaselineRuleSerializer):
    baseline = serializers.UUIDField()
    baseline_name = serializers.CharField()
    enabled = serializers.BooleanField()
    hosts = serializers.IntegerField(help_text="Machines it covers")
    passed = serializers.IntegerField()
    failed = serializers.IntegerField()
    state = serializers.CharField(required=False, allow_null=True,
                                  help_text="Only with `host`: compliant, drift, error, n/a, or null before the first check")
    observed = serializers.DictField(required=False, help_text="Only with `host`: what was found there")


class BaselineRuleStandingsSerializer(serializers.Serializer):
    results = BaselineRuleStandingSerializer(many=True)


class BaselineCellSerializer(serializers.Serializer):
    rule_id = serializers.UUIDField()
    state = serializers.CharField(help_text="compliant, drift, error or n/a")
    observed = serializers.DictField()


class BaselineHostSerializer(serializers.Serializer):
    host_id = serializers.UUIDField()
    hostname = serializers.CharField()
    state = serializers.CharField(help_text="good, running, waiting, drift, failed, stuck or unknown")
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


class BaselineFixSerializer(serializers.Serializer):
    hosts = serializers.ListField(child=serializers.UUIDField(), allow_empty=False, max_length=5000)
    totp = serializers.CharField(required=False)


class BaselineErrorSerializer(serializers.Serializer):
    detail = serializers.CharField()
