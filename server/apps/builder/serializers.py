"""The shape of a plan, and what the builder's endpoints answer."""

from rest_framework import serializers

from apps.baselines.models import TRIES
from apps.hosts.targets import MAX_HOSTS, MAX_TAGS

MAX_STEPS = 32
RUNS = ("worked", "always", "failed", "changed")
#: "later" only keeps the playbook, for somebody to run when they want.
WHENS = ("now", "waves", "always", "event", "later")


class StepSerializer(serializers.Serializer):
    kind = serializers.ChoiceField(choices=("task", "action", "yaml"), help_text=(
        "task: an existing task. action: one action with its fields. yaml: a whole task as text."))
    definition_id = serializers.UUIDField(required=False, allow_null=True)
    inputs = serializers.DictField(child=serializers.CharField(allow_blank=True, max_length=500), required=False)
    action = serializers.CharField(required=False, allow_blank=True, max_length=60)
    params = serializers.DictField(required=False)
    yaml = serializers.CharField(required=False, allow_blank=True, max_length=60_000, trim_whitespace=False)
    run = serializers.ChoiceField(choices=RUNS, default="worked", help_text=(
        "When it runs, going by the step before it. Ignored on the first step."))


class ScheduleSerializer(serializers.Serializer):
    minute = serializers.CharField(default="0", max_length=64)
    hour = serializers.CharField(default="2", max_length=64)
    dow = serializers.CharField(default="*", max_length=64)
    #: Day of the month and month. Only an automation runs by them.
    dom = serializers.CharField(default="*", max_length=64)
    month = serializers.CharField(default="*", max_length=64)


class EventSerializer(serializers.Serializer):
    trigger = serializers.ChoiceField(choices=("event", "schedule"), default="schedule")
    event = serializers.CharField(required=False, allow_blank=True, max_length=40)
    min_severity = serializers.CharField(default="", allow_blank=True, help_text="info, warning, critical or empty")
    match_text = serializers.CharField(required=False, allow_blank=True, max_length=200)
    #: Act on the machine it happened on, instead of the plan's own machines.
    same_host = serializers.BooleanField(default=False)

    def validate_min_severity(self, value):
        if value not in ("", "info", "warning", "critical"):
            raise serializers.ValidationError("Choose info, warning or critical.")
        return value


class PlanSerializer(serializers.Serializer):
    name = serializers.CharField(allow_blank=True, max_length=120, default="")
    description = serializers.CharField(allow_blank=True, max_length=4000, default="")
    site_id = serializers.UUIDField(required=False, allow_null=True)
    steps = StepSerializer(many=True, default=list)
    target = serializers.ChoiceField(choices=("all", "site", "tags", "hosts"), default="all")
    target_site = serializers.UUIDField(required=False, allow_null=True)
    target_tags = serializers.ListField(child=serializers.CharField(max_length=120), default=list, max_length=MAX_TAGS)
    target_hosts = serializers.ListField(child=serializers.UUIDField(), default=list, max_length=MAX_HOSTS)
    when = serializers.ChoiceField(choices=WHENS, default="now")
    wave_groups = serializers.ListField(child=serializers.CharField(max_length=120), default=list, max_length=12)
    checks = serializers.ListField(child=serializers.DictField(), default=list, max_length=100)
    mode = serializers.ChoiceField(choices=("audit", "enforce"), default="audit")
    max_tries = serializers.ChoiceField(choices=TRIES, default=3)
    schedule = ScheduleSerializer(required=False)
    event = EventSerializer(required=False)

    def validate_steps(self, steps):
        if len(steps) > MAX_STEPS:
            raise serializers.ValidationError(f"A plan has at most {MAX_STEPS} steps.")
        return steps


class FieldSerializer(serializers.Serializer):
    name = serializers.CharField()
    label = serializers.CharField()
    required = serializers.BooleanField()
    kind = serializers.CharField(help_text="text, long, number, yesno, choice, or name: one of the things there are now")
    choices = serializers.ListField(child=serializers.CharField())
    hint = serializers.CharField()
    example = serializers.CharField()


class CardSerializer(serializers.Serializer):
    action = serializers.CharField()
    label = serializers.CharField()
    group = serializers.CharField()
    risk = serializers.CharField()
    form = FieldSerializer(many=True)
    outputs = serializers.ListField(child=serializers.CharField())


class ProblemSerializer(serializers.Serializer):
    step = serializers.IntegerField(allow_null=True, help_text="Which step it is about, from 0; null for the plan.")
    text = serializers.CharField()


class CheckSerializer(serializers.Serializer):
    problems = ProblemSerializer(many=True)
    hosts = serializers.IntegerField(help_text="How many machines it reaches now.")
    outside_waves = serializers.IntegerField(help_text="Machines chosen that no wave carries.")
    risky_steps = serializers.ListField(child=serializers.IntegerField())
    needs_code = serializers.BooleanField()


class MakeRequestSerializer(serializers.Serializer):
    plan = PlanSerializer()
    draft_id = serializers.UUIDField(required=False, allow_null=True)
    totp = serializers.CharField(required=False, allow_blank=True)


class MadeSerializer(serializers.Serializer):
    playbook_id = serializers.CharField()
    kind = serializers.CharField(help_text="What runs it: run, rollout, baseline or automation; playbook when nothing does yet.")
    id = serializers.CharField(allow_null=True)


class DraftSerializer(serializers.Serializer):
    id = serializers.UUIDField(read_only=True)
    name = serializers.CharField(read_only=True)
    plan = serializers.DictField()
    updated_at = serializers.DateTimeField(read_only=True)


class DescribeSerializer(serializers.Serializer):
    text = serializers.CharField(max_length=2000)
    provider_id = serializers.IntegerField(required=False)


class StartSerializer(serializers.Serializer):
    plan = serializers.DictField()
    note = serializers.CharField(help_text="Where the plan came from, in a sentence.")


class BuilderErrorSerializer(serializers.Serializer):
    detail = serializers.CharField()
    needs_totp = serializers.BooleanField(required=False)
    problems = ProblemSerializer(many=True, required=False)
