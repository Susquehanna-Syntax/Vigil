from rest_framework import serializers

from .models import Task, TaskDefinition, TaskRun


class TaskSerializer(serializers.ModelSerializer):
    host_hostname = serializers.CharField(source="host.hostname", read_only=True)
    requested_by_username = serializers.CharField(
        source="requested_by.username", read_only=True, default=None
    )
    #: The task it was deployed from. None in a playbook's run, which has several.
    definition = serializers.UUIDField(source="run.definition_id", read_only=True, default=None)

    def to_representation(self, instance):
        data = super().to_representation(instance)
        from apps.escrow.tasks import public_params

        data["params"] = public_params(data.get("params"))
        return data

    class Meta:
        model = Task
        fields = [
            "id",
            "host",
            "host_hostname",
            "requested_by",
            "requested_by_username",
            "run",
            "definition",
            "step_order",
            "step_label",
            "action",
            "params",
            "risk_level",
            "state",
            # nonce is deliberately NOT exposed — it's a one-time replay
            # token that only the target agent should ever see (it gets
            # it inside the signed check-in payload, not from this API).
            "ttl_seconds",
            "result_output",
            "result_data",
            "created_at",
            "dispatched_at",
            "completed_at",
            # Playbook chains: which playbook step this task is, and where it
            # sits in the playbook's if/then/else tree (M6 08b).
            "step_ref",
            "branch",
        ]
        read_only_fields = fields


class TaskDefinitionSerializer(serializers.ModelSerializer):
    owner_username = serializers.CharField(
        source="owner.username", read_only=True, default=None
    )
    action_count = serializers.IntegerField(read_only=True)

    class Meta:
        model = TaskDefinition
        fields = [
            "id",
            "archived_at",
            "owner",
            "owner_username",
            "name",
            "description",
            "relevance",
            "risk_level",
            "visibility",
            "yaml_source",
            "parsed_spec",
            "action_count",
            "forked_from",
            "content_source",
            "created_at",
            "updated_at",
        ]
        read_only_fields = [
            "content_source",
            "id",
            "owner",
            "owner_username",
            "parsed_spec",
            "risk_level",
            "visibility",
            "action_count",
            "forked_from",
            "created_at",
            "updated_at",
        ]


class TaskRunSummarySerializer(serializers.ModelSerializer):
    """Run header without the nested tasks — for the history feed, where the
    per-task detail would dominate the payload."""

    automation_name = serializers.CharField(
        source="automation.name", read_only=True, default=None)
    playbook_name = serializers.CharField(
        source="playbook.name", read_only=True, default=None)
    requested_by_username = serializers.CharField(
        source="requested_by.username", read_only=True, default=None)

    class Meta:
        model = TaskRun
        fields = [
            "id",
            "source",
            "automation",
            "automation_name",
            "playbook",
            "playbook_name",
            "name_snapshot",
            "requested_by_username",
            "host_count",
            "step_count",
            "state",
            "created_at",
            "finished_at",
        ]
        read_only_fields = fields


class TaskRunSerializer(serializers.ModelSerializer):
    definition_name = serializers.CharField(
        source="definition.name", read_only=True, default=None
    )
    requested_by_username = serializers.CharField(
        source="requested_by.username", read_only=True, default=None
    )
    tasks = TaskSerializer(many=True, read_only=True)

    class Meta:
        model = TaskRun
        fields = [
            "id",
            "definition",
            "definition_name",
            "name_snapshot",
            "requested_by",
            "requested_by_username",
            "host_count",
            "step_count",
            "state",
            "created_at",
            "finished_at",
            "flow_snapshot",
            "tasks",
        ]
        read_only_fields = fields
