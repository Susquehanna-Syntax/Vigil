"""Shapes of the backup job endpoints."""

from drf_spectacular.utils import extend_schema_field
from rest_framework import serializers

from .models import BackupJob
from .reports import clean_message


class BackupErrorSerializer(serializers.Serializer):
    detail = serializers.CharField()


@extend_schema_field(serializers.CharField())
class _MessageField(serializers.Field):
    """Takes anything: a message we do not like must not cost us the report of a failure."""

    def to_internal_value(self, data):
        return clean_message(data)


class BackupReportSerializer(serializers.Serializer):
    status = serializers.ChoiceField(choices=BackupJob.Status.choices)
    message = _MessageField(required=False, allow_null=True, help_text="Cut to 500 characters.")
    finished_at = serializers.DateTimeField(
        required=False, help_text="When the run ended. Left out: now. A run older than the newest known one is ignored.")


class BackupReportedSerializer(serializers.Serializer):
    stored = serializers.BooleanField(help_text="False: a newer run is already known.")


class BackupJobSerializer(serializers.ModelSerializer):
    hostname = serializers.CharField(source="host.hostname", read_only=True)
    state = serializers.CharField(read_only=True, help_text="ok, waiting, late, failed or off")
    last_status = serializers.CharField(read_only=True, help_text="success, failure, or empty before the first report")
    due_at = serializers.DateTimeField(read_only=True)

    class Meta:
        model = BackupJob
        fields = ("id", "name", "host", "hostname", "kind", "covers", "goes_to", "expected_interval_minutes", "grace_minutes",
                  "enabled", "state", "due_at", "last_success_at", "last_report_at", "last_status",
                  "last_message", "created_at")
        read_only_fields = ("last_success_at", "last_report_at", "last_message", "created_at")

    def validate_host(self, host):
        """An alert stays on its host, so a job does too."""
        if self.instance and host != self.instance.host:
            raise serializers.ValidationError("A job stays on its host. Delete it and make a new one.")
        return host


class BackupJobTokenSerializer(serializers.Serializer):
    job = BackupJobSerializer()
    token = serializers.CharField(help_text="Shown this once.")
    report_url = serializers.CharField()
