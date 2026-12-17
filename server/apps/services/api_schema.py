"""OpenAPI shapes of the service-requirement endpoints (#101).

The write serializer is real (it validates create/update bodies); the read
serializers describe what the views return by hand.
"""
from django.core.validators import RegexValidator
from rest_framework import serializers

from .models import SERVICE_NAME_RE


class ServiceRequirementHostSerializer(serializers.Serializer):
    host_id = serializers.UUIDField()
    hostname = serializers.CharField()
    #: False means the agent has never advertised the feature, so it will not
    #: report this service even if a requirement covers the host.
    supports_service_watch = serializers.BooleanField()


class ServiceRequirementSerializer(serializers.Serializer):
    id = serializers.UUIDField()
    name = serializers.CharField()
    target_tags = serializers.ListField(child=serializers.CharField())
    site_id = serializers.CharField(allow_null=True)
    enabled = serializers.BooleanField()
    severity = serializers.CharField()
    grace_seconds = serializers.IntegerField()
    auto_restart = serializers.BooleanField()
    hosts = ServiceRequirementHostSerializer(many=True,
                                             help_text="Hosts this requirement's tags and site "
                                                       "cover, and whether each agent supports "
                                                       "service watch.")
    created_at = serializers.DateTimeField(allow_null=True)
    updated_at = serializers.DateTimeField(allow_null=True)


class ServiceRequirementListSerializer(serializers.Serializer):
    results = ServiceRequirementSerializer(many=True)


class ServiceRequirementWriteSerializer(serializers.Serializer):
    name = serializers.CharField(max_length=120,
                                 validators=[RegexValidator(SERVICE_NAME_RE)])
    target_tags = serializers.ListField(child=serializers.CharField(), required=False)
    site_id = serializers.CharField(allow_null=True, required=False)
    enabled = serializers.BooleanField(required=False)
    severity = serializers.ChoiceField(choices=["warning", "critical"], required=False)
    grace_seconds = serializers.IntegerField(min_value=60, required=False)
    auto_restart = serializers.BooleanField(required=False)


class ServiceRequirementErrorSerializer(serializers.Serializer):
    detail = serializers.CharField()
