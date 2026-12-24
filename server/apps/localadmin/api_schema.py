"""OpenAPI shapes of the local admin endpoints. Only the reveal has a password."""

from rest_framework import serializers

from .models import LocalAdminPolicy


class LocalAdminErrorSerializer(serializers.Serializer):
    detail = serializers.CharField()
    needs_totp = serializers.BooleanField(required=False)


class LocalAdminPolicySerializer(serializers.ModelSerializer):
    class Meta:
        model = LocalAdminPolicy
        fields = ("id", "name", "enabled", "tag", "windows_account", "linux_account",
                  "length", "rotate_days", "create_if_missing")

    def validate_windows_account(self, value):
        return _account(value, r"[A-Za-z0-9_][A-Za-z0-9 ._-]{0,18}[A-Za-z0-9_-]|[A-Za-z0-9_]")

    def validate_linux_account(self, value):
        if value == "root":
            raise serializers.ValidationError("Use an account of its own, not root.")
        return _account(value, r"[a-z_][a-z0-9_-]{0,31}")


def _account(value, pattern):
    import re

    if not re.fullmatch(pattern, value):
        raise serializers.ValidationError("Not a valid account name.")
    return value


class LocalAdminPolicyListSerializer(serializers.Serializer):
    policies = LocalAdminPolicySerializer(many=True)
    defaults = LocalAdminPolicySerializer(help_text="What a new policy starts from.")


class LocalAdminPasswordSerializer(serializers.Serializer):
    id = serializers.IntegerField()
    account = serializers.CharField()
    state = serializers.CharField(help_text="pending, current, unconfirmed or previous")
    created_at = serializers.DateTimeField()
    set_at = serializers.DateTimeField(allow_null=True)
    rotation_due = serializers.DateTimeField(allow_null=True)
    revealed_at = serializers.DateTimeField(allow_null=True)
    revealed_by = serializers.CharField(allow_null=True)


class LocalAdminHostSerializer(serializers.Serializer):
    host = serializers.CharField()
    hostname = serializers.CharField()
    policy = serializers.CharField(allow_null=True)
    refusal = serializers.CharField(allow_blank=True,
                                    help_text="Why the host's agent would refuse; blank if it would not.")
    passwords = LocalAdminPasswordSerializer(many=True)


class LocalAdminRevealRequestSerializer(serializers.Serializer):
    password_id = serializers.IntegerField()
    totp = serializers.CharField()


class LocalAdminRevealSerializer(serializers.Serializer):
    account = serializers.CharField()
    password = serializers.CharField()
    rotation_due = serializers.DateTimeField(allow_null=True)


class LocalAdminRotateRequestSerializer(serializers.Serializer):
    totp = serializers.CharField()


class LocalAdminQueuedSerializer(serializers.Serializer):
    task = serializers.CharField()
