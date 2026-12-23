"""OpenAPI shapes of the local admin endpoints. Only the reveal has a password."""

from rest_framework import serializers

from apps.hosts.targets import TARGET_FIELDS, TargetSerializerMixin

from .models import LocalAdminPolicy


class LocalAdminErrorSerializer(serializers.Serializer):
    detail = serializers.CharField()
    needs_totp = serializers.BooleanField(required=False)


class LocalAdminPolicySerializer(TargetSerializerMixin, serializers.ModelSerializer):
    class Meta:
        model = LocalAdminPolicy
        fields = ("id", "name", "enabled", *TARGET_FIELDS, "windows_account", "linux_account",
                  "length", "rotate_days", "create_if_missing", "change_after_reveal",
                  "same_everywhere", "proven_at")
        read_only_fields = ("proven_at",)

    def validate(self, data):
        data = super().validate(data)
        accounts = [data.get(name, getattr(self.instance, name, None))
                    for name in ("windows_account", "linux_account")]
        if accounts == ["", ""]:
            raise serializers.ValidationError({"windows_account": "Choose an account."})
        return data

    def validate_windows_account(self, value):
        return _account(value, r"[A-Za-z0-9_][A-Za-z0-9 ._-]{0,18}[A-Za-z0-9_-]|[A-Za-z0-9_]")

    def validate_linux_account(self, value):
        if value == "root":
            raise serializers.ValidationError("Use an account of its own, not root.")
        return _account(value, r"[a-z_][a-z0-9_-]{0,31}")


def _account(value, pattern):
    import re

    if value and not re.fullmatch(pattern, value):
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
    shared = serializers.BooleanField(help_text="Other hosts have the same one: install admins only.")
    problem = serializers.CharField(allow_blank=True, help_text="Why the host could not set it.")


class LocalAdminHostSerializer(serializers.Serializer):
    """One account of one host."""

    host = serializers.CharField()
    hostname = serializers.CharField()
    account = serializers.CharField()
    policy = serializers.CharField(allow_null=True)
    policy_id = serializers.IntegerField(allow_null=True)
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
    account = serializers.CharField(required=False, help_text="Needed when several are looked after.")
    totp = serializers.CharField()


class LocalAdminRotateAllSerializer(serializers.Serializer):
    queued = serializers.IntegerField(help_text="How many hosts get a new password now.")


class LocalAdminKnownAccountSerializer(serializers.Serializer):
    name = serializers.CharField()
    system = serializers.CharField(help_text="windows or linux")
    hosts = serializers.IntegerField(help_text="How many hosts have it as an admin.")


class LocalAdminQueuedSerializer(serializers.Serializer):
    task = serializers.CharField()
