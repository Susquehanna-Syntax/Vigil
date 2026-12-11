"""OpenAPI shapes of the instance settings endpoints (sprint M5).

Documentation only: the views build their responses by hand, and these
serializers describe what they return so the schema has real types. Nothing
validates or renders through them.
"""
from rest_framework import serializers


class InstanceSettingFieldSerializer(serializers.Serializer):
    name = serializers.CharField()
    #: One of registry.py's kinds: str, secret, int, float, bool, timezone, choice.
    kind = serializers.CharField()
    label = serializers.CharField()
    help = serializers.CharField(allow_blank=True)
    placeholder = serializers.CharField(allow_blank=True)
    choices = serializers.ListField(child=serializers.CharField())
    #: True when the environment sets the variable; the field is read-only then.
    env_locked = serializers.BooleanField()
    #: Where the effective value came from: "env", "db" or "default".
    source = serializers.CharField()
    is_set = serializers.BooleanField()
    #: Always "" for a secret: the value never leaves the server.
    value = serializers.CharField(allow_blank=True)
    #: The code default. Only non-secret fields carry it, so the field is optional.
    default = serializers.CharField(allow_blank=True, required=False)


class InstanceSettingGroupSerializer(serializers.Serializer):
    id = serializers.CharField()
    label = serializers.CharField()
    help = serializers.CharField(allow_blank=True)
    #: True when a site admin reads the group but may not change it.
    read_only = serializers.BooleanField()
    fields = InstanceSettingFieldSerializer(many=True)


class InstanceSettingsSerializer(serializers.Serializer):
    groups = InstanceSettingGroupSerializer(many=True)


class InstanceSettingsPostSerializer(serializers.Serializer):
    values = serializers.DictField(
        child=serializers.CharField(required=False, allow_null=True),
        help_text="Setting name to new value. A secret sent empty is left alone.")
    clear = serializers.ListField(
        child=serializers.CharField(),
        help_text="Setting names to delete, reverting each to its default.")


class InstanceSettingsChangedSerializer(serializers.Serializer):
    changed = serializers.ListField(child=serializers.CharField())
    #: Names in this POST that the environment pins, so nothing was written.
    env_locked = serializers.ListField(child=serializers.CharField())


class InstanceDetailErrorsSerializer(serializers.Serializer):
    detail = serializers.CharField()
    #: Per-setting rejections, name to message; present when a value fails validation.
    errors = serializers.DictField(child=serializers.CharField(), required=False)


class IntegrationTestResultSerializer(serializers.Serializer):
    ok = serializers.BooleanField()
    detail = serializers.CharField()


class IntegrationTestSerializer(serializers.Serializer):
    target = serializers.ChoiceField(
        choices=["greenbone", "nessus", "jackil", "email"],
        help_text="Which integration to probe with the settings now in force.")


class InstanceDetailSerializer(serializers.Serializer):
    detail = serializers.CharField()


class BackupRunSerializer(serializers.Serializer):
    id = serializers.IntegerField()
    started_at = serializers.DateTimeField()
    finished_at = serializers.DateTimeField(allow_null=True)
    state = serializers.ChoiceField(choices=["running", "ok", "failed"])
    name = serializers.CharField(allow_blank=True)
    size_bytes = serializers.IntegerField(allow_null=True)
    error = serializers.CharField(allow_blank=True)
    #: "" when no off-site copy is configured, else "copied" or "failed".
    offsite = serializers.CharField(allow_blank=True)
    offsite_error = serializers.CharField(allow_blank=True)


# ── Upgrade checks (mig.1b) ──────────────────────────────────────────────────
#
# The wizard (mig.3) reads /api/v1/instance/upgrade/ and posts fixes back. Like
# the settings shapes above these document a hand-built response; the real
# structure is upgrade.Check.to_json(). Every field is present on every row so
# the client never has to special-case an absent key. Prefixed "Instance" so a
# component name cannot collide with another app's Upgrade* serializers.


class InstanceUpgradeCheckSerializer(serializers.Serializer):
    #: Registry key, e.g. "tls_mode".
    id = serializers.CharField()
    #: "server", "containers" or "agents" — the wizard's tabs.
    area = serializers.CharField()
    title = serializers.CharField()
    #: "ok", "action", "blocker" or "n/a".
    status = serializers.CharField()
    detail = serializers.CharField()
    #: The exact command or .env line that clears it; "" when there is none.
    fix_text = serializers.CharField(allow_blank=True)
    #: An automatic fix's id offered as a button; "" when there is none.
    fix_id = serializers.CharField(allow_blank=True)
    #: How many things are wrong, even when items is capped at 200.
    count = serializers.IntegerField()
    #: Small display dicts (path, or host id and name); heterogeneous by check.
    items = serializers.ListField(child=serializers.DictField())


class InstanceUpgradeReportSerializer(serializers.Serializer):
    #: The version the wizard is migrating toward, e.g. "2027.1.0".
    target = serializers.CharField()
    checks = InstanceUpgradeCheckSerializer(many=True)
    blockers = serializers.IntegerField()
    actions = serializers.IntegerField()


class InstanceUpgradeFixSerializer(serializers.Serializer):
    #: An automatic fix id from a check's fix_id field.
    fix_id = serializers.CharField()
    #: A fresh TOTP (or key) code: applying a fix is a destructive settings change.
    totp = serializers.CharField(required=False, allow_blank=True)


class InstanceUpgradeFixResultSerializer(serializers.Serializer):
    ok = serializers.BooleanField()
    detail = serializers.CharField()
    #: Only on a 401: the caller must answer a second-factor prompt.
    needs_totp = serializers.BooleanField(required=False)
