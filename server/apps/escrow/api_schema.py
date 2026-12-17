"""OpenAPI shapes of the recovery-key escrow endpoints (esc.1b).

Documentation only, as in the other typed apps: the views answer by hand,
these serializers give the schema real types. No serializer here has a key
field — the plaintext key exists in exactly one response in the app, and
the point of typing this app is that the list response provably has no
place for one to hide.
"""

from rest_framework import serializers


class EscrowErrorSerializer(serializers.Serializer):
    error = serializers.CharField()


class EscrowTotpErrorSerializer(serializers.Serializer):
    detail = serializers.CharField()
    needs_totp = serializers.BooleanField()


class EscrowVolumeSerializer(serializers.Serializer):
    """One volume as the agent's last recovery report described it."""

    volume = serializers.CharField()
    protection = serializers.CharField(
        help_text="on | off | unknown — what the agent saw, not what we hope.")
    protected = serializers.BooleanField()
    key_available = serializers.BooleanField(
        help_text="The agent could read a recovery key for this volume.")
    added = serializers.BooleanField(
        help_text="A protector this run added (add_if_missing / rotate).")
    protectors = serializers.IntegerField(
        help_text="How many protectors the report listed; their content stays sealed.")


class EscrowKeySerializer(serializers.Serializer):
    """One sealed key. There is no field that could carry the key itself."""

    id = serializers.IntegerField()
    volume = serializers.CharField()
    protector_id = serializers.CharField()
    collected_at = serializers.DateTimeField()
    revealed_at = serializers.DateTimeField(
        allow_null=True,
        help_text="When a recovery key was last unsealed on screen; the cue "
        "to rotate, not a reason to hide the row.")


class EscrowHostSerializer(serializers.Serializer):
    """The per-host drawer payload: capability, opt-in, volumes, sealed keys."""

    host = serializers.CharField()
    advertised = serializers.BooleanField(
        help_text="The agent reports the recovery_escrow feature (2027.1+).")
    allowed = serializers.BooleanField(
        help_text="The host's agent.yml sets allow_recovery_escrow: true.")
    platform = serializers.CharField(
        allow_null=True, help_text="From the last recovery report; null when none exists.")
    action = serializers.CharField(allow_null=True)
    collected_at = serializers.DateTimeField(
        allow_null=True, help_text="When that report landed.")
    volumes = EscrowVolumeSerializer(many=True)
    keys = EscrowKeySerializer(many=True)


class EscrowQueuedSerializer(serializers.Serializer):
    task = serializers.CharField()


class EscrowRevealRequestSerializer(serializers.Serializer):
    key_id = serializers.IntegerField()
    totp = serializers.CharField(
        allow_blank=True, help_text="Six digits; required, checked server-side.")


class EscrowRevealSerializer(serializers.Serializer):
    """The one response in the app that carries the key in the clear."""

    key = serializers.CharField()
    volume = serializers.CharField()
    protector_id = serializers.CharField()


class EscrowRotateRequestSerializer(serializers.Serializer):
    totp = serializers.CharField(
        allow_blank=True, help_text="Six digits; required, checked server-side.")
