"""Shapes of the SSH key endpoints."""

import re

from rest_framework import serializers

from .keys import KeyProblem, clean_keys, fingerprint
from .models import SshKeySet


class SshKeysErrorSerializer(serializers.Serializer):
    detail = serializers.CharField()
    needs_totp = serializers.BooleanField(required=False)


class SshKeyRowSerializer(serializers.Serializer):
    type = serializers.CharField()
    fingerprint = serializers.CharField()
    comment = serializers.CharField(allow_blank=True)


class SshKeySetSerializer(serializers.ModelSerializer):
    keys_text = serializers.CharField(help_text="One public key per line.", max_length=1_000_000,
                                      trim_whitespace=False)

    class Meta:
        model = SshKeySet
        fields = ("id", "name", "enabled", "tag", "user", "exclusive", "keys_text")

    def validate_user(self, value):
        if not re.fullmatch(r"[a-z_][a-z0-9_-]{0,31}", value):
            raise serializers.ValidationError("Not a valid user name.")
        return value

    def validate_keys_text(self, value):
        try:
            keys = clean_keys(value)
        except KeyProblem as exc:
            raise serializers.ValidationError(str(exc)) from None
        if not keys:
            raise serializers.ValidationError("Add at least one key, or delete the set to remove its keys.")
        return keys

    def validate(self, attrs):
        if "keys_text" in attrs:
            attrs["keys"] = attrs.pop("keys_text")
        return attrs

    def to_representation(self, key_set):
        row = {name: getattr(key_set, name) for name in ("name", "enabled", "tag", "user", "exclusive")}
        keys = [{"type": k.split()[0], "fingerprint": fingerprint(k),
                 "comment": (k.split(None, 2) + ["", ""])[2]} for k in key_set.keys]
        return {"id": str(key_set.pk), **row, "keys_text": "\n".join(key_set.keys), "keys": keys}


class SshKeyPlacementSerializer(serializers.Serializer):
    host = serializers.CharField()
    hostname = serializers.CharField()
    set_id = serializers.CharField()
    set_name = serializers.CharField()
    user = serializers.CharField()
    state = serializers.CharField(help_text="applied, waiting, failed, removing or refused")
    detail = serializers.CharField(allow_blank=True)
    sent_at = serializers.DateTimeField(allow_null=True)


class SshKeySetsSerializer(serializers.Serializer):
    sets = SshKeySetSerializer(many=True)
    placements = SshKeyPlacementSerializer(many=True)
