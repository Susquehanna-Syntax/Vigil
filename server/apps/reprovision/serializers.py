import re

from rest_framework import serializers

from apps.agentprofiles.models import AgentProfile

from .models import InstallProfile, OSImage, RebuildJob

#: What a newly supplied admin password has to look like: a crypt hash —
#: `$6$salt$…`, the output of `mkpasswd -m sha-512` — and never a plain
#: password. The answer file needs a hash; plaintext typed into the box used
#: to be stored, decrypted at render time, and written out verbatim.
#: `\A`/`\Z` rather than `^`/`$`, and fullmatch rather than search: DRF trims
#: ASCII whitespace before this runs, so `" $6$salt$abc"` is already clean on
#: arrival, and what is left to refuse is anything that is not exactly one
#: hash — a trailing `"\nfoo"` included, which `$` alone would let through.
_CRYPT_HASH = re.compile(r"\A\$(?:1|5|6|y|gy|7|2[abxy])\$[./A-Za-z0-9$=,]+\Z")


class OSImageSerializer(serializers.ModelSerializer):
    class Meta:
        model = OSImage
        fields = ["id", "name", "os_family", "version", "architecture",
                  "sha256", "size_bytes", "status", "import_error",
                  "source_url", "bytes_downloaded", "created_at"]
        read_only_fields = ["status", "import_error", "size_bytes",
                            "source_url", "bytes_downloaded", "created_at"]


class InstallProfileSerializer(serializers.ModelSerializer):
    """admin_password_encrypted is excluded on purpose — the API never hands
    back a stored secret, not even to an admin."""

    admin_password = serializers.CharField(
        write_only=True, required=False, allow_blank=True,
        help_text="Crypt hash (e.g. from mkpasswd -m sha-512), never plaintext.")
    # The manager, not a query: one made here, outside any request, has no site scope
    # and stays empty.
    agent_profile = serializers.PrimaryKeyRelatedField(
        queryset=AgentProfile.objects, allow_null=True, required=False)

    class Meta:
        model = InstallProfile
        exclude = ["admin_password_encrypted", "created_by"]
        # Set by the view through scoping.site_for_write, never from the body.
        extra_kwargs = {"site_id": {"read_only": True}}

    def validate(self, attrs):
        """A profile with neither a password hash nor an SSH key produces a
        machine nobody can log into. Refuse it here rather than discover it
        after the disk is wiped."""
        keys = attrs.get("ssh_authorized_keys", getattr(
            self.instance, "ssh_authorized_keys", "")) or ""
        password = attrs.get("admin_password") or ""
        if password and not _CRYPT_HASH.fullmatch(password):
            # Only a newly supplied value: what is already stored was written
            # before this rule existed and is never re-validated on edit.
            raise serializers.ValidationError(
                "admin_password must be a crypt hash (for example from "
                "mkpasswd -m sha-512), not a plain password.")
        if self.instance is not None and not password:
            from apps.hosts.crypto import decrypt_secret
            password = decrypt_secret(self.instance.admin_password_encrypted)
        if not keys.strip() and not password.strip():
            raise serializers.ValidationError(
                "Set an SSH key or an admin password hash — otherwise the "
                "rebuilt machine has no way for anyone to log in.")

        # Refused here rather than skipped at completion: a tag that silently
        # never appears is worse than one that will not save.
        for tag in attrs.get("completion_tags", None) or []:
            if not isinstance(tag, str):
                raise serializers.ValidationError(
                    "completion_tags must be a list of strings.")
            if tag.strip().startswith("agent:"):
                raise serializers.ValidationError(
                    "The agent: tag namespace is reserved for tags the agent "
                    "advertises about itself.")

        if attrs.get("network_mode") == InstallProfile.NetworkMode.STATIC:
            if not attrs.get("static_address") or not attrs.get("gateway"):
                raise serializers.ValidationError(
                    "Static networking needs both static_address and gateway.")
        return attrs

    def _store_password(self, instance, password):
        from apps.hosts.crypto import encrypt_secret

        instance.admin_password_encrypted = encrypt_secret(password)
        instance.save(update_fields=["admin_password_encrypted"])

    def create(self, validated_data):
        password = validated_data.pop("admin_password", "")
        instance = super().create(validated_data)
        if password:
            self._store_password(instance, password)
        return instance

    def update(self, instance, validated_data):
        password = validated_data.pop("admin_password", None)
        instance = super().update(instance, validated_data)
        if password:
            self._store_password(instance, password)
        return instance


class RebuildJobSerializer(serializers.ModelSerializer):
    hostname = serializers.CharField(source="host.hostname", read_only=True)
    image_name = serializers.CharField(source="image.name", read_only=True)
    profile_name = serializers.CharField(source="profile.name", read_only=True)

    class Meta:
        model = RebuildJob
        fields = ["id", "host", "hostname", "image", "image_name", "profile",
                  "profile_name", "state", "state_changed_at", "requested_at",
                  "deadline", "failure_reason", "completion_tag", "preflight",
                  "answer_fetched_at", "post_playbook", "post_run"]
        read_only_fields = fields
