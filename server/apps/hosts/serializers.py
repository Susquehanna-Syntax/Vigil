from rest_framework import serializers

from .models import DockerContainer, Host, HostInventory, HostLifecycle, UnmanagedDevice


class HostSerializer(serializers.ModelSerializer):
    # Supplied by the view through serializer context so the whole list costs
    # two queries rather than one per host. Absent context yields null/"",
    # which is also what an AGPL-only build (no Business app) returns.
    site = serializers.SerializerMethodField()
    site_name = serializers.SerializerMethodField()
    #: True when the agent is provably behind the version this server ships —
    #: the same test the hourly "Agent outdated" alert makes.
    agent_outdated = serializers.SerializerMethodField()
    #: True when the *requesting user* pinned this host (apps.hosts.models
    #: HostPin). The view supplies the pinned ids for the page through the
    #: serializer context, so a list pays one query, not one per row; absent
    #: context (agent-facing payloads, unit callers) means not pinned.
    pinned = serializers.SerializerMethodField()
    #: False when the reported agent sits below the window this server release
    #: declares (`VIGIL_AGENT_MIN_SUPPORTED`, issue #67). A host that never
    #: reported a version is False too; the UI tells those two apart by
    #: whether `agent_version` is present, and says "version unknown" rather
    #: than "Update required" for it.
    agent_supported = serializers.SerializerMethodField()
    #: True when this host's agent can follow a log live (logs.3).
    live_logs = serializers.SerializerMethodField()

    class Meta:
        model = Host
        fields = [
            "windows_updates",
            "windows_updates_at",
            "security_posture",
            "security_posture_at",
            "storage_health",
            "storage_health_at",
            "container_engines",
            "id",
            "hostname",
            "os",
            "kernel",
            "ip_address",
            "status",
            "mode",
            "tags",
            "agent_version",
            "agent_allowlist",
            "agent_allow_reprovision",
            "agent_runs_as_root",
            "agent_update",
            "agent_outdated",
            "agent_supported",
            "live_logs",
            # This host's Ed25519 key identity (issue #66). Read-only, and the
            # public key itself is deliberately not exposed: an admin decides
            # whether a machine is signed by the key they enrolled from its id
            # and the date it arrived — 66.7's drawer does not need the bytes.
            "agent_key_id",
            "agent_key_registered_at",
            "agent_key_rotation_due",
            "agent_key_enrol_open",
            "reboot_required",
            "last_checkin",
            "created_at",
            "depends_on",
            "site",
            "site_name",
            "pinned",
        ]
        read_only_fields = fields

    def get_agent_outdated(self, obj) -> bool:
        from django.conf import settings

        from apps.alerts.tasks import _is_older

        expected = getattr(settings, "VIGIL_AGENT_VERSION", "") or ""
        return bool(expected and obj.agent_version and _is_older(obj.agent_version, expected))

    def get_live_logs(self, obj) -> bool:
        return "log_tail" in (obj.agent_features or [])

    def get_pinned(self, obj) -> bool:
        ids = self.context.get("pinned_host_ids")
        return obj.id in ids if ids is not None else False

    def get_agent_supported(self, obj) -> bool:
        """The window's verdict for this host; unknown counts as unsupported."""
        from django.conf import settings

        from .versions import agent_supported

        minimum = getattr(settings, "VIGIL_AGENT_MIN_SUPPORTED", "") or ""
        return agent_supported(obj.agent_version or "", minimum)

    def _site(self, obj):
        return (self.context.get("host_sites") or {}).get(obj.id)

    def get_site(self, obj):
        s = self._site(obj)
        return str(s.id) if s is not None else None

    def get_site_name(self, obj):
        s = self._site(obj)
        return s.name if s is not None else ""


class HostInventorySerializer(serializers.ModelSerializer):
    hostname = serializers.CharField(source="host.hostname", read_only=True)
    host_id = serializers.UUIDField(source="host.id", read_only=True)
    os = serializers.CharField(source="host.os", read_only=True)
    ip_address = serializers.IPAddressField(source="host.ip_address", read_only=True)
    last_checkin = serializers.DateTimeField(source="host.last_checkin", read_only=True)
    status = serializers.CharField(source="host.status", read_only=True)
    mode = serializers.CharField(source="host.mode", read_only=True)
    tags = serializers.JSONField(source="host.tags", read_only=True)

    class Meta:
        model = HostInventory
        fields = [
            "host_id",
            "hostname",
            "os",
            "ip_address",
            "status",
            "mode",
            "tags",
            "last_checkin",
            "mac_addresses",
            "ram_total_bytes",
            "cpu_model",
            "cpu_cores",
            "service_tag",
            "manufacturer",
            "model_name",
            "os_name",
            "os_version",
            "kernel_version",
            "architecture",
            "uptime_seconds",
            "last_logged_user",
            "bios_version",
            "bios_date",
            "system_timezone",
            "disks",
            "custom_columns",
            "updated_at",
        ]
        read_only_fields = fields


class HostLifecycleSerializer(serializers.ModelSerializer):
    """The asset record of an agent host.

    ``serial`` is the inventory's service tag, read through for display: the
    lifecycle keeps no copy of it, so the card cannot disagree with what the
    agent reported."""

    serial = serializers.SerializerMethodField()
    state_label = serializers.CharField(source="get_state_display", read_only=True)

    class Meta:
        model = HostLifecycle
        fields = [
            "host",
            "serial",
            "purchase_date",
            "warranty_end",
            "warranty_provider",
            "assigned_user",
            "state",
            "state_label",
            "notes",
            "warranty_checked_at",
            "warranty_status",
            "updated_at",
        ]
        # What the vendor lookup (later) and the inventory own is not this
        # endpoint's to write.
        read_only_fields = ["host", "warranty_checked_at", "warranty_status", "updated_at"]

    def get_serial(self, obj) -> str:
        # Through the host's own one-to-one rather than HostInventory.objects:
        # a host with no inventory row has no serial, and reading it this way
        # does not start a query in the inventory module's scope.
        inv = getattr(obj.host, "inventory", None)
        return inv.service_tag if inv is not None else ""


class DockerContainerSerializer(serializers.ModelSerializer):
    host_hostname = serializers.CharField(source="host.hostname", read_only=True)
    outdated = serializers.SerializerMethodField()

    rolled_back = serializers.SerializerMethodField()
    previous_image = serializers.SerializerMethodField()
    update_policy = serializers.SerializerMethodField()

    def get_update_policy(self, obj):
        return self.context.get("policies", {}).get(obj.name)

    def get_rolled_back(self, obj) -> str:
        return self.context.get("rolled_back", {}).get((obj.host_id, obj.name), "")

    def get_previous_image(self, obj) -> str:
        """The image this container ran before its last update — a digest when
        known, else the image id — or "" when there is nothing to go back to."""
        return self.context.get("previous", {}).get((obj.host_id, obj.name), "")

    def get_outdated(self, obj) -> bool:
        # True while the container's outdated-image alert is open. The view
        # passes the open set in context so a whole list costs one query.
        return (obj.host_id, obj.name) in self.context.get("outdated", set())

    class Meta:
        model = DockerContainer
        fields = [
            "container_id",
            "name",
            "image",
            "state",
            "status",
            "stack",
            "service",
            "cpu_percent",
            "mem_usage_bytes",
            "mem_limit_bytes",
            "mem_percent",
            "ports",
            "image_id",
            "image_digest",
            "restart_policy",
            "config_hash",
            "rolled_back",
            "previous_image",
            "updated_at",
            "host",
            "host_hostname",
            "outdated",
            "update_policy",
        ]
        read_only_fields = fields


class UnmanagedDeviceSerializer(serializers.ModelSerializer):
    device_type_label = serializers.CharField(
        source="get_device_type_display",
        read_only=True,
    )

    class Meta:
        model = UnmanagedDevice
        fields = [
            "id",
            "name",
            "device_type",
            "device_type_label",
            "ip_address",
            "mac_address",
            "vendor",
            "location",
            "serial",
            "warranty_end",
            "owner",
            "extra",
            "notes",
            "site_id",
            "created_at",
            "updated_at",
        ]
        # site_id is set by the view through scoping.site_for_write.
        read_only_fields = ["id", "device_type_label", "site_id", "created_at", "updated_at"]

    def validate_name(self, value):
        value = (value or "").strip()
        if not value:
            raise serializers.ValidationError("Name is required.")
        return value

    def validate_extra(self, value):
        if not isinstance(value, dict):
            raise serializers.ValidationError(
                "Extra facts must be a set of named facts, like \"Rack\": \"B4\".")
        if len(value) > 50:
            raise serializers.ValidationError(
                "Extra facts are limited to 50 — keep the important ones.")
        for key, val in value.items():
            if not isinstance(key, str) or not isinstance(val, str):
                raise serializers.ValidationError(
                    "Extra facts must be names and values written as text.")
            if len(key) > 60:
                raise serializers.ValidationError(
                    "An extra fact name must be 60 characters or fewer.")
            if len(val) > 300:
                raise serializers.ValidationError(
                    "An extra fact value must be 300 characters or fewer.")
        return value
