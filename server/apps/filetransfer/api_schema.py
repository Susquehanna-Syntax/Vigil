"""OpenAPI shapes of the staged file-transfer endpoints (issue #98).

Documentation only: the views validate and build their responses by hand —
the staged upload needs a streaming body the serializers here would buffer,
and a pull chunk is raw bytes — and these describe what the endpoints accept
and return.
"""

from rest_framework import serializers


class FiletransferErrorSerializer(serializers.Serializer):
    detail = serializers.CharField()


class FiletransferStageSerializer(serializers.Serializer):
    """Multipart body: the ``file`` part is the binary upload."""

    file = serializers.FileField()


class FiletransferStagedSerializer(serializers.Serializer):
    """One staged upload as the collection returns it."""

    id = serializers.CharField()
    name = serializers.CharField()
    size = serializers.IntegerField()
    sha256 = serializers.CharField()


class FiletransferPushSerializer(serializers.Serializer):
    """A push: one staged file, many hosts, one signed confirmation."""

    staged_id = serializers.CharField()
    host_ids = serializers.ListField(child=serializers.CharField())
    dest_path = serializers.CharField()
    mode = serializers.CharField(required=False, allow_blank=True)
    owner = serializers.CharField(required=False, allow_blank=True)
    group = serializers.CharField(required=False, allow_blank=True)
    totp = serializers.CharField()


class FiletransferTicketRefSerializer(serializers.Serializer):
    host_id = serializers.CharField()
    ticket_id = serializers.CharField()


class FiletransferPushResponseSerializer(serializers.Serializer):
    """The queued run and the ticket each host's task names."""

    run = serializers.CharField()
    tickets = serializers.ListField(child=FiletransferTicketRefSerializer())


class FiletransferHostSerializer(serializers.Serializer):
    """A host files can go to or come from, and what its agent can do."""

    id = serializers.CharField()
    hostname = serializers.CharField()
    online = serializers.BooleanField()
    browse = serializers.BooleanField(help_text="Its folders can be looked through live.")
    send = serializers.BooleanField(help_text="Files can be sent to it.")
    fetch = serializers.BooleanField(help_text="Files can be fetched from it.")
    why = serializers.CharField(allow_blank=True, help_text="Why it cannot be browsed.")


class FiletransferRowSerializer(serializers.Serializer):
    """One file on its way, or arrived."""

    id = serializers.CharField(help_text="The ticket id.")
    direction = serializers.CharField(help_text="push (to the host) or pull (from it)")
    host = serializers.CharField()
    name = serializers.CharField()
    path = serializers.CharField()
    size = serializers.IntegerField(allow_null=True)
    state = serializers.CharField(help_text="waiting, done, failed or expired")
    detail = serializers.CharField(allow_blank=True)
    created_at = serializers.DateTimeField()
    upload_id = serializers.CharField(allow_null=True, help_text="Set while a fetched file can be downloaded.")


class FiletransferOverviewSerializer(serializers.Serializer):
    hosts = FiletransferHostSerializer(many=True)
    transfers = FiletransferRowSerializer(many=True)
    max_fetch_bytes = serializers.IntegerField()


class FiletransferPullSerializer(serializers.Serializer):
    """A pull: one host, one file on it, one signed confirmation."""

    host_id = serializers.CharField()
    path = serializers.CharField()
    totp_code = serializers.CharField()


class FiletransferPullResponseSerializer(serializers.Serializer):
    """The queued run and the ticket its upload_file task names."""

    run = serializers.CharField()
    ticket_id = serializers.CharField()


class FiletransferUploadAckSerializer(serializers.Serializer):
    """A chunk accepted mid-transfer: how much of the file the server holds."""

    received = serializers.IntegerField()
    total = serializers.IntegerField()


class FiletransferUploadDoneSerializer(serializers.Serializer):
    """The last chunk's answer: the upload the part file became."""

    id = serializers.CharField()
    name = serializers.CharField()
    size = serializers.IntegerField()
    sha256 = serializers.CharField()
