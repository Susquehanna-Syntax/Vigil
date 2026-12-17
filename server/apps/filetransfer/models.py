"""Staged file transfer (issue #98): upload once, push many times, pull
on request.

The bytes live on the server exactly once per transfer — in a ``StagedFile``
blob for a push, in a ``FileUpload`` blob for a pull — and never inside a
task. A push signs the upload and leaves one ``FileTicket`` per host; each
agent redeems its own ticket in Range pieces over its already authenticated
connection, and only the piece holding the final byte marks the ticket
completed. A pull (phase 2) reuses the ticket with the direction flipped,
which is why ``staged`` is nullable here: the agent PUTs the file back in the
same pieces, and the last piece creates the ``FileUpload``.
"""

import uuid

from django.conf import settings
from django.db import models

from vigil.scoping import SiteScopedManager


def upload_part_path(ticket_id) -> str:
    """Storage name of a pull's part file: where chunks land until the one
    carrying the final byte turns them into a ``FileUpload`` (or the prune
    sweeps an abandoned ticket away with it)."""
    return f"upload_parts/{ticket_id}"


class StagedFile(models.Model):
    """One operator upload: name and digest for display, the bytes in the blob."""

    TTL_HOURS = 24

    id = models.UUIDField(primary_key=True, default=uuid.uuid4, editable=False)
    #: Upload's filename as given — basename only, display and default name.
    name = models.CharField(max_length=255)
    size = models.BigIntegerField()
    sha256 = models.CharField(max_length=64)
    blob = models.FileField(upload_to="staged_files/", max_length=255)
    uploaded_by = models.ForeignKey(
        settings.AUTH_USER_MODEL, null=True, blank=True, on_delete=models.SET_NULL,
        related_name="staged_files")
    created_at = models.DateTimeField(auto_now_add=True)
    expires_at = models.DateTimeField()

    class Meta:
        ordering = ("-created_at",)

    def __str__(self):
        return self.name


class FileTicket(models.Model):
    """One host's leave to download one staged file, expiring unused.

    Like ``stacks.SourceTicket`` it is redeemable only by its own host before
    ``expires_at`` — the difference is that a transfer is walked in pieces,
    so ``completed_at`` marks the redemption that delivered the last byte,
    and every later request finds a used ticket."""

    objects = SiteScopedManager(path="host__", app="filetransfer")

    TTL_MINUTES = 60

    class Direction(models.TextChoices):
        PUSH = "push", "Push"
        PULL = "pull", "Pull"

    id = models.UUIDField(primary_key=True, default=uuid.uuid4, editable=False)
    staged = models.ForeignKey(StagedFile, null=True, blank=True,
                               on_delete=models.CASCADE, related_name="tickets")
    host = models.ForeignKey("hosts.Host", on_delete=models.CASCADE,
                             related_name="file_tickets")
    direction = models.CharField(max_length=8, choices=Direction.choices,
                                 default=Direction.PUSH)
    #: Where the file lands for a push; empty until the pull side names one.
    dest = models.CharField(max_length=4096, blank=True, default="")
    created_at = models.DateTimeField(auto_now_add=True)
    expires_at = models.DateTimeField()
    completed_at = models.DateTimeField(null=True, blank=True)

    class Meta:
        ordering = ("-created_at",)

    def __str__(self):
        return f"{self.direction} {self.staged_id} → {self.host_id}"


class FileUpload(models.Model):
    """A file a host handed back (issue #98, phase 2).

    It exists only once the last chunk has been verified against the sha256
    the agent carried — a stalled pull leaves a part file and no row here.
    The blob lives until ``expires_at``; the prune task sweeps it away."""

    TTL_DAYS = 7

    objects = SiteScopedManager(path="host__", app="filetransfer")

    id = models.UUIDField(primary_key=True, default=uuid.uuid4, editable=False)
    ticket = models.ForeignKey(FileTicket, null=True, blank=True,
                               on_delete=models.SET_NULL, related_name="uploads")
    host = models.ForeignKey("hosts.Host", on_delete=models.CASCADE,
                             related_name="file_uploads")
    #: Basename of the pulled path — display and download filename only.
    name = models.CharField(max_length=255)
    size = models.BigIntegerField()
    sha256 = models.CharField(max_length=64)
    blob = models.FileField(upload_to="pulled_files/", max_length=255)
    created_at = models.DateTimeField(auto_now_add=True)
    expires_at = models.DateTimeField()

    class Meta:
        ordering = ("-created_at",)

    def __str__(self):
        return self.name
