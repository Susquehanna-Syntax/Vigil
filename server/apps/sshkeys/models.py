"""Sets of SSH keys, and where each one has been put."""

from __future__ import annotations

import uuid

from django.conf import settings
from django.db import models

from apps.hosts.models import Host
from vigil.scoping import SiteScopedManager


class SshKeySet(models.Model):
    """These keys may log in as this user on every host with this tag."""

    id = models.UUIDField(primary_key=True, default=uuid.uuid4, editable=False)
    name = models.CharField(max_length=120, unique=True)
    enabled = models.BooleanField(default=True)
    tag = models.CharField(max_length=120)
    user = models.CharField(max_length=32)
    #: Checked lines, ``type base64 comment``.
    keys = models.JSONField(default=list)
    #: Remove every key of this user that Vigil did not put there.
    exclusive = models.BooleanField(default=False)
    created_by = models.ForeignKey(settings.AUTH_USER_MODEL, null=True, blank=True,
                                   on_delete=models.SET_NULL, related_name="+")
    created_at = models.DateTimeField(auto_now_add=True)
    updated_at = models.DateTimeField(auto_now=True)

    class Meta:
        ordering = ("name",)

    def __str__(self) -> str:
        return self.name


class SshKeyPlacement(models.Model):
    """One set's block in one user's file on one host.

    It outlives its set, because the keys on the host do too: only when the host
    has said the block is gone is the row deleted.
    """

    objects = SiteScopedManager(path="host__", app="inventory")

    host = models.ForeignKey(Host, on_delete=models.CASCADE, related_name="ssh_key_placements")
    set_id = models.UUIDField()
    set_name = models.CharField(max_length=120)
    user = models.CharField(max_length=32)
    #: What the last task asked for (apps.sshkeys.placing.digest; blank = removal),
    #: and what the host last confirmed (null = unknown).
    sent = models.CharField(max_length=64, blank=True)
    applied = models.CharField(max_length=64, null=True, blank=True)
    task = models.OneToOneField("tasks.Task", null=True, blank=True, on_delete=models.SET_NULL,
                                related_name="ssh_key_placement")
    sent_at = models.DateTimeField(null=True, blank=True)
    error = models.CharField(max_length=300, blank=True)

    class Meta:
        ordering = ("set_name", "host_id")
        constraints = [  # noqa: RUF012
            models.UniqueConstraint(fields=["host", "set_id", "user"], name="sshkeys_one_block")]

    def __str__(self) -> str:
        return f"{self.set_name} for {self.user} on host {self.host_id}"
