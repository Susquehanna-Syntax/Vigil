"""Backup jobs that report in: any tool that can call a URL says how its run went."""

import uuid
from datetime import timedelta

from django.core.validators import MaxValueValidator, MinValueValidator
from django.db import models
from django.utils.timezone import now

from vigil.scoping import SiteScopedManager


class BackupJob(models.Model):
    """One backup that should succeed every so often.

    ``host`` is the machine it backs up (or runs on). Alerts belong to a host, so
    this is where they show, and its site decides who may see the job.
    """

    objects = SiteScopedManager(path="host__", app="alerts")

    class Kind(models.TextChoices):
        VEEAM = "veeam", "Veeam"
        WINDOWS_SERVER_BACKUP = "windows_server_backup", "Windows Server Backup"
        RESTIC = "restic", "restic"
        BORG = "borg", "Borg"
        SYNOLOGY = "synology", "Synology"
        CUSTOM = "custom", "Other"

    class Status(models.TextChoices):
        SUCCESS = "success", "Success"
        FAILURE = "failure", "Failure"

    id = models.UUIDField(primary_key=True, default=uuid.uuid4, editable=False)
    name = models.CharField(max_length=120)
    host = models.ForeignKey("hosts.Host", on_delete=models.CASCADE, related_name="backup_jobs")
    kind = models.CharField(max_length=30, choices=Kind.choices, default=Kind.CUSTOM)
    #: What it copies and where to, in someone's own words: Vigil cannot look.
    covers = models.CharField(max_length=200, blank=True)
    goes_to = models.CharField(max_length=200, blank=True)
    expected_interval_minutes = models.PositiveIntegerField(
        default=1440, validators=[MinValueValidator(5), MaxValueValidator(43200)])
    grace_minutes = models.PositiveIntegerField(default=60, validators=[MaxValueValidator(43200)])
    enabled = models.BooleanField(default=True)
    #: SHA-256 of the token. The token itself is shown once and never stored.
    token_hash = models.CharField(max_length=64)
    #: When the job was made or last turned on: a job that never succeeded is late
    #: counted from here.
    waiting_since = models.DateTimeField(default=now)
    #: When the newest run we know of ended. A report about an older run is ignored.
    last_finished_at = models.DateTimeField(null=True, blank=True)
    last_success_at = models.DateTimeField(null=True, blank=True)
    last_report_at = models.DateTimeField(null=True, blank=True)
    last_status = models.CharField(max_length=10, choices=Status.choices, blank=True, default="")
    last_message = models.CharField(max_length=500, blank=True, default="")
    created_at = models.DateTimeField(auto_now_add=True)

    class Meta:
        ordering = ["name", "created_at"]

    def __str__(self):
        return self.name

    @property
    def due_at(self):
        """When it is late, unless it succeeds before."""
        since = max(filter(None, (self.last_success_at, self.waiting_since)))
        return since + timedelta(minutes=self.expected_interval_minutes + self.grace_minutes)

    @property
    def state(self) -> str:
        """off, failed, late, ok, or waiting for its first report."""
        if not self.enabled:
            return "off"
        if self.last_status == self.Status.FAILURE:
            return "failed"
        if now() > self.due_at:
            return "late"
        return "ok" if self.last_success_at else "waiting"
