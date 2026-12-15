"""One row per setting an operator has changed from the UI.

Absence is meaningful: no row means "whatever the environment or the code
default says". Clearing a field in the UI deletes the row rather than storing
an empty string, so reverting to the default is expressible and a stored value
is never ambiguous.
"""

from __future__ import annotations

from django.conf import settings as django_settings
from django.db import models


class InstanceSetting(models.Model):
    key = models.CharField(max_length=64, primary_key=True)

    #: Plain value for every non-secret kind, stored as text and coerced on
    #: read according to the registry.
    value = models.TextField(blank=True, default="")

    #: Fernet ciphertext for SECRET kinds, keyed off SECRET_KEY exactly as the
    #: AD bind password is (apps/hosts/crypto.py). Rotating SECRET_KEY means
    #: re-entering these through the UI.
    value_encrypted = models.BinaryField(blank=True, default=b"")

    updated_at = models.DateTimeField(auto_now=True)
    updated_by = models.ForeignKey(
        django_settings.AUTH_USER_MODEL, null=True, blank=True,
        on_delete=models.SET_NULL, related_name="+")

    class Meta:
        verbose_name = "instance setting"

    def __str__(self) -> str:
        from .registry import SECRET_NAMES
        shown = "(secret)" if self.key in SECRET_NAMES else self.value
        return f"{self.key}={shown}"


class SetupChecklist(models.Model):
    """The shared first-run checklist state for the install.

    A single row holds the two human decisions on the checklist: dismissal and
    the default-rules review. They are not per-browser state: every admin sees
    the same dismissed or reviewed answer.
    """

    dismissed_at = models.DateTimeField(null=True, blank=True)
    reviewed_default_rules_at = models.DateTimeField(null=True, blank=True)

    class Meta:
        verbose_name = "setup checklist"

    @classmethod
    def load(cls):
        obj, _ = cls.objects.get_or_create(pk=1)
        return obj

    def __str__(self) -> str:
        return "SetupChecklist(pk=1)"


class BackupRun(models.Model):
    """One backup run (the phase 04b task writes these rows; the
    Settings page reads them). Install-wide: no site."""

    class State(models.TextChoices):
        RUNNING = "running", "Running"
        OK = "ok", "Succeeded"
        FAILED = "failed", "Failed"

    started_at = models.DateTimeField()
    finished_at = models.DateTimeField(null=True, blank=True)
    state = models.CharField(max_length=10, choices=State.choices, default=State.RUNNING)
    #: The archive's file name inside the backups volume, never a full path.
    name = models.CharField(max_length=200, blank=True, default="")
    size_bytes = models.BigIntegerField(null=True, blank=True)
    error = models.TextField(blank=True, default="")
    #: The sealed off-site copy: "" when none is configured, "copied" or
    #: "failed" (the archive on this machine is still good when it failed).
    offsite = models.CharField(max_length=10, blank=True, default="")
    offsite_error = models.TextField(blank=True, default="")

    class Meta:
        ordering = ("-started_at", "-id")
