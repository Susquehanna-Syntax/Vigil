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


class AgentUpgradeRun(models.Model):
    """One wave of agent upgrades (mig.3), driven by ``apps.instance.wizard``.

    The row holds the pacing the operator picked in the wizard dialog; the
    rows in ``AgentUpgradeItem`` hold what happened to each host. There is at
    most one live (running or paused) wave over a given host — starting a
    second one while hosts are mid-upgrade is refused, not queued."""

    class State(models.TextChoices):
        RUNNING = "running", "Running"
        PAUSED = "paused", "Paused"
        DONE = "done", "Done"
        STOPPED = "stopped", "Stopped"

    created_by = models.ForeignKey(
        django_settings.AUTH_USER_MODEL, null=True, blank=True,
        on_delete=models.SET_NULL, related_name="+")
    created_at = models.DateTimeField(auto_now_add=True)
    #: Hosts dispatched per batch.
    batch_size = models.PositiveIntegerField(default=10)
    #: Quiet time after a batch finishes before the next one goes out.
    wait_seconds = models.PositiveIntegerField(default=300)
    #: The wave pauses once failures climb past this number.
    max_failures = models.PositiveIntegerField(default=2)
    #: The wave counts failures toward that maximum from this moment on:
    #: resuming means the operator has seen what broke, and a wave does not
    #: re-pause on failures it was resumed over. Null = never resumed.
    resumed_at = models.DateTimeField(null=True, blank=True)
    #: Hosts carrying this tag are queued first; empty means no canary.
    canary_tag = models.CharField(max_length=64, blank=True, default="")
    state = models.CharField(max_length=10, choices=State.choices,
                             default=State.RUNNING)

    class Meta:
        ordering = ("-created_at", "-id")

    def __str__(self) -> str:
        return f"agent upgrade {self.pk} ({self.state})"


class AgentUpgradeItem(models.Model):
    """One host inside a wave. Item id order is dispatch order: the wizard
    queues canary hosts first, and the runner takes queued rows by id."""

    class State(models.TextChoices):
        QUEUED = "queued", "Queued"
        SENT = "sent", "Sent"
        UPGRADED = "upgraded", "Upgraded"
        FAILED = "failed", "Failed"

    run = models.ForeignKey(AgentUpgradeRun, on_delete=models.CASCADE,
                            related_name="items")
    host = models.ForeignKey("hosts.Host", on_delete=models.CASCADE,
                             related_name="upgrade_items")
    state = models.CharField(max_length=10, choices=State.choices,
                             default=State.QUEUED)
    error = models.TextField(blank=True, default="")
    #: The agent version when the host was queued. A later check-in carrying
    #: a different version is what marks the host upgraded.
    from_version = models.CharField(max_length=32, blank=True, default="")
    #: Whether the host had a registered agent key when queued. Null while
    #: agent keys do not exist in this deployment (until #66 lands), which
    #: is the common case and disables the key-based upgrade proof.
    had_key = models.BooleanField(null=True)
    #: The ``update_agent`` task sent for this host, if one was sent.
    task = models.ForeignKey("tasks.Task", null=True, blank=True,
                             on_delete=models.SET_NULL, related_name="+")
    sent_at = models.DateTimeField(null=True, blank=True)
    done_at = models.DateTimeField(null=True, blank=True)

    class Meta:
        ordering = ("id",)
        constraints = (
            models.UniqueConstraint(fields=("run", "host"),
                                    name="uniq_agent_upgrade_run_host"),
        )

    def __str__(self) -> str:
        return f"{self.host_id} {self.state}"
