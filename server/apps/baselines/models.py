"""What a group of machines should have: a playbook, checks, or both.

A baseline names its machines (``Targeted``), the playbook each of them should
have had, and the checks that say whether it stayed that way. ``apply.py`` runs
the playbook, ``targeting.py`` sends the checks and ``results.py`` reads the answers.
"""

import json
import re
import uuid

from django.conf import settings
from django.db import models
from django.utils import timezone

from apps.hosts.targets import Targeted
from vigil.scoping import SiteScopedManager

OBSERVED_MAX_BYTES = 4096


def _observed_size(value) -> int:
    # Use Django's/default JSON spelling for the limit: callers commonly
    # measure ``json.dumps(observed)``, whose spaces and ASCII escapes are
    # larger than the compact representation.
    return len(json.dumps(value, allow_nan=False).encode("utf-8"))


def cap_observed(value) -> dict:
    """Return JSON-safe observed data no larger than four KiB.

    Agent output is untrusted.  Small observations retain their shape; an
    oversized one is reduced to an explicit marker rather than being allowed
    to grow the result table without bound.
    """
    if not isinstance(value, dict):
        value = {"value": value}
    try:
        # PostgreSQL stores neither NUL nor half a surrogate pair.
        value = json.loads(re.sub(r"\\u(0000|d[89a-f]..)", "?", json.dumps(value, allow_nan=False)))
        if _observed_size(value) <= OBSERVED_MAX_BYTES:
            return value
    except (TypeError, ValueError):
        return {"error": "observed value was not JSON serialisable"}
    return {"truncated": True}


#: How often a playbook may be tried again on a host that keeps drifting.
TRIES = (1, 3, 5)


class Baseline(Targeted):
    objects = SiteScopedManager(field="site_id", app="policies")

    class Mode(models.TextChoices):
        AUDIT = "audit", "Only report drift"
        ENFORCE = "enforce", "Fix drift at the scheduled check"

    id = models.UUIDField(primary_key=True, default=uuid.uuid4, editable=False)
    name = models.CharField(max_length=120)
    description = models.TextField(blank=True, default="")
    enabled = models.BooleanField(default=True)
    mode = models.CharField(max_length=10, choices=Mode.choices, default=Mode.AUDIT)
    #: Every machine it covers should have had this one. Without it, drift that
    #: is to be fixed is put right by the agent, rule by rule.
    playbook = models.ForeignKey("baselines.Playbook", null=True, blank=True,
                                 on_delete=models.SET_NULL, related_name="baselines")
    #: Tries on one drifted host before Vigil stops and raises an alert.
    max_tries = models.PositiveSmallIntegerField(default=3)
    #: Whose baseline it is. One that belongs to a site reaches only its hosts.
    site_id = models.UUIDField(null=True, blank=True)
    cron_minute = models.CharField(max_length=64, default="0")
    cron_hour = models.CharField(max_length=64, default="2")
    cron_dow = models.CharField(max_length=64, default="*")
    #: The schedule has been followed up to here.
    last_run_at = models.DateTimeField(default=timezone.now)
    created_by = models.ForeignKey(
        settings.AUTH_USER_MODEL, null=True, on_delete=models.SET_NULL,
        related_name="configuration_baselines")
    created_at = models.DateTimeField(auto_now_add=True)
    updated_at = models.DateTimeField(auto_now=True)

    class Meta:
        ordering = ("name",)

    @property
    def enforcing(self) -> bool:
        return self.enabled and self.mode == self.Mode.ENFORCE

    def __str__(self) -> str:
        return f"baseline:{self.name}"


class BaselineRule(models.Model):
    class OS(models.TextChoices):
        LINUX = "linux", "Linux"
        WINDOWS = "windows", "Windows"
        MACOS = "macos", "macOS"
        ANY = "any", "Any"

    id = models.UUIDField(primary_key=True, default=uuid.uuid4, editable=False)
    baseline = models.ForeignKey(Baseline, on_delete=models.CASCADE,
                                 related_name="rules")
    order = models.PositiveIntegerField(default=0)
    kind = models.CharField(max_length=40)
    params = models.JSONField(default=dict, blank=True)
    os = models.CharField(max_length=10, choices=OS.choices, default=OS.ANY)

    class Meta:
        ordering = ("order", "id")

    def __str__(self) -> str:
        return f"{self.baseline.name}: {self.kind}"


class BaselineResult(models.Model):
    objects = SiteScopedManager(path="host__", app="policies")

    class State(models.TextChoices):
        COMPLIANT = "compliant", "Compliant"
        DRIFT = "drift", "Drift"
        ERROR = "error", "Error"
        NA = "n/a", "Not applicable"

    host = models.ForeignKey("hosts.Host", on_delete=models.CASCADE,
                             related_name="baseline_results")
    rule = models.ForeignKey(BaselineRule, on_delete=models.CASCADE,
                             related_name="results")
    state = models.CharField(max_length=10, choices=State.choices)
    observed = models.JSONField(default=dict, blank=True)
    checked_at = models.DateTimeField(default=timezone.now)

    class Meta:
        ordering = ("-checked_at",)
        constraints = [
            models.UniqueConstraint(fields=("host", "rule"),
                                    name="uniq_baseline_result_host_rule"),
        ]

    def save(self, *args, **kwargs):
        self.observed = cap_observed(self.observed)
        return super().save(*args, **kwargs)

    def __str__(self) -> str:
        return f"{self.host.hostname}: {self.rule.kind} {self.state}"


class BaselineHost(models.Model):
    """How often a drifted host has been put right lately, and whether it waits for it."""

    objects = SiteScopedManager(path="host__", app="policies")

    baseline = models.ForeignKey(Baseline, on_delete=models.CASCADE, related_name="host_states")
    host = models.ForeignKey("hosts.Host", on_delete=models.CASCADE, related_name="baseline_states")
    #: Runs of the playbook since the host was last found in order.
    tries = models.PositiveSmallIntegerField(default=0)
    #: The playbook is to run again as soon as there is room for it.
    wanted = models.BooleanField(default=False)

    class Meta:
        constraints = [models.UniqueConstraint(fields=("baseline", "host"), name="uniq_baseline_host")]

    def __str__(self) -> str:
        return f"{self.host.hostname}: {self.tries} tries"


class BaselineChange(models.Model):
    """One thing Vigil changed on a host to meet a rule, or tried to."""

    objects = SiteScopedManager(path="host__", app="policies")

    baseline = models.ForeignKey(Baseline, on_delete=models.CASCADE, related_name="changes")
    host = models.ForeignKey("hosts.Host", on_delete=models.CASCADE, related_name="baseline_changes")
    #: The rule as it was then: it may have been edited or deleted since.
    kind = models.CharField(max_length=40)
    params = models.JSONField(default=dict)
    before = models.JSONField(default=dict)
    after = models.JSONField(default=dict)
    changed = models.BooleanField()
    error = models.CharField(max_length=500, blank=True, default="")
    task = models.ForeignKey("tasks.Task", null=True, on_delete=models.SET_NULL, related_name="+")
    created_at = models.DateTimeField(auto_now_add=True, db_index=True)

    class Meta:
        ordering = ("-created_at", "-id")

    def __str__(self) -> str:
        return f"{self.host.hostname}: {self.kind} {'failed' if self.error else 'fixed'}"
