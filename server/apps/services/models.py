"""Service requirements (#101): services that must run, checked by name.

A requirement names a service and the hosts it must run on (by tag and site).
The agent reports each watched service's state as a ``service/running`` point,
and ``alerts.evaluate_service_requirements`` turns a sustained zero into a
rule-less alert. The check matches the systemd unit's name — not a process
name — the same way ``check_service`` does. A host without systemd does not
advertise the feature and is listed as unsupported.
"""

import uuid

from django.core.validators import MinValueValidator, RegexValidator
from django.db import models

from apps.hosts.models import Host
from vigil.scoping import SiteScopedManager

#: The name an operator gives a service, and the agent passes to its service
#: manager. Safe as a single argv element (no shell metacharacters, no spaces,
#: no path separators, no leading dash to read as an option) and short enough
#: to fit the manager's own limits.
SERVICE_NAME_RE = r"^[A-Za-z0-9_.@][A-Za-z0-9_.@-]{0,119}$"


class ServiceRequirement(models.Model):
    """One service that must be running on the hosts in its tag-and-site scope."""

    #: Site is a plain UUID column (no Business-table join, like UpdatePolicy);
    #: null means no site restriction, so Free keeps working.
    objects = SiteScopedManager(field="site_id")

    class Severity(models.TextChoices):
        WARNING = "warning", "Warning"
        CRITICAL = "critical", "Critical"

    id = models.UUIDField(primary_key=True, default=uuid.uuid4, editable=False)
    #: The name the service manager knows — matched, not substringed.
    name = models.CharField(max_length=120,
                            validators=[RegexValidator(SERVICE_NAME_RE)])
    #: Empty = every host in scope. Host must carry at least one of these tags.
    target_tags = models.JSONField(default=list, blank=True)
    #: business_sites.Site id as a plain UUID, or null for no restriction.
    site_id = models.UUIDField(null=True, blank=True)
    enabled = models.BooleanField(default=True)
    severity = models.CharField(max_length=10, choices=Severity.choices,
                                default=Severity.CRITICAL)
    #: How long the service must have been seen down before it pages — long
    #: enough to ride out a restart, short enough to be worth a page. The
    #: evaluator also reads points back over at least this window.
    grace_seconds = models.PositiveIntegerField(default=120,
                                                validators=[MinValueValidator(60)])
    created_at = models.DateTimeField(auto_now_add=True)
    updated_at = models.DateTimeField(auto_now=True)

    class Meta:
        ordering = ("name",)

    def __str__(self) -> str:
        return f"service:{self.name}"


class ServiceWatchState(models.Model):
    """Where one (requirement, host) currently stands.

    ``down_since`` is the only field phase 1 reads; ``last_restart_at`` and
    ``restart_count`` are reserved for phase 2's restarts. One row per pair.
    """

    requirement = models.ForeignKey(ServiceRequirement, on_delete=models.CASCADE,
                                    related_name="states")
    host = models.ForeignKey(Host, on_delete=models.CASCADE,
                             related_name="service_watch_states")
    #: When the service was first seen down and has stayed down; null = running,
    #: not yet known, or the host stopped being judged (offline, maintenance,
    #: out of scope). The grace period is measured from here.
    down_since = models.DateTimeField(null=True, blank=True)
    last_restart_at = models.DateTimeField(null=True, blank=True)
    restart_count = models.PositiveIntegerField(default=0)

    class Meta:
        constraints = [
            models.UniqueConstraint(fields=("requirement", "host"),
                                    name="uniq_service_watch_state"),
        ]

    def __str__(self) -> str:
        return f"{self.requirement_id} on {self.host_id}"
