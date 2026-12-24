"""Automations — run a task or playbook automatically, on an event or a
schedule. Free for everyone (part of the playbooks/automation surface).

Two trigger kinds:

- **event**: a lifecycle hook fires (an alert, a host approval, …) and, if the
  optional filters match, the action runs. Alert events target the host that
  raised the alert by default, which is the useful case: "when disk-critical
  fires on a host, run the cleanup playbook on THAT host."
- **schedule**: a crontab drives it via Celery beat. "Every night at 2am, run
  the backup task on the backup hosts."

The action is either a single task definition or a named playbook (expanded
through the playbook machinery, so a scheduled automation can run a whole
sequence). Dispatch reuses the same signed-task path as everything else — the
agent still validates every action against its own allowlist.
"""

import uuid

from django.conf import settings
from django.db import models

from apps.hosts.models import TagRowSyncMixin
from vigil.scoping import SiteScopedManager


class Automation(TagRowSyncMixin, models.Model):

    objects = SiteScopedManager(cascade_global=True, app="automations")

    tag_sync_fields = [("event_tags", "event_tag_rows"), ("target_tags", "target_tag_rows")]
    class Trigger(models.TextChoices):
        EVENT = "event", "When an event fires"
        SCHEDULE = "schedule", "On a schedule"

    class ActionKind(models.TextChoices):
        TASK = "task", "Task definition"
        PLAYBOOK = "playbook", "Playbook"

    class DispatchMode(models.TextChoices):
        DIRECT = "direct", "All at once"
        ROLLOUT = "rollout", "Wave by wave"

    #: Opt-in to high-risk steps, mirroring Playbook.allow_high_risk. Off by
    #: default, and turning it ON requires a fresh TOTP code — that
    #: confirmation IS the 2FA for every future unattended dispatch, exactly as
    #: it is for a playbook.
    #:
    #: An automation and an auto-enrolling playbook are the same class of
    #: thing: a task definition sent to a fleet with nobody watching. The
    #: playbook path made that a deliberate, once-only, 2FA-guarded decision
    #: and this one did not ask at all, which is the asymmetry this closes.
    allow_high_risk = models.BooleanField(default=False)

    class Target(models.TextChoices):
        EVENT_HOST = "event_host", "The host from the event"
        TAGS = "tags", "Hosts matching tags"
        HOST = "host", "A specific host"
        HOSTS = "hosts", "Several specific hosts"
        ALL = "all", "All managed hosts"

    id = models.UUIDField(primary_key=True, default=uuid.uuid4, editable=False)
    name = models.CharField(max_length=120)
    enabled = models.BooleanField(default=True)

    trigger = models.CharField(max_length=12, choices=Trigger.choices)

    # -- event trigger --
    event = models.CharField(max_length=40, blank=True, default="")  # a KNOWN_EVENTS name
    # Only fire when the alert is at least this severity (alert events only).
    min_severity = models.CharField(max_length=10, blank=True, default="")
    # Only fire for a SPECIFIC alert rule, not just any alert (alert events
    # only; null = any rule).
    event_rule = models.ForeignKey(
        "alerts.AlertRule", null=True, blank=True, on_delete=models.CASCADE,
        related_name="automations")
    # Only fire when the event's host carries one of these tags (blank = any).
    event_tags = models.JSONField(default=list, blank=True)
    #: Row-backed mirror of ``event_tags`` — see Host.tag_rows.
    event_tag_rows = models.ManyToManyField("hosts.Tag", blank=True,
                                            related_name="automations_by_event")
    # Only fire for events on this specific host (null = any host). Narrower
    # than event_tags and independent of it: both must pass. This scopes the
    # TRIGGER, which is not the same as `target` below — an automation can
    # watch one host and act on another.
    event_host = models.ForeignKey(
        "hosts.Host", null=True, blank=True, on_delete=models.CASCADE,
        related_name="+")

    # Text filter on the alert itself (alert events only; blank text = off).
    # "Fire only when the alert mentions /var", or "never for anything
    # mentioning backup".
    class MatchField(models.TextChoices):
        ANY = "any", "Name or description"
        RULE = "rule", "Name (alert rule)"
        MESSAGE = "message", "Description (alert text)"

    class MatchMode(models.TextChoices):
        CONTAINS = "contains", "contains"
        NOT_CONTAINS = "not_contains", "does not contain"
        EQUALS = "equals", "is exactly"
        NOT_EQUALS = "not_equals", "is not"
        STARTS_WITH = "starts_with", "starts with"
        ENDS_WITH = "ends_with", "ends with"
        REGEX = "regex", "matches regex"
        NOT_REGEX = "not_regex", "does not match regex"

    match_text = models.CharField(max_length=200, blank=True, default="")
    match_field = models.CharField(max_length=10, choices=MatchField.choices,
                                   default=MatchField.ANY)
    match_mode = models.CharField(max_length=16, choices=MatchMode.choices,
                                  default=MatchMode.CONTAINS)

    # -- conditions --
    #
    # The filters above are a fixed set, every one of them ANDed: there was no
    # way to say "critical OR anything mentioning /var", and no way to compare
    # a number at all. Conditions are the general form — a list of
    # {field, op, value}, combined with AND or OR.
    #
    # They sit ALONGSIDE the filters above rather than replacing them: an
    # automation someone already built keeps working exactly as it did, and
    # the scalar filters stay ANDed on top. An empty list means "no extra
    # conditions", so nothing changes for anyone who does not use them.

    class ConditionLogic(models.TextChoices):
        ALL = "all", "Match all of these"
        ANY = "any", "Match any of these"

    condition_logic = models.CharField(
        max_length=3, choices=ConditionLogic.choices, default=ConditionLogic.ALL)

    #: ``[{"field": "severity", "op": "gte", "value": "warning"}, ...]``.
    #: Validated in apps.automations.conditions, evaluated in engine.py.
    conditions = models.JSONField(default=list, blank=True)

    # -- schedule trigger (crontab; beat-driven) --
    cron_minute = models.CharField(max_length=64, blank=True, default="0")
    cron_hour = models.CharField(max_length=64, blank=True, default="*")
    cron_dom = models.CharField(max_length=64, blank=True, default="*")
    cron_month = models.CharField(max_length=64, blank=True, default="*")
    cron_dow = models.CharField(max_length=64, blank=True, default="*")
    periodic_task = models.ForeignKey(
        "django_celery_beat.PeriodicTask", null=True, blank=True,
        on_delete=models.SET_NULL, related_name="+")

    # -- action --
    action_kind = models.CharField(max_length=12, choices=ActionKind.choices)

    #: How the work reaches the hosts. ``direct`` dispatches to every matching
    #: host at once, which is what automations have always done. ``rollout``
    #: hands the same task or playbook to the wave machinery instead, so an
    #: automation firing on an event can still patch a canary first. In rollout
    #: mode the automation's own target selection is ignored — waves decide
    #: membership by tag, and having two host-selection rules fight would be
    #: worse than picking one.
    dispatch_mode = models.CharField(
        max_length=8, choices=DispatchMode.choices, default=DispatchMode.DIRECT)
    task_definition = models.ForeignKey(
        "tasks.TaskDefinition", null=True, blank=True,
        on_delete=models.CASCADE, related_name="automations")
    #: The task version this automation was given (apps/tasks/pinning.py);
    #: dispatch runs it unless task_auto_sync follows edits instead.
    task_snapshot = models.JSONField(null=True, blank=True)
    task_auto_sync = models.BooleanField(default=False)
    # The playbook to run when action_kind == PLAYBOOK. A real FK, not a name:
    # once playbooks are site-scoped, two sites may hold same-named playbooks
    # and a name lookup could execute the wrong site's steps.
    playbook = models.ForeignKey(
        "baselines.Playbook", on_delete=models.SET_NULL,
        null=True, blank=True, related_name="automations",
    )
    # Input overrides for the task action: {"<action_index>": {"<param>": value}}
    # merged over the definition's params at dispatch (TASK kind only).
    params_override = models.JSONField(default=dict, blank=True)
    #: Values for the target's inputs — the automation's playbook inputs, or
    #: its task definition's (validated against them when the automation is
    #: saved). Passed to the dispatch path on every run.
    inputs = models.JSONField(default=dict, blank=True)

    # -- target (ignored for EVENT_HOST) --
    target = models.CharField(max_length=12, choices=Target.choices,
                              default=Target.EVENT_HOST)
    target_tags = models.JSONField(default=list, blank=True)
    #: Row-backed mirror of ``target_tags`` — see Host.tag_rows.
    target_tag_rows = models.ManyToManyField("hosts.Tag", blank=True,
                                             related_name="automations_by_target")
    target_host = models.ForeignKey(
        "hosts.Host", null=True, blank=True, on_delete=models.SET_NULL,
        related_name="+")
    #: Host ids, for HOSTS. One that is gone is simply no longer found.
    target_hosts = models.JSONField(default=list, blank=True)

    created_by = models.ForeignKey(
        settings.AUTH_USER_MODEL, null=True, on_delete=models.SET_NULL,
        related_name="automations")
    last_run = models.DateTimeField(null=True, blank=True)
    run_count = models.PositiveIntegerField(default=0)
    #: Stable identity for this item in the community catalog, independent of
    #: its name. Set when the item is forked from the catalog (copied out of
    #: the file's ``uid``), or minted the first time it is exported.
    #:
    #: Community files used to reference each other by slug — the filename,
    #: which the catalog does not force to match the slugified ``name``. That
    #: made references break on a rename and collide between two items that
    #: happened to be called the same thing. A uid is neither: it survives a
    #: rename and it does not require names to be unique.
    #:
    #: Nullable because everything that predates it, and everything never
    #: shared, legitimately has none.
    community_uid = models.UUIDField(null=True, blank=True, db_index=True)

    created_at = models.DateTimeField(auto_now_add=True)

    class Meta:
        ordering = ("-created_at",)

    @property
    def effective_task_definition(self):
        """The task version dispatch runs (pinned unless task_auto_sync)."""
        from apps.tasks.pinning import effective
        return effective(self.task_definition, self.task_snapshot, self.task_auto_sync)

    @property
    def task_stale(self) -> bool:
        from apps.tasks.pinning import is_stale
        return not self.task_auto_sync and is_stale(self.task_definition, self.task_snapshot)

    def __str__(self) -> str:
        return f"automation:{self.name}"

    @property
    def cron_display(self) -> str:
        return " ".join([self.cron_minute, self.cron_hour, self.cron_dom,
                         self.cron_month, self.cron_dow])
