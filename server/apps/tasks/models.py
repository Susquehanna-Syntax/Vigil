import uuid

from django.conf import settings
from django.db import models

from apps.hosts.models import Host, TagRowSyncMixin
from vigil.scoping import SiteScopedManager


class TaskDefinition(models.Model):
    """A user-authored multistep task spec, stored as YAML source-of-truth.

    The parsed spec is cached as JSON so the dispatch path doesn't reparse
    YAML on every deploy. ``visibility`` controls whether the definition is
    private to its owner or browseable as a community template.
    """

    class Visibility(models.TextChoices):
        PRIVATE = "private", "Private"
        COMMUNITY = "community", "Community"

    class RiskLevel(models.TextChoices):
        LOW = "low", "Low"
        STANDARD = "standard", "Standard"
        HIGH = "high", "High"

    id = models.UUIDField(primary_key=True, default=uuid.uuid4, editable=False)
    #: Set when a definition is retired. Deleting one is not an option — a
    #: playbook or automation that referenced it would silently lose a step —
    #: so archiving is how a task leaves the working set. Everything already
    #: pointing at it keeps working; it just stops appearing in lists and
    #: pickers.
    archived_at = models.DateTimeField(null=True, blank=True)
    owner = models.ForeignKey(
        settings.AUTH_USER_MODEL,
        on_delete=models.CASCADE,
        related_name="task_definitions",
        null=True,
        blank=True,
    )
    name = models.CharField(max_length=120)
    description = models.TextField(blank=True)
    relevance = models.CharField(max_length=255, blank=True)
    risk_level = models.CharField(
        max_length=10, choices=RiskLevel.choices, default=RiskLevel.STANDARD
    )
    visibility = models.CharField(
        max_length=12, choices=Visibility.choices, default=Visibility.PRIVATE
    )
    yaml_source = models.TextField()
    parsed_spec = models.JSONField(default=dict, blank=True)

    class ContentSource(models.TextChoices):
        ORGANIZATION = "organization", "Organization"
        COMMUNITY = "community", "Community"
        VENDOR = "vendor", "Vendor"

    #: Where the task came from (M10), shown as a tag: written here by your own
    #: team, taken from the community catalogue (same review and signing), or
    #: vendor content — made from a vendor's findings, such as Anvil's.
    content_source = models.CharField(max_length=12, choices=ContentSource.choices,
                                      default=ContentSource.ORGANIZATION)
    forked_from = models.ForeignKey(
        "self", on_delete=models.SET_NULL, null=True, blank=True, related_name="forks"
    )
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
    updated_at = models.DateTimeField(auto_now=True)

    class Meta:
        ordering = ["-updated_at"]
        indexes = [
            models.Index(fields=["owner", "-updated_at"]),
            models.Index(fields=["visibility", "-updated_at"]),
        ]

    def save(self, *args, **kwargs):
        # apps/tasks/pinning.effective hands out unsaved copies carrying an
        # older version under this row's id; saving one would roll the task
        # back for everyone.
        if getattr(self, "_pinned", False):
            raise RuntimeError("a pinned task version cannot be saved over the task")
        return super().save(*args, **kwargs)

    def __str__(self):
        return self.name

    @property
    def action_count(self) -> int:
        return len(self.parsed_spec.get("actions", []))


class TaskRun(models.Model):
    """A single deploy of a TaskDefinition across one or more hosts.

    Groups the per-host, per-step ``Task`` rows created by one deploy action.
    """

    class State(models.TextChoices):
        RUNNING = "running", "Running"
        COMPLETED = "completed", "Completed"
        FAILED = "failed", "Failed"
        PARTIAL = "partial", "Partial"
        # Every host was not applicable: the task did not apply to any
        # host, so the run is neither a success nor a failure.
        NOT_APPLICABLE = "not_applicable", "Not applicable"

    class Source(models.TextChoices):
        MANUAL = "manual", "Manual deploy"
        AUTOMATION = "automation", "Automation"
        PLAYBOOK = "playbook", "Playbook"
        REPROVISION = "reprovision", "Reprovision"
        POLICY = "policy", "Policy"
        BASELINE = "baseline", "Baseline"

    id = models.UUIDField(primary_key=True, default=uuid.uuid4, editable=False)
    # A playbook run's flow as it was dispatched — the tree, and each step's
    # name, colour and settings — so run history can draw what actually ran
    # even after the playbook is edited (M6 08c). None for other runs.
    flow_snapshot = models.JSONField(null=True, blank=True)
    definition = models.ForeignKey(
        TaskDefinition, on_delete=models.SET_NULL, null=True, related_name="runs"
    )
    # What kicked this off. Recorded explicitly rather than inferred from the
    # FKs below, because those go null when the automation or playbook is
    # deleted and the history must still say what it was.
    source = models.CharField(
        max_length=12, choices=Source.choices, default=Source.MANUAL)
    automation = models.ForeignKey(
        "automations.Automation", on_delete=models.SET_NULL, null=True, blank=True,
        related_name="runs",
    )
    playbook = models.ForeignKey(
        "baselines.Playbook", on_delete=models.SET_NULL, null=True, blank=True,
        related_name="runs",
    )
    # The baseline that had the playbook run, if one did. Playbooks were called
    # baselines once, and the index of that old column still has the name Django
    # would give this one: hence a column name of its own.
    baseline = models.ForeignKey(
        "baselineconfig.Baseline", on_delete=models.SET_NULL, null=True, blank=True,
        related_name="runs", db_column="config_baseline_id",
    )
    # Which staged rollout this run belongs to, if any. Manual deploys and
    # automation/playbook runs leave it null.
    rollout = models.ForeignKey(
        "tasks.PatchRollout", on_delete=models.SET_NULL, null=True, blank=True,
        related_name="runs",
    )
    # Which wave the rollout dispatched this run to, if any.
    wave = models.ForeignKey(
        "tasks.PatchWave", on_delete=models.SET_NULL, null=True, blank=True,
        related_name="runs",
    )
    name_snapshot = models.CharField(max_length=120, blank=True)
    requested_by = models.ForeignKey(
        settings.AUTH_USER_MODEL,
        on_delete=models.SET_NULL,
        null=True,
        related_name="task_runs",
    )
    host_count = models.IntegerField(default=0)
    step_count = models.IntegerField(default=0)
    state = models.CharField(max_length=16, choices=State.choices, default=State.RUNNING)
    created_at = models.DateTimeField(auto_now_add=True)
    finished_at = models.DateTimeField(null=True, blank=True)

    class Meta:
        ordering = ["-created_at"]

    def save(self, *args, **kwargs):
        # apps/tasks/authz.trim_run cuts a run down to one caller's view in
        # memory; those numbers must never reach the database.
        if getattr(self, "_trimmed", False):
            raise RuntimeError("a run trimmed for one caller's view cannot be saved")
        return super().save(*args, **kwargs)

    def __str__(self):
        return f"{self.name_snapshot or 'run'} ({self.state})"


class Task(models.Model):
    """A dispatchable action targeting a specific host agent.

    Tasks may be one-off (no ``run`` / ``definition``) or part of a multistep
    ``TaskRun``. Within a run, only the first step on each host starts
    ``PENDING``; subsequent steps sit in ``BLOCKED`` until the prior step on
    the same host reaches ``COMPLETED``.
    """

    objects = SiteScopedManager(path="host__", app="tasks")

    class State(models.TextChoices):
        BLOCKED = "blocked", "Blocked"
        PENDING = "pending", "Pending"
        DISPATCHED = "dispatched", "Dispatched"
        EXECUTING = "executing", "Executing"
        COMPLETED = "completed", "Completed"
        FAILED = "failed", "Failed"
        REJECTED = "rejected", "Rejected"
        EXPIRED = "expired", "Expired"
        # Set when the agent evaluated the step's when: predicate to
        # false and elected not to run it. Skipped steps unblock
        # subsequent steps in the same run — they're a terminal state
        # for the step but not a failure.
        SKIPPED = "skipped", "Skipped"
        # The host evaluated the task's relevant: block and it did not
        # match. Terminal, like skipped, but neither a pass nor a
        # failure — and the rest of the host's chain does not run.
        NOT_APPLICABLE = "not_applicable", "Not applicable"

    class RiskLevel(models.TextChoices):
        LOW = "low", "Low"
        STANDARD = "standard", "Standard"
        HIGH = "high", "High"

    id = models.UUIDField(primary_key=True, default=uuid.uuid4, editable=False)
    host = models.ForeignKey(Host, on_delete=models.CASCADE, related_name="tasks")
    requested_by = models.ForeignKey(
        settings.AUTH_USER_MODEL, on_delete=models.SET_NULL, null=True, related_name="requested_tasks"
    )
    run = models.ForeignKey(
        TaskRun, on_delete=models.CASCADE, null=True, blank=True, related_name="tasks"
    )
    step_order = models.IntegerField(default=0)
    step_label = models.CharField(max_length=120, blank=True)

    action = models.CharField(max_length=100)
    params = models.JSONField(default=dict, blank=True)
    risk_level = models.CharField(max_length=10, choices=RiskLevel.choices, default=RiskLevel.STANDARD)
    state = models.CharField(max_length=20, choices=State.choices, default=State.PENDING)
    nonce = models.CharField(max_length=64, unique=True)
    signature = models.TextField(blank=True)
    ttl_seconds = models.IntegerField(default=300)
    result_output = models.TextField(blank=True)
    # Per-step {id, status, result} reported by the agent. Never trusted for
    # authorization — tags and inventory still come from what the server
    # signed.
    result_data = models.JSONField(default=dict, blank=True)
    # Snapshot of definition.parsed_spec.schedule at deploy time. Used by the
    # checkin dispatcher to gate handoff outside the configured window.
    schedule = models.JSONField(default=dict, blank=True)
    # On-failure retry policy snapshot. retry_count/max_retries track usage.
    retry_count = models.IntegerField(default=0)
    max_retries = models.IntegerField(default=0)
    retry_delay_seconds = models.IntegerField(default=0)
    # When set, the task is held until this time (used between retries).
    not_before = models.DateTimeField(null=True, blank=True)
    created_at = models.DateTimeField(auto_now_add=True)
    dispatched_at = models.DateTimeField(null=True, blank=True)
    completed_at = models.DateTimeField(null=True, blank=True)
    # A still-pending task past this is not dispatched and becomes `expired`
    # (hunts set it from `stays_open`; other tasks leave it null — no change
    # in behaviour).
    expires_at = models.DateTimeField(null=True, blank=True)
    # Set only on playbook chain tasks (phase 08a): what a not-applicable
    # result means for the rest of the host's chain — "skip" continues,
    # "stop" ends it. Direct-deploy tasks leave it blank; their
    # not-applicable result already ends the task on its own.
    # Playbook-branch fields (M6 08b), empty outside a branching playbook:
    # which playbook step this task is, where it sits in the playbook's
    # if/then/else tree, and the condition (on earlier steps' results) that
    # must hold for it to run — evaluated by the server before it is released.
    step_ref = models.CharField(max_length=60, blank=True, default="")
    branch = models.CharField(max_length=120, blank=True, default="")
    guard = models.TextField(blank=True, default="")
    # "continue" when this playbook step's failure is handled by the playbook
    # (a later branch recovers): the chain goes on after retries, and the
    # failure does not mark the host failed. Empty / "stop" otherwise.
    on_failure = models.CharField(max_length=8, blank=True, default="")
    on_not_applicable = models.CharField(max_length=8, blank=True, default="")
    # Soft-delete for the history view. The audit trail is immutable —
    # "deleting" a terminal task hides it from the feed, but the row
    # (who ran what, where, when, with what result) is never destroyed.
    hidden = models.BooleanField(default=False)

    class Meta:
        ordering = ["-created_at"]
        indexes = [
            models.Index(fields=["run", "host", "step_order"]),
            models.Index(fields=["state"]),
        ]

    def __str__(self):
        return f"{self.action} → {self.host.hostname} ({self.state})"


class HuntMatch(models.Model):
    """A single match reported by an agent hunt, stored per host and per run.

    Agent-reported evidence, never used for authorization: the ``action`` is
    looked up from the task's own signed params at ingest time, and these rows
    only feed the read-only hunt results view.
    """

    objects = SiteScopedManager(path="host__", app="tasks")

    task = models.ForeignKey(
        Task, on_delete=models.CASCADE, related_name="hunt_matches"
    )
    run = models.ForeignKey(
        TaskRun, on_delete=models.CASCADE, null=True, blank=True,
        related_name="hunt_matches",
    )
    host = models.ForeignKey(
        Host, on_delete=models.CASCADE, related_name="hunt_matches"
    )
    step_id = models.CharField(max_length=60)
    action = models.CharField(max_length=64)
    evidence_type = models.CharField(max_length=40)
    data = models.JSONField(default=dict)
    created_at = models.DateTimeField(auto_now_add=True)

    class Meta:
        ordering = ["-created_at", "id"]
        indexes = [
            models.Index(fields=["run", "host"]),
        ]

    def __str__(self):
        return f"{self.evidence_type} @ {self.host_id} ({self.step_id})"


class PatchWave(TagRowSyncMixin, models.Model):
    """One stage of a staged rollout: every host carrying any of its tags.

    Waves are walked in ascending ``order``; a host that matches several
    waves belongs to the earliest one only (see ``wave_host_ids``), so it is
    never patched twice in one rollout. A host matching no wave is not
    patched by a rollout at all — that is deliberate: opting in by tag is
    safer than opting out.
    """
    tag_sync_fields = [("tags", "tag_rows"), ("group_tags", "group_tag_rows")]

    class Meta:
        ordering = ["order"]

    name = models.CharField(max_length=120)
    order = models.PositiveIntegerField()
    #: Which ladders this wave belongs to. A "wave group" is just a tag, the
    #: same way everything else in Vigil selects things, so a wave can sit in
    #: more than one ladder — a Canary wave is often the first rung of both the
    #: server and the workstation rollout. Empty means the wave is ungrouped
    #: and only a rollout that names no group walks it.
    #:
    #: Order is therefore NOT unique in the database: two ladders each want
    #: their own wave 1. The API refuses a collision among waves that share a
    #: group instead, which is the invariant that actually matters.
    group_tags = models.JSONField(default=list, blank=True)
    #: Row-backed mirror of ``group_tags`` — see Host.tag_rows.
    group_tag_rows = models.ManyToManyField("hosts.Tag", blank=True,
                                            related_name="wave_groups")
    tags = models.JSONField(default=list, blank=True)
    #: Row-backed mirror of ``tags`` — see Host.tag_rows.
    tag_rows = models.ManyToManyField("hosts.Tag", blank=True, related_name="waves")
    # How long the wave must sit after completion before the next one may
    # start. Zero means no validation — the beat advances immediately.
    validation_hours = models.PositiveIntegerField(default=24)
    enabled = models.BooleanField(default=True)
    created_at = models.DateTimeField(auto_now_add=True)
    #: The site whose ladder this wave is on (S1 04h, decisions-06 item 18),
    #: or None for a global wave. A site's rollout walks its own site's waves
    #: when the ladder has any there, else the global ones (rollout.py,
    #: _waves_in_group). The manager is not site-scoped: the beat and the
    #: order checks see every ladder; the wave views filter by hand.
    site_id = models.UUIDField(null=True, blank=True, db_index=True)

    def __str__(self):
        return f"wave:{self.name} ({self.order})"


class PatchRollout(models.Model):
    """One execution of a task definition across the patch waves.

    State machine: ``pending`` → ``running`` (tasks dispatched for the first
    wave) → ``validating`` (wave passed, waiting out its validation window) → next
    wave ``running`` … → ``completed``. ``halted`` is terminal until an
    operator resumes it; ``cancelled`` is terminal.
    """

    class State(models.TextChoices):
        PENDING = "pending", "Pending"
        RUNNING = "running", "Running"
        VALIDATING = "validating", "Validating"
        HALTED = "halted", "Halted"
        COMPLETED = "completed", "Completed"
        CANCELLED = "cancelled", "Cancelled"

    class ActionKind(models.TextChoices):
        TASK = "task", "Task definition"
        PLAYBOOK = "playbook", "Playbook"

    id = models.UUIDField(primary_key=True, default=uuid.uuid4, editable=False)

    # A rollout carries either a task definition or a playbook — the same
    # either/or shape Automation already uses, so the two read alike. Both are
    # nullable at the database level and the constraint below enforces exactly
    # one, which keeps a deleted definition from silently turning a rollout
    # into a no-op.
    action_kind = models.CharField(
        max_length=12, choices=ActionKind.choices, default=ActionKind.TASK)
    definition = models.ForeignKey(
        TaskDefinition, on_delete=models.CASCADE, related_name="rollouts",
        null=True, blank=True,
    )
    #: The wave ladder this rollout walks, as a group tag. Blank means every
    #: enabled wave, which is what a rollout did before groups existed.
    #: Snapshotted as a string rather than a relation so re-tagging a wave
    #: later cannot reshape a rollout already in flight.
    wave_group_tag = models.CharField(max_length=120, blank=True, default="")
    #: Host ids this rollout may reach, as strings — a policy run rolls out to
    #: the hosts that drifted, not every host its waves carry. Null = no
    #: restriction, which is what every other rollout is.
    host_ids = models.JSONField(null=True, blank=True)
    #: The site a site's automation or policy started this from. Every wave
    #: re-applies it, so a host moved to another site mid-rollout drops out
    #: rather than riding the allow-list captured at the start. Null = global.
    site_id = models.UUIDField(null=True, blank=True)
    #: The task version the rollout started with: every wave runs it, so an
    #: edit mid-rollout never changes what later waves get (pinning.py).
    definition_snapshot = models.JSONField(null=True, blank=True)
    #: Rollouts started together by one request share this id — a parallel
    #: batch, one rollout per wave group. Null = a rollout on its own.
    batch = models.UUIDField(null=True, blank=True, db_index=True)
    playbook = models.ForeignKey(
        "baselines.Playbook", on_delete=models.CASCADE, related_name="rollouts",
        null=True, blank=True,
    )
    #: Values for the target's inputs, passed by whoever started the rollout —
    #: the start view, or an automation in rollout mode. Empty for a target
    #: that declares none.
    inputs = models.JSONField(default=dict, blank=True)
    state = models.CharField(max_length=12, choices=State.choices, default=State.PENDING)
    current_wave = models.ForeignKey(
        PatchWave, on_delete=models.SET_NULL, null=True, blank=True,
        related_name="rollouts",
    )
    # Halt when a wave's failure rate is strictly greater than this percent.
    failure_threshold_pct = models.PositiveIntegerField(default=10)
    # Below this many reported results the rate is not evaluated at all —
    # one failure in a one-host canary wave is a 100% failure rate, and
    # without this guard every rollout would halt immediately.
    min_results_before_halt = models.PositiveIntegerField(default=3)
    halted_reason = models.TextField(blank=True)
    # Who halted/resumed, and why/when — the fleet-wide audit for the gate.
    halted_by = models.ForeignKey(
        settings.AUTH_USER_MODEL, on_delete=models.SET_NULL, null=True, blank=True,
        related_name="rollouts_halted",
    )
    resumed_by = models.ForeignKey(
        settings.AUTH_USER_MODEL, on_delete=models.SET_NULL, null=True, blank=True,
        related_name="rollouts_resumed",
    )
    started_at = models.DateTimeField(null=True, blank=True)
    wave_started_at = models.DateTimeField(null=True, blank=True)
    finished_at = models.DateTimeField(null=True, blank=True)
    created_by = models.ForeignKey(
        settings.AUTH_USER_MODEL, on_delete=models.SET_NULL, null=True,
        related_name="rollouts_created",
    )
    created_at = models.DateTimeField(auto_now_add=True)

    class Meta:
        ordering = ["-created_at"]
        constraints = [
            models.CheckConstraint(
                # Exactly one target. Both-or-neither would make `rollout_target`
                # ambiguous and is never a legitimate state.
                condition=(
                    models.Q(definition__isnull=False, playbook__isnull=True)
                    | models.Q(definition__isnull=True, playbook__isnull=False)
                ),
                name="rollout_has_exactly_one_target",
            ),
        ]

    @property
    def target(self):
        """The definition or playbook this rollout runs, whichever is set."""
        return self.playbook if self.action_kind == self.ActionKind.PLAYBOOK else self.definition

    @property
    def target_name(self) -> str:
        target = self.target
        return target.name if target else "(deleted)"

    def __str__(self):
        wave = self.current_wave.name if self.current_wave else "?"
        return f"rollout:{self.target_name} @ {wave} ({self.state})"


def wave_host_ids(wave) -> list:
    """Host ids in *wave*: every host carrying any of the wave's tags.

    Mirrors the tag-matching approach used by ``definition_deploy`` (any-tag
    membership, case-insensitive, auto-classified tags included).
    """
    # Reads the tag rows rather than comparing strings. The semantics are
    # unchanged because the rows encode them: a row's key is the tag name
    # lowercased with whitespace preserved, so `Prod` and `prod` are the same
    # row (they always matched) and `prod ` is a different one (it never did).
    #
    # A wave with no tags still matches no hosts — the opposite of a playbook
    # with no target_tags, which matches all of them. That asymmetry predates
    # this change and is pinned by test_tag_semantics.
    tag_ids = list(wave.tag_rows.values_list("id", flat=True))
    if not tag_ids:
        return []
    return list(
        Host.objects.exclude(status=Host.Status.REJECTED)
        .filter(tag_rows__in=tag_ids)
        .distinct()
        .values_list("id", flat=True)
    )


def rollout_wave_plan(waves) -> dict:
    """Map wave id → host ids, deduplicating across waves in ``order``.

    A host in two waves belongs to the earliest wave only: hosts already
    assigned are skipped so no host is patched twice in one rollout.
    """
    assigned: set = set()
    plan: dict = {}
    for wave in sorted(waves, key=lambda r: r.order):
        hosts = [h for h in wave_host_ids(wave) if h not in assigned]
        assigned.update(hosts)
        plan[wave.id] = hosts
    return plan
