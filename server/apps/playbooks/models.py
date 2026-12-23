"""Playbooks — named sequences of task definitions, run against the hosts a
tag selects, and callable from any task via ``type: playbook``.

The usual way to run one across a fleet is a wave rollout. A baseline
(apps/baselines) keeps one applied: it runs the playbook once on every host it
covers, and again where a check finds that a host has drifted.

Free for everyone (folded from the never-shipped Pro tier, 2026.4.0).
High-risk definitions and
``update_agent`` steps are excluded — anything that replaces executables or
carries high risk keeps the human + 2FA in the loop, per the security model.
"""

import secrets
import uuid

from django.conf import settings
from django.db import models

from apps.hosts.models import TagRowSyncMixin
from vigil.scoping import SiteScopedManager

_UNREAD = object()  # "not read yet": an empty set of tag ids is a real answer


class Playbook(TagRowSyncMixin, models.Model):

    objects = SiteScopedManager(cascade_global=True, app="playbooks")

    tag_sync_fields = [("target_tags", "target_tag_rows")]
    id = models.UUIDField(primary_key=True, default=uuid.uuid4, editable=False)
    #: Steps follow edits to their tasks; off, each runs the version it was
    #: given until someone syncs it (apps/tasks/pinning.py).
    tasks_auto_sync = models.BooleanField(default=False)
    # The callable identity: `type: playbook, params: {name: ...}` resolves
    # case-insensitively against this.
    #
    # Not unique at the DB level: once playbooks are site-scoped, two sites may
    # each own a "Nightly patch scan". Uniqueness is enforced within a scope by
    # the view layer (see vigil/scoping.py).
    name = models.CharField(max_length=120)
    description = models.TextField(blank=True, default="")
    # Optional tag filter: only hosts carrying at least one of these tags
    # receive the playbook at enrollment (empty = every approved host).
    target_tags = models.JSONField(default=list, blank=True)
    #: Row-backed mirror of ``target_tags`` — see Host.tag_rows.
    target_tag_rows = models.ManyToManyField("hosts.Tag", blank=True,
                                             related_name="playbooks")
    #: Applied to a host once the playbook finishes successfully there, and
    #: excluded from targeting afterwards. Clearing the tag off a host makes a
    #: baseline run the playbook there again.
    completion_tag = models.CharField(max_length=120, blank=True, default="")
    # The playbook's if/then/else structure over its step ids, or None for a
    # plain ordered playbook. Nodes: {"step": "<step_id>"} or
    # {"id": "b<n>", "if": "<expr>", "then": [...], "else": [...]}, with an
    # optional "elif": [{"if": "<expr>", "then": [...]}] between then and else.
    flow = models.JSONField(null=True, blank=True)
    #: The playbook's own input declarations, in the task spec's ``inputs:``
    #: shape (validated by ``apps.tasks.spec._validate_inputs``). Steps map
    #: them onto their task's inputs; callers — an automation, a rollout, a
    #: task's inline ``type: playbook`` — supply values for them.
    inputs = models.JSONField(default=list, blank=True)
    # Opt-in to high-risk steps. Off by default, and turning it ON requires a
    # fresh TOTP code — that confirmation IS the 2FA for every future
    # unattended dispatch, exactly as playbook creation is for standard-risk
    # steps. Interactively a high-risk task costs 2FA plus a 60-second delay;
    # here nobody is watching, so the authorization has to happen once, in
    # advance, and deliberately. update_agent stays excluded regardless: it
    # replaces the executable that enforces the agent's own allowlist.
    allow_high_risk = models.BooleanField(default=False)
    created_by = models.ForeignKey(
        settings.AUTH_USER_MODEL, on_delete=models.SET_NULL, null=True,
        related_name="playbooks",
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
    #: Set when a playbook is retired. An archived playbook never auto-enrols
    #: and is hidden from lists and pickers, but stays callable from anything
    #: that already references it, and keeps its run history.
    archived_at = models.DateTimeField(null=True, blank=True)

    def __str__(self) -> str:
        return f"playbook:{self.name}"

    def save(self, *args, **kwargs):
        super().save(*args, **kwargs)
        # The save just re-synced the target rows; read them afresh next time.
        self.__dict__.pop("_target_tag_ids", None)

    def target_tag_ids(self) -> set:
        """This playbook's target tag row ids, read once per instance, so a
        reconcile pass asks the database once per playbook, not once per host."""
        ids = self.__dict__.get("_target_tag_ids", _UNREAD)
        if ids is _UNREAD:
            ids = self.__dict__["_target_tag_ids"] = set(
                self.target_tag_rows.values_list("id", flat=True))
        return ids

    def has_completed_on(self, host) -> bool:
        """True when *host* already carries this playbook's completion tag.

        Compared case-insensitively against the host's tag strings, the same
        way target tags are, so "Done" and "done" are one tag.
        """
        if not self.completion_tag:
            return False
        wanted = self.completion_tag.strip().lower()
        return any(str(t).strip().lower() == wanted for t in (host.tags or []))

    def matches(self, host) -> bool:
        """True when *host* is in this playbook's target set and has not run it."""
        return self.reaches(host) and not self.has_completed_on(host)

    def reaches(self, host) -> bool:
        """True when *host* is in this playbook's target set."""
        # A site's playbook never reaches another site's host.
        from vigil import scoping
        if not scoping.within_site(self, host):
            return False
        # No target tags means every host, which is the opposite of a wave
        # with no tags. Long-standing asymmetry, pinned by test_tag_semantics.
        if not self.target_tags:
            return True
        # An unsaved instance has no rows, and its strings are the only truth
        # it has. Falling back keeps an in-memory Playbook comparing correctly
        # instead of silently matching nothing — which is what a row-only
        # implementation would do, and is a nasty thing to debug.
        # NOT `self.pk is None`: the primary key is a UUIDField with a
        # default, so an unsaved instance already has one. `_state.adding` is
        # the only reliable "has this been written yet" check here.
        if self._state.adding or host._state.adding:
            host_tags = {str(t).lower() for t in (host.tags or [])}
            return not host_tags.isdisjoint(
                {str(t).lower() for t in self.target_tags})
        # Compare row ids rather than strings. The row key already encodes the
        # comparison — lowercase, whitespace preserved — so this matches
        # exactly what the string version matched.
        # ``wanted`` is cached per playbook, and .all() reads the host's rows
        # from hosts_awaiting()'s prefetch instead of querying per host.
        wanted = self.target_tag_ids()
        if not wanted:
            return False
        return any(tag.id in wanted for tag in host.tag_rows.all())


class PlaybookStep(models.Model):
    """One task definition in a playbook's sequence."""

    playbook = models.ForeignKey(Playbook, on_delete=models.CASCADE,
                                 related_name="steps")
    definition = models.ForeignKey("tasks.TaskDefinition",
                                   on_delete=models.CASCADE,
                                   related_name="playbook_steps")
    #: The task version this step was given (apps/tasks/pinning.py). Dispatch
    #: runs it unless the playbook auto-syncs to the latest version.
    definition_snapshot = models.JSONField(null=True, blank=True)
    order = models.PositiveIntegerField(default=0)
    # Per-step input overrides: {"<action_index>": {"<param>": value}} merged
    # over the definition's action params at dispatch, so one shared task can
    # run with different inputs in different playbooks.
    params_override = models.JSONField(default=dict, blank=True)
    #: {task input id: text with playbook ``${{ inputs.x }}`` references}.
    #: A task input with no entry here takes the playbook value with the same
    #: id, when there is one; with neither, the task's own default applies.
    inputs = models.JSONField(default=dict, blank=True)
    # What "not applicable" means for this step on a host: "stop" ends the
    # host's playbook there (the rest of the chain is not applicable too),
    # "skip" goes on to the next step.
    on_not_applicable = models.CharField(
        max_length=8,
        choices=[("skip", "Skip"), ("stop", "Stop")],
        default="stop",
    )
    # What a failure means for this step on a host: "stop" ends the host's
    # playbook there (the default); "continue" treats it as handled — once
    # retries run out the chain goes on, and a later branch can test
    # steps.<id>.status == "failed" to run a recovery step.
    on_failure = models.CharField(
        max_length=8,
        choices=[("stop", "Stop"), ("continue", "Continue")],
        default="stop",
    )
    # A named end state for hosts whose run last succeeded on this step
    # ("Recovered", "No web server"). Blank for none.
    outcome = models.CharField(max_length=40, blank=True, default="")
    # A colour the author gave this step, so a long or branching playbook
    # reads at a glance. One of the palette names, or "" for none.
    color = models.CharField(max_length=12, blank=True, default="")
    # The step's id within its playbook (unique per playbook): what a branch
    # condition names, as ``steps.<step_id>.status`` / ``.result.<field>``.
    step_id = models.CharField(max_length=60, default="")
    # Where the step sits in the playbook's if/then/else tree: "" at the top
    # level, else a path like "b1.then" / "b1.else.b2.then".
    branch = models.CharField(max_length=120, blank=True, default="")

    class Meta:
        ordering = ("order",)
        constraints = [
            models.UniqueConstraint(fields=("playbook", "order"),
                                    name="uniq_playbook_step_order"),
        ]

    @property
    def effective_definition(self):
        """The task version dispatch runs (pinned unless the playbook auto-syncs)."""
        from apps.tasks.pinning import effective
        return effective(self.definition, self.definition_snapshot, self.playbook.tasks_auto_sync)

    @property
    def definition_stale(self) -> bool:
        from apps.tasks.pinning import is_stale
        return not self.playbook.tasks_auto_sync and is_stale(self.definition, self.definition_snapshot)

    def __str__(self) -> str:
        return f"{self.playbook.name}[{self.order}] = {self.definition.name}"


def eligible(definition, *, allow_high_risk: bool = False) -> tuple[bool, str]:
    """Whether *definition* may be part of a playbook. Mirrors the deploy
    path's packaging rules: no high risk unless the playbook opted in, and
    never update_agent (digest stamping and the 2FA ceremony stay
    human-driven).

    *allow_high_risk* is the playbook's own flag, which an admin can only set
    by passing a TOTP challenge — see Playbook.allow_high_risk. Callers must
    pass it from the playbook being validated, never hardcode True: the
    default is what keeps an un-opted-in playbook safe.

    Playbooks, automations and rollouts run each task as its own signed task
    with all of its logic (M6 08a/08a2), so ``flow`` / ``relevant`` /
    ``uses`` are fine here. Only inline ``type: playbook`` inside a task body
    still flattens, and ``expand_actions`` refuses those constructs there.
    """
    if definition.risk_level == definition.RiskLevel.HIGH and not allow_high_risk:
        return False, "high-risk definitions cannot be playbooks"
    actions = (definition.parsed_spec or {}).get("actions") or []
    if any(a.get("type") == "update_agent" for a in actions):
        return False, "update_agent steps cannot be playbooks"
    if any(a.get("type") == "request_wipe" for a in actions):
        return False, "a wipe is asked for by a person, one machine at a time; it cannot be in a playbook"
    return True, ""


def dispatch_to_host(host, playbooks, *, baseline=None, again=False) -> int:
    """Create pending tasks on *host* for each of *playbooks* that matches it.

    Phase 08a: a playbook runs each of its tasks as its own signed task —
    one Task per playbook step, chained per host with step_order, each
    carrying all of that task's logic (flow, relevant:, use:) exactly as a
    direct deploy would.

    *baseline* is what asked for it, if one did. *again* runs a playbook that
    has already finished on the host, to put back what drifted since.

    Never raises: enrollment approval must succeed even if a playbook is
    broken, and a sweep must not stop at the first bad one.
    """
    import logging

    from apps.tasks.dispatch import build_playbook_steps, create_chain
    from apps.tasks.models import TaskRun

    logger = logging.getLogger("vigil.playbooks")
    created = 0
    for playbook in playbooks:
        try:
            if not (playbook.reaches(host) if again else playbook.matches(host)):
                continue
            bad = [s.definition.name for s in playbook.steps.all()
                   if not eligible(s.effective_definition,
                                   allow_high_risk=playbook.allow_high_risk)[0]]
            if bad:
                logger.warning("skipping playbook %s: ineligible definitions %s",
                               playbook.name, bad)
                continue
            steps = list(playbook.steps.order_by("order"))
            if not steps:
                continue

            # Build every step's signed task before writing anything: a
            # playbook whose second step no longer builds must not leave a
            # half-run on the host.
            user = (baseline.created_by if baseline else None) or playbook.created_by
            built = build_playbook_steps(playbook, user=user)

            # One run per playbook per host: enrollment dispatch is per-host by
            # nature, and a run keeps the result visible in history. The first
            # step starts pending; the rest sit blocked until it finishes.
            run = TaskRun.objects.create(
                source=TaskRun.Source.BASELINE if baseline else TaskRun.Source.PLAYBOOK,
                playbook=playbook,
                baseline=baseline,
                name_snapshot=playbook.name[:120],
                requested_by=user,
                host_count=1,
                step_count=len(built),
            )
            create_chain(run, host, built, requested_by=user,
                         label=f"playbook: {playbook.name}")
            created += 1
        except Exception:  # noqa: BLE001
            logger.exception("playbook %s failed for host %s", playbook.pk, host.pk)
    return created


#: Task states that mean this playbook is still going on the host. A host
#: sitting in one of them must not be dispatched to again: the reconcile beat
#: runs every five minutes, so a host that is merely switched off would
#: otherwise collect a fresh run on every pass and execute all of them at once
#: when it came back.
IN_FLIGHT_STATES = frozenset({"blocked", "pending", "dispatched", "executing"})

#: Task states that mean it finished badly there. ``skipped`` is not among
#: them — a step whose ``when:`` predicate said no did what it was told.
#: ``expired`` is: a task only expires after an agent fetched it and never
#: reported back, which is a run that went wrong, not a host that was away —
#: a task for an offline host stays pending and counts as in flight.
FAILED_STATES = frozenset({"failed", "rejected", "expired"})


def outcomes_for(playbooks) -> dict:
    """``playbook id → {host id: "ok" | "failed" | "in_flight"}`` for each
    host's most recent run of each playbook.

    Only the newest run counts. A host that failed last month and has been
    dispatched to again since is judged on the newer attempt, which is what
    lets a retry clear a quarantine without anything having to erase history.

    Takes a list so a page listing playbooks costs one query rather than one
    per row.
    """
    from apps.tasks.models import Task

    ids = [b.id for b in playbooks]
    if not ids:
        return {}
    rows = (Task.objects.filter(run__playbook_id__in=ids)
            .order_by("run__created_at", "run_id")
            .values_list("run__playbook_id", "host_id", "run_id", "state", "on_failure"))

    # Ordered oldest run first, so overwriting whenever the run changes leaves
    # each host holding the states of its newest one.
    newest: dict = {}
    for playbook_id, host_id, run_id, state, on_failure in rows:
        # A failure the playbook handles (on_failure: continue) is done, not failed.
        if on_failure == "continue" and state in FAILED_STATES:
            state = "completed"
        entry = newest.setdefault(playbook_id, {}).get(host_id)
        if entry is None or entry["run"] != run_id:
            entry = newest[playbook_id][host_id] = {"run": run_id, "states": set()}
        entry["states"].add(state)

    outcomes: dict = {}
    for playbook_id, hosts in newest.items():
        for host_id, entry in hosts.items():
            states = entry["states"]
            if states & IN_FLIGHT_STATES:
                verdict = "in_flight"
            elif states & FAILED_STATES:
                verdict = "failed"
            else:
                verdict = "ok"
            outcomes.setdefault(playbook_id, {})[host_id] = verdict
    return outcomes


def last_outcomes(playbook) -> dict:
    """:func:`outcomes_for` for a single playbook."""
    return outcomes_for([playbook]).get(playbook.id, {})


def failing_counts(playbooks) -> dict:
    """``playbook id → how many hosts it is currently held back on``.

    One host query for the whole list, not one per playbook.
    """
    outcomes = outcomes_for(playbooks)
    candidates = _candidate_hosts()
    return {b.id: sum(1 for h in candidates
                      if outcomes.get(b.id, {}).get(h.id) == "failed"
                      and b.matches(h))
            for b in playbooks}


def _candidate_hosts():
    """Every host a playbook may be dispatched to at all."""
    from apps.hosts.models import Host

    from vigil import scoping

    return scoping.prime_site_ids(Host.objects.exclude(
        status__in=[Host.Status.PENDING, Host.Status.REJECTED],
    ).exclude(mode="monitor").prefetch_related("tag_rows"))


def _matching_hosts(playbook):
    """Every approved, non-monitor host whose tags this playbook targets."""
    return [h for h in _candidate_hosts() if playbook.matches(h)]


def hosts_failing(playbook):
    """Hosts held back because their last run of *playbook* failed.

    A baseline does not try these again by itself: without that, a broken
    playbook would go to the same host every five minutes for good, and the
    failure that needs looking at would be buried under a thousand identical
    ones. A retry is simply a newer run, and only the newest counts.
    """
    outcomes = last_outcomes(playbook)
    return [h for h in _matching_hosts(playbook)
            if outcomes.get(h.id) == "failed"]
