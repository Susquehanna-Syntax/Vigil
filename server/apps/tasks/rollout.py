"""Staged rollout engine: the advance/halt brain for ``PatchRollout``.

Pure-ish over database state so it can be called from the beat task, from a
task-result webhook, and from tests. The one clock read goes through
``_now()`` so tests can patch the validation window without sleeping.
"""

import logging
import secrets
import uuid
from datetime import timedelta

from django.db import transaction
from django.utils.timezone import now

from .models import (
    PatchWave,
    PatchRollout,
    Task,
    TaskRun,
    rollout_wave_plan,
)
from .spec import SpecError, _deploy_params, parse_and_validate, resolve_inputs

logger = logging.getLogger(__name__)

# Terminal failure states: the task ran (or was given up on) and did not
# succeed. SKIPPED, COMPLETED and NOT_APPLICABLE are non-failure terminals.
FAILURE_STATES = (
    Task.State.FAILED,
    Task.State.EXPIRED,
    Task.State.REJECTED,
)
TERMINAL_STATES = (
    Task.State.COMPLETED,
    Task.State.SKIPPED,
    Task.State.NOT_APPLICABLE,
) + FAILURE_STATES


def _now():
    return now()


def _waves_in_group(group_tag, site_id=None):
    """Enabled waves on one ladder, or all of them when no ladder is named.

    Matched against the tag rows rather than the strings, so it folds case the
    same way every other tag comparison in Vigil does.

    Per site (S1 04h): a site's rollout (*site_id*) walks that site's waves on
    the ladder when it has any, else the global ones; a fleet-wide rollout
    walks the global waves only. One ladder is never a mix of the two, so its
    order stays the one its owners set.
    """
    qs = PatchWave.objects.filter(enabled=True)
    tag = (group_tag or "").strip()
    if tag:
        qs = qs.filter(group_tag_rows__key=tag.lower()).distinct()
    if site_id is not None:
        own = qs.filter(site_id=site_id)
        if own.exists():
            return own
    return qs.filter(site_id__isnull=True)


def _first_enabled_wave(group_tag="", site_id=None):
    return _waves_in_group(group_tag, site_id).order_by("order", "id").first()


def _next_enabled_wave(after_order, group_tag="", site_id=None):
    return (_waves_in_group(group_tag, site_id)
            .filter(order__gt=after_order)
            .order_by("order", "id")
            .first())


def _validate_definition(definition, inputs=None) -> dict:
    """Prove the definition can be dispatched with *inputs*.

    A rollout runs unattended across waves; a definition with required
    inputs the caller did not supply has no value to fill them with, so it is
    refused at start rather than discovered mid-rollout. Returns the resolved
    spec.
    """
    from apps.playbooks.expansion import PlaybookExpandError

    from .dispatch import resolve_task_spec
    try:
        # Re-derived on every wave, so a later wave carries any used tasks'
        # steps as they are when that wave is dispatched.
        return resolve_task_spec(definition, user=definition.owner,
                                 inputs=inputs or {})
    except (SpecError, PlaybookExpandError) as exc:
        raise ValueError(f"definition {definition.name!r} cannot roll out: {exc}") from exc


def _playbook_spec(playbook, inputs=None) -> dict:
    """A one-action spec that expands into the playbook's steps.

    `expand_actions` already inlines a `type: playbook` action, with cycle
    detection and a depth limit, so rolling out a playbook needs no separate
    expansion path — it reuses the same composition the task editor uses.
    The rollout's input values ride along as the action's ``inputs``.
    """
    params: dict = {"name": playbook.name}
    if inputs:
        params["inputs"] = inputs
    return {
        "name": playbook.name,
        "risk": "high" if playbook.allow_high_risk else "standard",
        "actions": [{"type": "playbook", "params": params}],
    }


def _hunt_text_step_ids(steps_payload: list[dict]) -> list[str]:
    """The ids of hunt_content steps whose return is text — the ones that
    carry matched text off the host and so get audit-logged on Business."""
    return [
        step["id"]
        for step in steps_payload
        if step.get("action") == "hunt_content"
        and str((step.get("params") or {}).get("return") or "lines").lower()
        == "text"
    ]


def _emit_hunt_text_requested(run, actor, step_ids: list[str]) -> None:
    """Notify Business (and only Business) that a text-carrying hunt went out.

    Emitted right after the run is created. On Free there is no subscriber,
    so this is a no-op.
    """
    from vigil import hooks

    hooks.emit("hunt_text_requested", run=run, actor=actor, step_ids=step_ids)


def rollout_spec(rollout, inputs=None) -> dict:
    """Re-derive the spec for a rollout, whichever target it carries.

    Called on every wave advance, not just at start — a playbook rollout has no
    `definition`, so anything that reaches for `rollout.definition` directly
    breaks on wave 2 rather than wave 1, which is a nasty place to find out.
    The rollout's stored input values ride along: for a playbook as the action's
    ``inputs`` (the expansion resolves the playbook's inputs with them), for a
    task as the values ``resolve_task_spec`` substitutes.
    """
    from apps.playbooks.expansion import including_from

    if inputs is None:
        inputs = rollout.inputs or {}
    with including_from(rollout.site_id):
        if rollout.action_kind == PatchRollout.ActionKind.PLAYBOOK:
            if rollout.playbook is None:
                raise ValueError("rollout's playbook no longer exists")
            return _playbook_spec(rollout.playbook, inputs)
        if rollout.definition is None:
            raise ValueError("rollout's task definition no longer exists")
        # Every wave runs the version the rollout started with (pinning.py).
        from .pinning import effective
        return _validate_definition(
            effective(rollout.definition, rollout.definition_snapshot, False), inputs)


def start_rollout(
    definition=None,
    user=None,
    failure_threshold_pct: int = 10,
    min_results_before_halt: int = 3,
    playbook=None,
    wave_group_tag="",
    host_ids=None,
    inputs=None,
    site_id=None,
) -> PatchRollout:
    """Create a rollout and dispatch its first wave.

    *inputs* are the caller's values for the target's own inputs; they are
    validated up front, so a rollout never starts on inputs it cannot fill.

    Raises ``ValueError`` when no enabled wave exists, the definition
    cannot be dispatched without operator inputs, or the gate settings are
    out of range.
    """
    if not 0 <= failure_threshold_pct <= 100:
        raise ValueError("failure_threshold_pct must be between 0 and 100")
    if min_results_before_halt < 1:
        raise ValueError("min_results_before_halt must be at least 1")
    wave_group_tag = (wave_group_tag or "").strip()
    if (definition is None) == (playbook is None):
        raise ValueError("a rollout needs exactly one of a definition or a playbook")
    if inputs is not None and not isinstance(inputs, dict):
        raise ValueError("inputs must be a mapping of input id to value")
    inputs = inputs or {}

    from apps.playbooks.expansion import including_from
    from vigil.scoping import site_id_of
    if playbook is not None and (theirs := site_id_of(playbook)) is not None:
        # A site's playbook rolls out to that site's hosts only: its admins
        # edit its steps (S1 04e).
        if site_id is not None and site_id != theirs:
            raise ValueError("that playbook belongs to another site")
        site_id = theirs
    if _first_enabled_wave(wave_group_tag, site_id) is None:
        raise ValueError(
            f"no enabled patch waves tagged {wave_group_tag!r}"
            if wave_group_tag else "no enabled patch waves")
    with including_from(site_id):
        return _start_rollout(definition, user, failure_threshold_pct, min_results_before_halt,
                              playbook, wave_group_tag, host_ids, inputs, site_id)


def _start_rollout(definition, user, failure_threshold_pct, min_results_before_halt,
                   playbook, wave_group_tag, host_ids, inputs, site_id) -> PatchRollout:
    if playbook is not None:
        # Deliberately no auto_enroll check. That flag governs unattended
        # enrolment; a rollout is the opposite — someone chose this playbook
        # and is staging it wave by wave. Refusing here made the recommended
        # path impossible for the recommended configuration.
        # Values are checked here, before a row exists: a rollout that starts
        # and then cannot dispatch would sit running with no wave in flight.
        from apps.playbooks.inputs import playbook_values
        playbook_values(playbook, inputs)
        spec = _playbook_spec(playbook, inputs)
    else:
        spec = _validate_definition(definition, inputs)

    ts = _now()
    from .pinning import snapshot
    rollout = PatchRollout.objects.create(
        definition=definition,
        # Pinned for the rollout's life: later waves run what wave 1 ran.
        definition_snapshot=snapshot(definition),
        playbook=playbook,
        action_kind=(PatchRollout.ActionKind.PLAYBOOK if playbook is not None
                     else PatchRollout.ActionKind.TASK),
        state=PatchRollout.State.RUNNING,
        wave_group_tag=wave_group_tag,
        inputs=inputs or {},
        host_ids=[str(h) for h in host_ids] if host_ids is not None else None,
        site_id=site_id,
        current_wave=_first_enabled_wave(wave_group_tag, site_id),
        failure_threshold_pct=failure_threshold_pct,
        min_results_before_halt=min_results_before_halt,
        started_at=ts,
        wave_started_at=ts,
        created_by=user,
    )
    with transaction.atomic():
        _dispatch_wave(rollout, spec)
    return rollout


def _batch_group_tags(group_tags) -> list[str]:
    """The request's ladders, cleaned: stripped, non-empty, de-duplicated
    case-insensitively, first spelling kept and order preserved."""
    tags: list[str] = []
    seen: set[str] = set()
    for raw in group_tags or ():
        tag = str(raw).strip()
        if not tag or tag.lower() in seen:
            continue
        seen.add(tag.lower())
        tags.append(tag)
    if len(tags) < 2:
        raise ValueError("a parallel rollout needs at least two wave groups")
    if len(tags) > 12:
        raise ValueError("a parallel rollout takes at most 12 wave groups")
    return tags


def _batch_host_plan(tags: list[str], host_ids) -> "dict[str, list[str]]":
    """Hosts per ladder, each host on exactly one.

    Each ladder's plan is its own — the same one its waves walk — so a host
    an earlier wave of the ladder claimed never shows up twice, and a wave of
    another ladder claims nothing from it. A host tagged into two ladders
    goes to the **first listed** group only.
    """
    wanted = ({str(h).strip().lower() for h in host_ids}
              if host_ids is not None else None)
    taken: set[str] = set()
    per_tag: dict[str, list[str]] = {}
    for tag in tags:
        waves = list(_waves_in_group(tag).order_by("order", "id"))
        plan = rollout_wave_plan(waves)
        hosts: list[str] = []
        for wave in waves:
            for host_id in plan.get(wave.id, []):
                host = str(host_id)
                low = host.lower()
                if low in taken or (wanted is not None and low not in wanted):
                    continue
                taken.add(low)
                hosts.append(host)
        per_tag[tag] = hosts
    return per_tag


def start_rollout_batch(
    definition=None,
    user=None,
    failure_threshold_pct: int = 10,
    min_results_before_halt: int = 3,
    playbook=None,
    group_tags=(),
    host_ids=None,
    inputs=None,
) -> list[PatchRollout]:
    """Start one rollout per wave group, all at once, sharing a ``batch`` id.

    Every host the request could reach ends up in exactly one of them: a
    machine tagged into two ladders belongs to the first listed group, so
    parallel ladders never send the same task twice.

    Raises ``ValueError`` before anything is created when fewer than two (or
    more than twelve) distinct groups are named, when one of them has no
    enabled wave, or when none of them has a machine to send this to.
    """
    tags = _batch_group_tags(group_tags)
    for tag in tags:
        if _first_enabled_wave(tag) is None:
            raise ValueError(f"no enabled patch waves tagged {tag!r}")

    per_tag = _batch_host_plan(tags, host_ids)
    kept = [(tag, hosts) for tag, hosts in per_tag.items() if hosts]
    if not kept:
        raise ValueError("none of those groups has a machine to send this to")

    batch = uuid.uuid4()
    with transaction.atomic():
        rollouts = []
        for tag, hosts in kept:
            rollout = start_rollout(
                definition,
                user=user,
                failure_threshold_pct=failure_threshold_pct,
                min_results_before_halt=min_results_before_halt,
                playbook=playbook,
                wave_group_tag=tag,
                host_ids=hosts,
                inputs=inputs,
            )
            rollout.batch = batch
            rollout.save(update_fields=["batch"])
            rollouts.append(rollout)
    return rollouts


def _dispatch_wave(rollout: PatchRollout, spec: dict) -> int:
    """Dispatch one task per wave host and open a TaskRun for them.

    Hosts come from the ladder's cross-wave plan, not the raw wave membership:
    a host tagged into two of its waves belongs to the earliest only, so this
    wave must not re-claim it. Must run inside a transaction that holds
    the rollout row lock (see ``evaluate_rollout``) — otherwise two beat
    ticks can both pass the "no run yet for this wave" check and dispatch
    the same wave twice. An empty wave still opens a run (zero hosts):
    the gate then sees 0/0, passes, validates, and advances.
    Returns the number of tasks created.
    """
    from apps.hosts.models import Host

    # The ladder's own plan: a wave of another ladder claims no host from it.
    plan = rollout_wave_plan(
        list(_waves_in_group(rollout.wave_group_tag, rollout.site_id).order_by("order", "id"))
    )
    host_ids = plan.get(rollout.current_wave.id, [])
    if rollout.host_ids is not None:
        allowed = set(rollout.host_ids)
        host_ids = [h for h in host_ids if str(h) in allowed]
    from vigil import scoping
    hosts = list(scoping.hosts_in_site(Host.objects.filter(id__in=host_ids), rollout.site_id))

    from .dispatch import build_playbook_steps, create_chain, task_params

    if rollout.action_kind == PatchRollout.ActionKind.PLAYBOOK:
        # A playbook rollout runs each playbook step as its own signed task,
        # chained per host — the same as any other playbook dispatch.
        built = build_playbook_steps(rollout.playbook, user=rollout.created_by,
                                     inputs=rollout.inputs or {})
        if not built:
            raise ValueError("playbook has no steps")
        run = TaskRun.objects.create(
            definition=None,
            name_snapshot=rollout.target_name,
            requested_by=rollout.created_by,
            rollout=rollout,
            wave=rollout.current_wave,
            host_count=len(hosts),
            step_count=len(built),
            state=TaskRun.State.RUNNING,
        )
        steps_payload = []
        for host in hosts:
            create_chain(run, host, built, requested_by=rollout.created_by,
                         label=rollout.target_name)
        for _step, params, _risk, _expires in built:
            steps_payload.extend(params["steps"])
    else:
        params, risk, expires_at = task_params(spec)
        steps_payload = params["steps"]
        schedule_snapshot = spec.get("schedule") or {}
        retry_cfg = (spec.get("on_failure") or {}).get("retry") or {}
        max_retries = int(retry_cfg.get("attempts", 0))
        retry_delay = int(retry_cfg.get("delay_seconds", 0))

        run = TaskRun.objects.create(
            definition=rollout.definition,
            name_snapshot=rollout.target_name,
            requested_by=rollout.created_by,
            rollout=rollout,
            wave=rollout.current_wave,
            host_count=len(hosts),
            step_count=len(steps_payload),
            state=TaskRun.State.RUNNING,
        )
        for host in hosts:
            Task.objects.create(
                host=host,
                requested_by=rollout.created_by,
                run=run,
                step_order=0,
                step_label=rollout.target_name,
                action="_script",
                params=params,
                risk_level=risk,
                state=Task.State.PENDING,
                expires_at=expires_at,
                nonce=secrets.token_hex(32),
                schedule=schedule_snapshot,
                max_retries=max_retries,
                retry_delay_seconds=retry_delay,
            )
    text_steps = _hunt_text_step_ids(steps_payload)
    if text_steps:
        _emit_hunt_text_requested(run, rollout.created_by, text_steps)
    return len(hosts)


def _wave_stats(rollout: PatchRollout) -> dict:
    """total / reported / not_applicable / failed over the tasks dispatched
    for the *current* wave only (all its runs — a resumed wave keeps its
    history). Earlier waves' results must not bleed into this wave's failure
    gate. A host is not-applicable when every task on it was not applicable —
    same reading as ``summary.run_outcome``: neither a pass nor a failure."""
    # Counted per host, not per task: a playbook rollout gives each host a
    # chain of tasks, and a host has reported only when its whole chain is
    # done — and failed if any task in it failed.
    per_host: dict = {}
    for host_id, state, on_failure in Task.objects.filter(
        run__rollout=rollout, run__wave=rollout.current_wave,
    ).values_list("host_id", "state", "on_failure"):
        if on_failure == "continue" and state in FAILURE_STATES:
            state = Task.State.COMPLETED  # handled by the playbook
        per_host.setdefault(host_id, set()).add(state)
    total = len(per_host)
    reported = sum(1 for states in per_host.values() if states <= set(TERMINAL_STATES))
    not_applicable = sum(
        1 for states in per_host.values() if states == {Task.State.NOT_APPLICABLE}
    )
    failed = sum(1 for states in per_host.values() if states & set(FAILURE_STATES))
    return {
        "total": total,
        "reported": reported,
        "not_applicable": not_applicable,
        "failed": failed,
    }


def evaluate_rollout(rollout: PatchRollout) -> None:
    """Advance one rollout one step, or halt it.

    Safe to call concurrently: the evaluation runs under
    ``select_for_update`` on the rollout row, so two beat ticks cannot both
    advance the same rollout and double-dispatch a wave.
    """
    if rollout.state not in (
        PatchRollout.State.RUNNING,
        PatchRollout.State.VALIDATING,
    ):
        return

    with transaction.atomic():
        fresh = PatchRollout.objects.select_for_update().filter(pk=rollout.pk).first()
        if fresh is None:
            return
        if fresh.state not in (
            PatchRollout.State.RUNNING,
            PatchRollout.State.VALIDATING,
        ):
            return
        _evaluate_locked(fresh)


def _evaluate_locked(rollout: PatchRollout) -> None:
    """The state machine. Caller holds the row lock (or is a test)."""
    wave = rollout.current_wave
    if wave is None:
        return

    # 2. Gather the tasks dispatched for the current wave.
    stats = _wave_stats(rollout)

    # 3. Wave incomplete — some task is still pending / dispatched /
    # executing. Wait for the agents to report.
    if stats["total"] - stats["reported"] > 0:
        return

    # 4. + 5. Failure gate, over completed (terminal) tasks only.
    # Not-applicable hosts are left out of the denominator — they were never
    # candidates for this playbook, the same reading as summary.run_outcome.
    total = stats["reported"] - stats["not_applicable"]
    failed = stats["failed"]
    pct = (failed * 100) / total if total else 0.0
    if total >= rollout.min_results_before_halt and pct > rollout.failure_threshold_pct:
        # STRICTLY greater than, deliberately: a threshold of 10 with
        # exactly 10% failures proceeds. Do not "fix" this to >= — that
        # would halt rollouts right at the threshold.
        _halt(
            rollout,
            f"wave {wave.name}: {failed}/{total} tasks failed "
            f"({pct:.1f}%) exceeds the {rollout.failure_threshold_pct}% "
            f"failure threshold",
        )
        return

    # 6. The wave passed — validation before the next one may start.
    if rollout.wave_started_at is not None and wave.validation_hours:
        validation_until = rollout.wave_started_at + timedelta(hours=wave.validation_hours)
        if _now() < validation_until:
            if rollout.state != PatchRollout.State.VALIDATING:
                rollout.state = PatchRollout.State.VALIDATING
                rollout.save(update_fields=["state"])
            return

    # 7. Soaked — find the next enabled wave, dispatch, keep running.
    nxt = _next_enabled_wave(wave.order, rollout.wave_group_tag, rollout.site_id)
    if nxt is None:
        rollout.state = PatchRollout.State.COMPLETED
        rollout.finished_at = _now()
        rollout.save(update_fields=["state", "finished_at"])
        return

    rollout.current_wave = nxt
    rollout.wave_started_at = _now()
    rollout.state = PatchRollout.State.RUNNING
    rollout.save(update_fields=["current_wave", "wave_started_at", "state"])
    try:
        spec = rollout_spec(rollout)
        _dispatch_wave(rollout, spec)
    except ValueError as exc:
        # The definition was valid at start; a failure here means the
        # definition changed under the rollout. Halt loudly rather than
        # silently stop covering the fleet.
        _halt(rollout, f"dispatch failed for wave {nxt.name}: {exc}")


def _halt(rollout: PatchRollout, reason: str) -> None:
    rollout.state = PatchRollout.State.HALTED
    rollout.halted_reason = reason
    rollout.save(update_fields=["state", "halted_reason"])


def halt_rollout(rollout: PatchRollout, user=None, reason: str = "") -> None:
    """Operator stop: halt now. Only pending/running/validating can halt —
    a completed or cancelled rollout is already finished."""
    if rollout.state not in (
        PatchRollout.State.PENDING,
        PatchRollout.State.RUNNING,
        PatchRollout.State.VALIDATING,
    ):
        raise ValueError("rollout is not active")
    rollout.state = PatchRollout.State.HALTED
    rollout.halted_reason = reason or "halted by operator"
    rollout.halted_by = user
    rollout.save(update_fields=["state", "halted_reason", "halted_by"])


def halt_batch(batch, user=None, reason: str = "") -> int:
    """Halt every still-active rollout in one batch. Returns how many.

    TOTP codes are single-use, so halting a batch of rollouts has to be one
    request — that is the whole reason this exists.
    """
    with transaction.atomic():
        rollouts = [
            r for r in PatchRollout.objects.filter(batch=batch)
            if r.state in (
                PatchRollout.State.PENDING,
                PatchRollout.State.RUNNING,
                PatchRollout.State.VALIDATING,
            )
        ]
        for rollout in rollouts:
            halt_rollout(rollout, user=user, reason=reason)
    if not rollouts:
        raise ValueError("nothing in that batch is running")
    return len(rollouts)


def skip_validation(rollout: PatchRollout, user=None) -> None:
    """End the current wave's validation window now and advance.

    The window exists so a slow-burn failure has time to surface. Skipping it
    is a judgement call an operator is entitled to make — they watched the
    wave and are satisfied — so this backdates `wave_started_at` past the
    window rather than bypassing the gate. The failure gate still applies:
    a wave that failed its threshold stays halted and this does nothing for it.
    """
    if rollout.state != PatchRollout.State.VALIDATING:
        raise ValueError("this rollout is not in a validation window")
    wave = rollout.current_wave
    hours = wave.validation_hours if wave else 0
    # Backdate rather than special-case the evaluator: every other caller
    # keeps reading one rule for "has the window elapsed".
    rollout.wave_started_at = _now() - timedelta(hours=hours + 1)
    rollout.save(update_fields=["wave_started_at"])
    evaluate_rollout(rollout)


def _reset_for_retry(task: Task) -> None:
    """Wipe a terminal task's dispatch trail so it can be run again."""
    task.nonce = secrets.token_hex(32)
    task.signature = ""
    task.dispatched_at = None
    task.completed_at = None
    task.not_before = None
    prior = (task.result_output or "").rstrip()
    task.result_output = f"{prior}\n[rolled back for retry after resume]".strip()
    task.save(update_fields=[
        "state", "nonce", "signature", "dispatched_at", "completed_at",
        "not_before", "result_output",
    ])


def resume_rollout(rollout: PatchRollout, user=None) -> None:
    """Clear a halt and restart the current wave.

    Failed / rejected / expired tasks on the wave are reset to PENDING with
    fresh nonces so the agents retry them; tasks that were dispatched but
    never reported are left alone (the expiry sweep handles those). The
    gate re-evaluates over the whole wave on the next tick.

    A playbook wave gives each host a chain of per-step tasks, and one failure
    rejects every step after it (issue #116). Retrying only the head — which is
    all a task rollout has — left those rejections behind: once the retry
    succeeded there was nothing BLOCKED to release, the host still counted as
    failed, and the gate halted again. So on a chain the first failed step goes
    back to pending and every failed step after it back to blocked; steps that
    completed were run and are not run twice. When the retry finishes, the
    normal chain walk (``_advance_run_sequence``) releases the next step and
    judges its branch guard. A task rollout retries its one task per host, as
    before.
    """
    if rollout.state != PatchRollout.State.HALTED:
        raise ValueError("rollout is not halted")
    if rollout.current_wave is None:
        raise ValueError("rollout has no current wave to resume")

    wave_tasks = list(Task.objects.filter(
        run__rollout=rollout, run__wave=rollout.current_wave))
    # One host's tasks in chain order. A task rollout has exactly one per host;
    # a playbook rollout chains several, and only one run can be in flight on a
    # wave. UUID primary keys are not comparable, so the host id goes through
    # str() to keep the sort total.
    wave_tasks.sort(key=lambda t: (str(t.host_id), t.step_order))
    chains: list[list[Task]] = []
    for task in wave_tasks:
        if not chains or (task.run_id, task.host_id) != (
                chains[-1][0].run_id, chains[-1][0].host_id):
            chains.append([])
        chains[-1].append(task)

    for chain in chains:
        if not any(t.state in FAILURE_STATES for t in chain):
            continue
        # A host mid-flight on its chain (a step dispatched or executing) has
        # work still in motion and is left alone: that result ends the chain one
        # way or the other, which is what stopped it here.
        if any(t.state in (Task.State.DISPATCHED, Task.State.EXECUTING)
               for t in chain):
            continue
        # What an agent runs again: the first failed step. Steps before it
        # that completed were run and are not run a second time.
        retry = next(i for i, t in enumerate(chain) if t.state in FAILURE_STATES)
        for index, task in enumerate(chain):
            if task.state not in FAILURE_STATES:
                continue
            # Only that step goes back to pending. Every later one is blocked
            # again; the chain walk releases them one at a time as the retry
            # and its successors finish. (Releasing here would put a second
            # step of the same chain in flight beside the retry.)
            task.state = Task.State.PENDING if index == retry else Task.State.BLOCKED
            _reset_for_retry(task)

    rollout.state = PatchRollout.State.RUNNING
    rollout.halted_reason = ""
    rollout.resumed_by = user
    rollout.save(update_fields=["state", "halted_reason", "resumed_by"])
