"""Dispatch logic shared by event and scheduled automations.

Both paths converge on :func:`run_automation`, which resolves the target
host(s), builds the agent steps from the automation's task or playbook, and
creates the same signed-task rows as a manual deploy. Nothing here bypasses
the agent's allowlist — an automation is just an automatic *request*.
"""

from __future__ import annotations

import logging
import secrets

from . import conditions

logger = logging.getLogger("vigil.automations")

_SEVERITY_RANK = {"info": 0, "warning": 1, "critical": 2}


def _build_for(automation, why: list | None = None):
    """What the automation dispatches, built the one way every path builds
    tasks (apps/tasks/dispatch.py), or None if it cannot be built (deleted
    definition, unknown playbook, a step that no longer validates).

    Returns ``(kind, built, risk)``: for a task automation ``built`` is
    ``(params, risk, expires_at, schedule_kwargs)`` — one signed task per
    host; for a playbook automation it is the list from
    ``build_playbook_steps`` — one chain per host. Either way each task keeps
    its own branches, relevant: block and step ids. When it returns None, the
    reason is appended to *why*.
    """
    def nothing(reason: str):
        if why is not None:
            why.append(reason)
        return None

    from apps.playbooks.models import Playbook
    from apps.tasks.dispatch import (build_playbook_steps, highest_risk,
                                     resolve_task_spec, task_params,
                                     task_schedule)

    try:
        if automation.action_kind == automation.ActionKind.PLAYBOOK:
            if automation.playbook_id is None:
                logger.warning("automation %s: playbook missing or deleted", automation.pk)
                return nothing("Its playbook was deleted.")
            playbook = (Playbook.objects.filter(pk=automation.playbook_id)
                        .prefetch_related("steps__definition").first())
            if playbook is None:
                logger.warning("automation %s: playbook %s no longer exists",
                               automation.pk, automation.playbook_id)
                return nothing("Its playbook no longer exists.")
            built = build_playbook_steps(playbook, user=automation.created_by,
                                         inputs=automation.inputs)
            if not built:
                return nothing("Its playbook has no steps to run.")
            return "playbook", built, highest_risk(built)

        # The version this automation was given, unless it auto-syncs.
        definition = automation.effective_task_definition
        if definition is None:
            return nothing("Its task was deleted.")
        spec = resolve_task_spec(definition, user=automation.created_by,
                                 inputs=automation.inputs or {},
                                 params_override=automation.params_override or {})
        params, risk, expires_at = task_params(spec)
        return "task", (params, risk, expires_at, task_schedule(spec)), risk
    except Exception as exc:  # noqa: BLE001 — a broken target must not break the trigger
        logger.warning("automation %s: could not build its task: %s", automation.pk, exc)
        return nothing(f"It could not be built: {exc}")


_NOWHERE = object()


def reach_site(automation):
    """The site *automation* may act in: None for everywhere, a site id, or
    _NOWHERE. A playbook action is bounded by the playbook's site too: a
    global automation running West's playbook reaches West only, because
    West's admins edit those steps; a Lab automation running West's playbook
    reaches nothing."""
    from vigil import scoping

    own = scoping.site_id_of(automation)
    if automation.action_kind != automation.ActionKind.PLAYBOOK or automation.playbook is None:
        return own
    theirs = scoping.site_id_of(automation.playbook)
    if theirs is None:
        return own
    if own is None or own == theirs:
        return theirs
    return _NOWHERE


def reaches(automation, host) -> bool:
    from vigil import scoping

    site = reach_site(automation)
    if site is _NOWHERE:
        return False
    return site is None or scoping.site_id_of(host) == site


def _resolve_hosts(automation, event_host):
    """The hosts *automation* dispatches to, never outside its own site: a
    site's automation reaches only that site's hosts, a global one every
    host (scoping.within_site)."""
    from apps.hosts.models import Host
    from vigil import scoping

    T = automation.Target
    if automation.target in (T.EVENT_HOST, T.HOST):
        if automation.target == T.EVENT_HOST:
            one = event_host
        else:
            one = automation.target_host if automation.target_host_id else None
        return [one] if one is not None and reaches(automation, one) else []

    site = reach_site(automation)
    if site is _NOWHERE:
        return []
    qs = scoping.hosts_in_site(
        Host.objects.exclude(status=Host.Status.PENDING).exclude(
            status=Host.Status.REJECTED).exclude(mode=Host.Mode.MONITOR),
        site)
    if automation.target == T.TAGS:
        # Row ids, not strings — same comparison, encoded once in the row key
        # rather than re-derived at each call site.
        wanted = list(automation.target_tag_rows.values_list("id", flat=True))
        if not wanted:
            return []
        return list(qs.filter(tag_rows__in=wanted).distinct())
    if automation.target == T.HOSTS:
        return list(qs.filter(pk__in=automation.target_hosts))
    return list(qs)  # ALL


def run_automation(automation, *, event_host=None, why: list | None = None,
                   narrow_to=None) -> int:
    """Execute *automation*, returning the number of hosts it dispatched to.
    Never raises — an automation failure must not break the event that fired
    it or the beat loop. When it dispatches nothing, the reason is appended to
    *why*, so Run now can say it instead of "Dispatched to 0 hosts".

    *narrow_to* is a person running it by hand: only hosts they may run tasks
    on are touched (decisions-06 item 4)."""
    def nothing(reason: str) -> int:
        if why is not None:
            why.append(reason)
        return 0

    from apps.playbooks.expansion import including_from

    try:
        site = reach_site(automation)
    except Exception as exc:  # noqa: BLE001 — never raises, like the rest
        logger.exception("automation %s failed to run", automation.pk)
        return nothing(f"It failed: {exc}")
    # Includes in its task may pull in global playbooks or its own reach's.
    with including_from(None if site is _NOWHERE else site):
        return _run_automation(automation, event_host, nothing, narrow_to, why)


def _run_automation(automation, event_host, nothing, narrow_to, why) -> int:
    from django.utils.timezone import now

    from apps.tasks.models import Task, TaskRun

    try:
        # Wave-by-wave dispatch hands off to the rollout machinery entirely:
        # it does its own host selection from wave tags, its own gating and
        # its own history, so none of the direct path below applies.
        if automation.dispatch_mode == automation.DispatchMode.ROLLOUT:
            started = _start_rollout_for(automation, narrow_to=narrow_to)
            return started or nothing("The rollout could not start: no wave matched a host, "
                                      "or the playbook could not be built.")

        target = _build_for(automation, why)
        if not target:
            return 0
        kind, built, risk = target

        # The gate playbooks have and automations did not. `risk` was computed,
        # stamped onto the Task for the record, and never consulted — so an
        # automation attached to a reboot or a run_command fired on its
        # schedule with no confirmation ever having been given for unattended
        # high-risk execution.
        if risk == "high" and not automation.allow_high_risk:
            logger.warning(
                "automation %s wants a high-risk step but allow_high_risk is "
                "off — refusing to dispatch. Turn it on in the automation's "
                "settings, which asks for a TOTP code.", automation.name)
            return nothing("It runs a high-risk step, and this automation does not allow "
                           "high-risk steps. Turn on Allow high-risk in the automation "
                           "itself (the playbook's own setting does not carry over).")
        hosts = _resolve_hosts(automation, event_host)
        if not hosts:
            return nothing(_no_hosts_reason(automation, event_host))
        if narrow_to is not None:
            from apps.tasks.authz import runnable
            hosts = runnable(narrow_to, hosts)
            if not hosts:
                return nothing("None of the hosts it targets are ones you may run tasks on.")
        # A monitor-mode host can't execute; skip it silently.
        hosts = [h for h in hosts if getattr(h, "mode", None) != "monitor"]
        if not hosts:
            return nothing("Every host it targets is in monitor mode, which runs no tasks.")
        created = 0
        label = (automation.playbook.name if automation.action_kind == "playbook"
                 and automation.playbook
                 else (automation.task_definition.name if automation.task_definition else automation.name))
        # Group the dispatch under a run so it shows up in history as one
        # event rather than a scatter of orphan tasks.
        run = TaskRun.objects.create(
            source=TaskRun.Source.AUTOMATION,
            automation=automation,
            playbook=automation.playbook if automation.action_kind == "playbook" else None,
            definition=automation.task_definition,
            name_snapshot=f"{automation.name} → {label}"[:120],
            requested_by=automation.created_by,
            host_count=len(hosts),
            step_count=len(built) if kind == "playbook" else len(built[0]["steps"]),
        )
        for host in hosts:
            if kind == "playbook":
                from apps.tasks.dispatch import create_chain
                create_chain(run, host, built, requested_by=automation.created_by,
                             label=f"automation: {automation.name} → {label}")
            else:
                params, task_risk, expires_at, sched = built
                Task.objects.create(
                    host=host,
                    run=run,
                    requested_by=automation.created_by,
                    step_label=f"automation: {automation.name} → {label}",
                    action="_script",
                    params=params,
                    risk_level=task_risk,
                    state=Task.State.PENDING,
                    expires_at=expires_at,
                    nonce=secrets.token_hex(32),
                    **sched,
                )
            created += 1
        if created:
            automation.last_run = now()
            automation.run_count = (automation.run_count or 0) + created
            automation.save(update_fields=["last_run", "run_count"])
        return created
    except Exception as exc:  # noqa: BLE001
        logger.exception("automation %s failed to run", automation.pk)
        return nothing(f"It failed: {exc}")


def _no_hosts_reason(automation, event_host) -> str:
    if reach_site(automation) is _NOWHERE:
        return ("Its playbook belongs to another site, so it reaches no hosts. Use a global "
                "playbook or one from the automation's own site.")
    T = automation.Target
    if automation.target == T.EVENT_HOST:
        return ("It targets the host that fired the event, and a schedule or "
                "Run now has none. Pick a host, tags or all hosts instead.")
    if automation.target == T.HOST:
        return "Its target host was deleted."
    if automation.target == T.HOSTS:
        return "None of the hosts picked for it is there any more."
    if automation.target == T.TAGS:
        return ("No approved host carries its target tags. Monitor-mode hosts "
                "are never targeted.")
    return "There are no approved hosts outside monitor mode."


def severity_ok(automation, alert) -> bool:
    if not automation.min_severity:
        return True
    have = _SEVERITY_RANK.get(getattr(alert, "severity", ""), 0)
    need = _SEVERITY_RANK.get(automation.min_severity, 0)
    return have >= need


def host_ok(automation, host) -> bool:
    """Scope the trigger to one host. Independent of `target`: an automation
    may watch one host and act on another."""
    if not automation.event_host_id:
        return True
    return host is not None and host.pk == automation.event_host_id


def event_text(payload: dict) -> tuple[str, str]:
    """The (name, description) an event carries, whatever kind of event it is.

    This used to read `alert.rule.name` and `alert.message` and nothing else,
    which meant a text filter on any event *other* than ``alert_sent`` was
    silently ignored — the automation fired regardless of what the operator had
    typed. Every event carries something nameable; this finds it.

    Returns two empty strings when the payload holds nothing recognisable,
    which the caller treats as "no match" rather than "matches everything".
    """
    alert = payload.get("alert")
    if alert is not None:
        rule = getattr(alert, "rule", None)
        return (getattr(rule, "name", "") or "",
                getattr(alert, "message", "") or "")

    insight = payload.get("insight")
    if insight is not None:
        return (getattr(insight, "title", "") or "",
                getattr(insight, "body", None) or getattr(insight, "message", "") or "")

    task = payload.get("task")
    if task is not None:
        return (getattr(task, "step_label", "") or getattr(task, "action", "") or "",
                getattr(task, "result_output", "") or "")

    job = payload.get("job")
    if job is not None:
        profile = getattr(job, "profile", None)
        return (getattr(profile, "name", "") or "rebuild",
                getattr(job, "state", "") or "")

    host = payload.get("host")
    if host is not None:
        return (getattr(host, "hostname", "") or "", "")

    return ("", "")


def _apply_operator(mode, needle: str, haystacks: list, choices) -> bool:
    """Run one match operator over the candidate strings.

    Negative operators are true when the text matches *none* of the fields —
    the intuitive reading of "does not contain", and the safe one: a filter
    meant to exclude something must not let it through because it matched the
    field the operator was not thinking about.
    """
    import re as _re

    lowered = [h.lower() for h in haystacks]

    if mode in (choices.REGEX, choices.NOT_REGEX):
        try:
            pattern = _re.compile(needle, _re.IGNORECASE)
        except _re.error:
            # A malformed pattern must not fire the automation for everything.
            # Refusing to match is the safe reading of "I could not evaluate
            # this filter".
            logger.warning("automation regex %r is invalid; treating as no match",
                           needle)
            return False
        found = any(pattern.search(h) for h in haystacks)
        return not found if mode == choices.NOT_REGEX else found

    # h is the text a rule looks at. The two "not" operators use the same test as
    # their opposite; the answer is turned round below.
    tests = {
        choices.CONTAINS: lambda h: needle in h,
        choices.NOT_CONTAINS: lambda h: needle in h,
        choices.EQUALS: lambda h: h.strip() == needle,
        choices.NOT_EQUALS: lambda h: h.strip() == needle,
        choices.STARTS_WITH: lambda h: h.lstrip().startswith(needle),
        choices.ENDS_WITH: lambda h: h.rstrip().endswith(needle),
    }
    test = tests.get(mode, tests[choices.CONTAINS])
    found = any(test(h) for h in lowered)
    if mode in (choices.NOT_CONTAINS, choices.NOT_EQUALS):
        return not found
    return found


def text_ok(automation, alert, payload: dict | None = None) -> bool:
    """Match the event's name and/or description against the filter.

    Works for every event, not only alerts — see :func:`event_text`. The
    ``alert`` argument is kept so existing callers and tests keep working; when
    a full payload is supplied it takes precedence.

    Case-insensitive, since nobody filtering on "backup" means to be tripped
    up by "Backup".
    """
    needle = (automation.match_text or "").strip().lower()
    if not needle:
        return True

    if payload is None:
        payload = {"alert": alert} if alert is not None else {}
    name, message = event_text(payload)

    F = automation.MatchField
    haystacks = {F.RULE: [name], F.MESSAGE: [message]}
    haystacks[F.ANY] = [name, message]
    fields = haystacks.get(automation.match_field, haystacks[F.ANY])

    return _apply_operator(automation.match_mode, needle, fields,
                           automation.MatchMode)


def tags_ok(automation, host) -> bool:
    if not automation.event_tags:
        return True
    if host is None:
        return False
    # Same unsaved-instance fallback as Playbook.matches — see the note there.
    if automation._state.adding or host._state.adding:
        return bool({str(t).lower() for t in automation.event_tags}
                    & {str(t).lower() for t in (host.tags or [])})
    want = set(automation.event_tag_rows.values_list("id", flat=True))
    if not want:
        return False
    return bool(want & set(host.tag_rows.values_list("id", flat=True)))


def handle_event(event_name: str, payload: dict) -> None:
    """Called by the hook subscriptions. Fan every enabled event-automation
    for this event through its filters, then dispatch.

    Runs in a system scope: an event is raised inside whichever request
    caused it, and an automation on a site that user cannot see must still
    fire. Each automation's own site rules still bound what it targets."""
    from vigil import scoping

    with scoping.system(reason="automation events fire install-wide, whoever raised them"):
        _handle_event(event_name, payload)


def _handle_event(event_name: str, payload: dict) -> None:
    from vigil import scoping

    from .models import Automation

    host = payload.get("host")
    alert = payload.get("alert")
    if alert is not None and host is None:
        host = getattr(alert, "host", None)
    # Conditions can filter on the event name itself, which the payload does
    # not otherwise carry. Copied rather than mutating the caller's dict.
    payload = {**payload, "__event__": event_name}

    autos = Automation.objects.filter(
        enabled=True, trigger=Automation.Trigger.EVENT, event=event_name)
    for auto in autos.select_related("task_definition", "target_host",
                                     "event_rule", "event_host"):
        if alert is not None and not severity_ok(auto, alert):
            continue
        # Specific-rule filter: only fire for that exact alert rule.
        if auto.event_rule_id and getattr(alert, "rule_id", None) != auto.event_rule_id:
            continue
        if not host_ok(auto, host):
            continue
        # A site's automation reacts only to its own site's hosts.
        if host is not None and not reaches(auto, host):
            continue
        if not text_ok(auto, alert, payload):
            continue
        if not tags_ok(auto, host):
            continue
        if not conditions.evaluate(auto, payload):
            continue
        run_automation(auto, event_host=host)


def _rollout_host_ids(automation, narrow_to=None):
    """None for a global automation (every host its waves select); for a
    site's automation, the ids of that site's hosts the active scope allows.
    Run by hand (*narrow_to*), only the hosts that person may run tasks on."""
    from apps.hosts.models import Host
    from vigil import scoping

    sid = reach_site(automation)
    if sid is _NOWHERE:
        return []
    if sid is None and narrow_to is None:
        return None
    hosts = scoping.hosts_in_site(Host.objects.all(), sid)
    if narrow_to is not None:
        from apps.tasks.authz import runnable
        return [str(h.pk) for h in runnable(narrow_to, hosts)]
    return [str(pk) for pk in hosts.values_list("pk", flat=True)]


def _start_rollout_for(automation, narrow_to=None) -> int:
    """Start a staged rollout of the automation's task or playbook.

    Returns 1 when a rollout started, 0 otherwise. Never raises into the
    caller: an automation that cannot roll out (no enabled waves, a deleted
    target) must not take down the event bus with it.
    """
    from apps.tasks.rollout import start_rollout

    # A site's automation rolls out to its own site's hosts only. The rollout
    # stores this allow-list, so every later wave honours it too.
    from vigil import scoping

    host_ids = _rollout_host_ids(automation, narrow_to)
    if host_ids == []:
        return 0
    site = reach_site(automation)
    try:
        if automation.action_kind == automation.ActionKind.PLAYBOOK:
            if automation.playbook is None:
                logger.warning("automation %s: playbook missing, cannot roll out",
                               automation.pk)
                return 0
            start_rollout(playbook=automation.playbook, user=automation.created_by,
                          inputs=automation.inputs, host_ids=host_ids,
                          site_id=site)
        else:
            if automation.task_definition is None:
                logger.warning("automation %s: definition missing, cannot roll out",
                               automation.pk)
                return 0
            start_rollout(automation.effective_task_definition, user=automation.created_by,
                          inputs=automation.inputs, host_ids=host_ids,
                          site_id=site)
    except ValueError as exc:
        logger.warning("automation %s: rollout refused: %s", automation.pk, exc)
        return 0
    return 1
