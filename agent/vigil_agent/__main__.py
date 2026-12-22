"""Vigil agent entry point.

Usage:
    python -m vigil_agent                          # default config search
    python -m vigil_agent -c /etc/vigil/agent.yml  # explicit config path
"""

import argparse
import json
import logging
import os
import re
import signal
import sys
import threading
import time
from datetime import datetime, timedelta, timezone
from pathlib import Path

from . import (
    backup_watch,
    client,
    collector,
    discovery,
    failover,
    features,
    netmap,
    outbox,
    procenv,
    sessions,
    software,
    update_guard,
    verify,
    windows_update,
)
from .config import load_config
from .executor import execute_action
from .logship import Shipper
from .logship.state import CursorStore
from .nonce_store import MAX_FUTURE_SECONDS, NonceStore
from .poller import Poller
from .runtime import TaskRuntime
from .verify import KeyMismatchError
from .volumes import worker as volume_worker

logger = logging.getLogger("vigil")

_shutdown = False


def _handle_signal(signum, _frame):
    global _shutdown
    logger.info("Received signal %s, shutting down gracefully", signum)
    _shutdown = True


def request_shutdown() -> None:
    """Ask the check-in loop to stop after its current cycle.

    The Windows service host has no signal to send — SvcStop calls this, which
    is the same path SIGTERM takes on Linux.
    """
    global _shutdown
    logger.info("Shutdown requested, finishing current cycle")
    _shutdown = True


#: A check-in task the agent cannot read is refused rather than failed: `failed`
#: counts against a rollout's failure budget and reads to an operator as work that
#: went wrong, and this task was never run. The server marks tasks DISPATCHED as
#: it sends them, so one left unread in a reply would sit unseen until the expiry
#: sweep — which is why the entries after it must not be skipped with it.
MALFORMED_TASK = "Task is malformed: %s"


def _task_id(entry) -> str | None:
    """The id to log or report an entry by, whether or not it is a task."""
    return entry.get("id") if isinstance(entry, dict) else None


def _field_problem(task: dict, field: str) -> str | None:
    """Why ``task[field]`` cannot be used as text, or None when it can."""
    value = task.get(field)
    if value is None:
        return f"no {field}"
    if not isinstance(value, str) or not value:
        return f"{field} is not text"
    return None


def _malformed_reason(task) -> str | None:
    """Why this check-in entry cannot even be reported against, or None. `id` is
    what a result is keyed by; the nonce is checked later, after the mode and
    key gates, so those still give their own clearer refusal."""
    if not isinstance(task, dict):
        return "the entry is not a task object"
    return _field_problem(task, "id")


def _reject_unreadable(config, task, reason: str) -> None:
    """Tell the server that a check-in task will not run. The result endpoint keys
    by task id, so an entry without one has nothing to settle — only the expiry
    sweep will close that row."""
    task_id = _task_id(task)
    if not isinstance(task_id, str) or not task_id:
        logger.warning("Nothing to report a malformed task against: %s", reason)
        return
    _report_rejected(config, {"id": task_id}, MALFORMED_TASK % reason)


def _process_tasks(tasks, config, nonce_store: NonceStore, verify_key,
                   pq_key=None) -> None:
    """Process tasks received from the server.

    Each entry stands on its own, reported against whatever it carries; one the
    agent cannot read must not cost the entries after it their only chance to
    run."""
    for task in tasks:
        reason = _malformed_reason(task)
        if reason is not None:
            logger.warning("Check-in task %s is malformed: %s", _task_id(task), reason)
            _reject_unreadable(config, task, reason)
            continue
        try:
            _process_task(task, config, nonce_store, verify_key, pq_key)
        except Exception as exc:
            # Nothing the entry holds should get this far — params of a shape an
            # action cannot take, say. It ends this entry, not the batch.
            logger.exception("Could not process task %s", _task_id(task))
            _reject_unreadable(config, task, str(exc))


def _process_task(task: dict, config, nonce_store: NonceStore, verify_key,
                  pq_key=None) -> None:
    """Process one readable task: its id is there to report against, and its
    nonce is there for the replay check."""
    if config.mode == "monitor":
        # Reject explicitly rather than silently dropping — otherwise tasks sit
        # in DISPATCHED forever on the server and the operator has no idea why.
        logger.info(
            "Monitor mode — rejecting task %s (%s)",
            task.get("id"), task.get("action"),
        )
        _report_rejected(
            config, task,
            "Agent is in monitor mode — task execution disabled in agent config",
        )
        return

    if _privilege_mismatch(config):
        # Better one clear rejection now than the task dying on Errno 30
        # halfway through a write (QA-08).
        _report_rejected(config, task, PRIVILEGE_MISMATCH.format(mode=config.mode))
        return

    if verify_key is None:
        logger.warning(
            "No pinned public key — cannot verify task signature. Rejecting task %s",
            task.get("id"),
        )
        _report_rejected(config, task, "No public key available for signature verification")
        return

    # The nonce is what the replay check needs, and it cannot be left to the
    # signature check, which fills in a missing one and accepts a null.
    problem = _field_problem(task, "nonce")
    if problem is not None:
        logger.warning("Check-in task %s is malformed: %s", task["id"], problem)
        _reject_unreadable(config, task, problem)
        return

    task_id = task["id"]
    action = task.get("action", "")
    nonce = task["nonce"]
    # An action with no inputs arrives with params null (`Task.params` is a
    # nullable JSONField), and runs with none.
    params = task.get("params") or {}

    # Replay protection comes first: the nonce is inside the signed payload, so a
    # task whose nonce has never been seen must not run on that signature alone.
    if nonce_store.seen(nonce):
        logger.warning("Task %s has replayed nonce — rejecting", task_id)
        _report_rejected(config, task, "Replayed nonce")
        return

    # Signature (SEC-4): the dispatch time the TTL is measured from is inside the
    # v2 signature, so it is only worth reading once verified.
    if not verify.verify_task_signature(task, verify_key, config.agent_token, pq_key):
        logger.warning("Task %s failed signature verification — rejecting", task_id)
        _report_rejected(config, task, "Invalid signature")
        return

    # TTL — bounded against when the SERVER dispatched the task, not when it was
    # created: a task can wait days for a schedule window. The time is signed, so
    # it cannot be restarted by whoever relays the task, and a missing or
    # unreadable one is refused rather than skipped.
    ttl = task.get("ttl_seconds", 300)
    try:
        ref = datetime.fromisoformat(task["dispatched_at"])
        if ref.tzinfo is None:
            ref = ref.replace(tzinfo=timezone.utc)
    except (KeyError, ValueError, TypeError):
        logger.warning("Task %s has no valid dispatch time — rejecting", task_id)
        _report_rejected(config, task, "Task has no valid dispatch time")
        nonce_store.record(nonce, ttl)
        return
    sent = ref.timestamp()

    # A dispatch time well past this host's clock is refused; small skew between
    # hosts is normal. The nonce is kept for as long as the signed dispatch time
    # could keep the task unexpired.
    if ref > datetime.now(timezone.utc) + timedelta(seconds=MAX_FUTURE_SECONDS):
        logger.warning("Task %s dispatch time is ahead of this host's clock — rejecting", task_id)
        _report_rejected(config, task, "Task dispatch time is ahead of this host's clock")
        nonce_store.record(nonce, ttl, sent)
        return

    if datetime.now(timezone.utc) > ref + timedelta(seconds=ttl):
        logger.warning("Task %s has expired (TTL %ds) — rejecting", task_id, ttl)
        _report_rejected(config, task, f"Task expired (TTL {ttl}s)")
        nonce_store.record(nonce, ttl, sent)
        return

    # Execution — the agent validates each action against its own local
    # config.  The server sends the script; we decide what's allowed.
    nonce_store.record(nonce, ttl, sent)

    if isinstance(params.get("steps"), list):
        # ── Multi-step script ───────────────────────────────────────────
        # The full script was sent as a single signed payload.  The
        # TaskRuntime calls execute_action() per step, which checks
        # the local allowlist each time.  Same safety net as the
        # single-action path below — an unexpected exception must
        # report `failed` rather than leave the task DISPATCHED on
        # the server forever.
        try:
            _execute_script_task(task_id, params, config, task)
        except Exception as exc:
            logger.exception("Script task %s crashed", task_id)
            _report_failed(config, task, f"Agent error: {exc}")
    else:
        # ── Single-action task (legacy / quick-action) ──────────────────
        try:
            output = execute_action(action, params, config)
            logger.info("Task %s (%s) completed", task_id, action)
            _report_completed(config, task, output)
        except ValueError as exc:
            logger.warning("Task %s (%s) rejected: %s", task_id, action, exc)
            _report_rejected(config, task, str(exc))
        except Exception as exc:
            logger.error("Task %s (%s) failed: %s", task_id, action, exc)
            _report_failed(config, task, str(exc))


def _branch_guards(flow) -> dict[str, tuple[str, str]]:
    """Turn a signed ``flow`` tree into a guard expression per step id.

    A branch condition may only name steps earlier in the document than the
    branch, and nothing inside a branch can change an earlier step's result,
    so re-evaluating the condition at each step of the branch gives the same
    answer as evaluating it once.  A step in a ``then`` gets the condition
    parenthesised; in an ``else``, ``not (C)``; nested branches join with
    `` and ``.  Steps outside any branch are absent from the map.
    """
    guards: dict[str, tuple[str, str]] = {}

    def walk(nodes, conds: list[tuple[str, str, str]]) -> None:
        for node in nodes:
            if "step" in node:
                if conds:
                    guard = " and ".join(
                        f"not ({c})" if side == "else" else f"({c})"
                        for _, side, c in conds
                    )
                    path = ".".join(f"{b}.{side}" for b, side, _ in conds)
                    guards[node["step"]] = (guard, path)
                continue
            walk(node.get("then", []), conds + [(node["id"], "then", node["if"])])
            walk(node.get("else", []), conds + [(node["id"], "else", node["if"])])

    walk(list(flow), [])
    return guards


def _relevant_holds(node, counts: dict[str, bool]) -> bool:
    """Fold a normalised ``relevant:`` tree against probe outcomes.

    ``all`` = every item holds, ``any`` = at least one holds, ``not`` = none
    holds; a probe item holds when its hunt's count was non-zero.
    """
    if "probe" in node:
        return counts.get(node["probe"]["id"], False)
    op = node["op"]
    if op == "all":
        return all(_relevant_holds(item, counts) for item in node["items"])
    if op == "any":
        return any(_relevant_holds(item, counts) for item in node["items"])
    return not any(_relevant_holds(item, counts) for item in node["items"])


def _probe_id_num(probe_id: str) -> int:
    try:
        return int(probe_id.rsplit("-", 1)[1])
    except (IndexError, ValueError):
        return 0


def _evaluate_relevant(tree: dict, config) -> tuple[bool, list[dict], list[str]]:
    """Run every probe of a ``relevant:`` tree once and fold the decision.

    Returns ``(applies, probe_steps, probe_lines)`` where ``probe_steps`` is
    the per-probe evidence (the same shape a hunt step reports) and
    ``probe_lines`` is the output text. A probe that raises is reported
    inline as a task failure (``[ERROR] relevant-<n> (<type>): … — task not
    run``) and the evaluation stops.
    """
    probes = []
    seen = set()

    def collect(node) -> None:
        for item in node["items"]:
            if "probe" in item:
                probe = item["probe"]
                if probe["id"] not in seen:
                    seen.add(probe["id"])
                    probes.append(probe)
            else:
                collect(item)

    collect(tree)
    probes.sort(key=lambda p: _probe_id_num(p["id"]))

    counts: dict[str, bool] = {}
    steps: list[dict] = []
    lines: list[str] = []
    for probe in probes:
        try:
            # Looked up at call time, as TaskRuntime does for steps, so one
            # executor (and one allowlist check) serves probes and steps.
            from .executor import execute_action as _execute
            out = _execute(probe["type"], probe["params"], config)
        except Exception as exc:
            line = f"[ERROR] {probe['id']} ({probe['type']}): {exc} — task not run"
            raise RelevantProbeError("\n".join(lines + [line]), steps) from exc
        count = (out.data or {}).get("count")
        counts[probe["id"]] = isinstance(count, int) and count > 0
        step = {"id": probe["id"], "status": "ok", "result": dict(out.data or {})}
        # The probe runs as the hunt it is, so its evidence carries the same
        # hunt block a hunt step reports.
        hunt = _hunt_block(probe["type"], str(out))
        if hunt is not None:
            step["hunt"] = hunt
        steps.append(step)
        lines.append(
            f"[PROBE] {probe['id']} ({probe['type']}): "
            f"{count if isinstance(count, int) else '?'} match(es)"
        )

    return _relevant_holds(tree, counts), steps, lines


_ENGINE_CACHE = {"at": -1e9, "value": None}
ENGINE_REPORT_SECONDS = 600


def _container_engines() -> list[dict] | None:
    """Docker / Podman engines on this host, re-probed every ten minutes."""
    now_ = time.monotonic()
    if now_ - _ENGINE_CACHE["at"] >= ENGINE_REPORT_SECONDS:
        from . import engine
        try:
            _ENGINE_CACHE["value"] = engine.engine_report()
        except Exception:  # noqa: BLE001 — a probe must never break the check-in
            logger.debug("container engine probe failed", exc_info=True)
            _ENGINE_CACHE["value"] = None
        _ENGINE_CACHE["at"] = now_
    return _ENGINE_CACHE["value"]


def _evaluate_boost(probes: list, config) -> tuple[list[dict], list[str]]:
    """Run a detection task's ``boost:`` probes (M10) once relevance holds.

    A boost never decides whether the task applies — only how sure the match
    is — so a probe that fails is reported and skipped, never fatal. Returns
    the probe evidence plus a ``detection`` step whose result carries
    ``confidence`` (``high`` when any boost matched, ``normal`` otherwise)
    and ``boost_matches``, for the server to read.
    """
    from .executor import execute_action as _execute

    steps: list[dict] = []
    lines: list[str] = []
    matched = 0
    for probe in probes:
        if not isinstance(probe, dict) or not str(probe.get("type", "")).startswith("hunt_"):
            continue
        try:
            out = _execute(probe["type"], probe.get("params") or {}, config)
        except Exception as exc:
            lines.append(f"[BOOST] {probe.get('id')} ({probe['type']}): failed — {exc}")
            continue
        count = (out.data or {}).get("count")
        hit = isinstance(count, int) and count > 0
        matched += int(hit)
        step = {"id": probe.get("id"), "status": "ok", "result": dict(out.data or {})}
        hunt = _hunt_block(probe["type"], str(out))
        if hunt is not None:
            step["hunt"] = hunt
        steps.append(step)
        lines.append(f"[BOOST] {probe.get('id')} ({probe['type']}): "
                     f"{count if isinstance(count, int) else '?'} match(es)")
    confidence = "high" if matched else "normal"
    steps.append({"id": "detection", "status": "ok",
                  "result": {"confidence": confidence, "boost_matches": matched}})
    lines.append(f"[DETECTION] confidence {confidence} ({matched} boost match(es))")
    return steps, lines


class RelevantProbeError(Exception):
    """A ``relevant:`` probe failed; ``str(exc)`` is the report line and
    ``steps`` the evidence of the probes that ran before it."""

    def __init__(self, line: str, steps: list[dict]):
        super().__init__(line)
        self.steps = steps


def _hunt_payload(step_result) -> dict | None:
    """The ``hunt`` block to attach to a hunt step's report, or None.

    A hunt step's output is the JSON text run_hunt returns; if it parses and
    carries a ``matches`` list, the matches plus the hunt's own bookkeeping
    travel with the report so the server can store them.
    """
    return _hunt_block(step_result.action, step_result.output)


def _hunt_block(action: str | None, output) -> dict | None:
    """``_hunt_payload`` for a bare (action, output) pair — used for probes."""
    if not (action or "").startswith("hunt_"):
        return None
    try:
        body = json.loads(output)
    except (TypeError, ValueError):
        return None
    if not isinstance(body, dict) or not isinstance(body.get("matches"), list):
        return None
    return {
        "matches": body["matches"],
        "truncated": body.get("truncated", False),
        "duration": body.get("duration"),
        "timed_out": body.get("timed_out", False),
    }


def _execute_script_task(task_id: str, params: dict, config, task: dict) -> None:
    """Run a multi-step script through the TaskRuntime.

    Each step is validated against the agent's local allowlist
    individually. Per-step ``when:`` expressions are evaluated *here*
    before the runtime sees them — steps that evaluate false are
    skipped, recorded in the output, and don't block subsequent steps.
    If a non-skipped step fails, execution stops (fail-fast) and we
    report the aggregated result back to the server.
    """
    raw_steps = params.get("steps", [])

    # Evaluate the relevant: tree before any step runs: every probe is the
    # hunt it is (allowlist and hunt limits apply), the tree decides, and a
    # non-matching host reports not_applicable with the probes' evidence.
    # Probe evidence is prepended to the steps/output of whatever report the
    # task ends with.
    probe_steps: list[dict] = []
    probe_lines: list[str] = []
    relevant = params.get("relevant")
    if isinstance(relevant, dict):
        try:
            applies, probe_steps, probe_lines = _evaluate_relevant(relevant, config)
        except RelevantProbeError as exc:
            logger.warning("Script task %s: %s", task_id, exc)
            _report_failed(config, task, str(exc), steps=exc.steps)
            return
        if not applies:
            output = "\n".join(
                probe_lines + ["[NOT APPLICABLE] relevant: did not match"]
            )
            logger.info("Script task %s not applicable", task_id)
            _report_not_applicable(config, task, output, steps=probe_steps)
            return

    boost = params.get("boost")
    if isinstance(boost, list) and boost:
        boost_steps, boost_lines = _evaluate_boost(boost, config)
        probe_steps = probe_steps + boost_steps
        probe_lines = probe_lines + boost_lines

    # Build the evaluation context once per task. agent.* comes from the
    # platform; inputs.* from the resolved step inputs the server already
    # substituted server-side, but we also pass anything in
    # params.variables for back-compat.
    context = _build_when_context(config, params)

    # Parse-check every step's when: before anything runs. The actual
    # evaluation happens in TaskRuntime._execute_steps (per step, with the
    # earlier steps' results in context), but a predicate that cannot even
    # be parsed — version drift between server and agent, the server having
    # validated syntax at save time — fails the WHOLE task before any step
    # runs: executing half a script under drift is worse than executing none.
    for i, s in enumerate(raw_steps):
        name = s.get("id", s.get("name", f"step{i+1}"))
        when_expr = (s.get("when") or "").strip()
        if when_expr:
            try:
                from .expression import parse as _parse_when
                _parse_when(when_expr)
            except Exception as exc:
                msg = (
                    f"[ERROR] {name}: when {when_expr!r} could not be "
                    f"evaluated ({exc}) — task aborted before execution"
                )
                logger.warning("Script task %s: %s", task_id, msg)
                _report_failed(config, task, msg)
                return

    runnable_steps = [
        {
            "name": s.get("id", s.get("name", f"step{i+1}")),
            "action": s.get("action", s.get("type", "")),
            "params": s.get("params", {}),
            **({"success_criteria": s["success_criteria"]} if s.get("success_criteria") else {}),
            **({"when": (s.get("when") or "").strip()} if (s.get("when") or "").strip() else {}),
        }
        for i, s in enumerate(raw_steps)
    ]

    # A signed flow turns each branch step into a guard expression evaluated
    # before the step's own when: (phase 06).  A step in a branch that is not
    # taken is skipped like a when-skip, so later steps see
    # steps.<id>.status == "skipped".
    flow = params.get("flow")
    if isinstance(flow, list):
        branch_guards = _branch_guards(flow)
        for step in runnable_steps:
            entry = branch_guards.get(step["name"])
            if entry is not None:
                step["guard"], step["branch"] = entry

    # Guards are signed expressions too — parse-check them like when: so a
    # malformed guard fails the whole task before any step runs.
    for step in runnable_steps:
        guard_expr = (step.get("guard") or "").strip()
        if guard_expr:
            try:
                from .expression import parse as _parse_guard
                _parse_guard(guard_expr)
            except Exception as exc:
                msg = (
                    f"[ERROR] {step['name']}: branch guard {guard_expr!r} could "
                    f"not be evaluated ({exc}) — task aborted before execution"
                )
                logger.warning("Script task %s: %s", task_id, msg)
                _report_failed(config, task, msg)
                return

    runtime_payload = {
        "steps": runnable_steps,
        "variables": params.get("variables", {}),
        "when_context": context,
    }
    runtime = TaskRuntime(runtime_payload, config)
    results = runtime.run()

    steps = list(probe_steps)
    for r in results:
        step = {"id": r.name, "status": r.state, "result": dict(r.data)}
        hunt_payload = _hunt_payload(r)
        if hunt_payload is not None:
            step["hunt"] = hunt_payload
        steps.append(step)

    step_outputs = list(probe_lines)
    any_error = False
    any_ran = False
    for r in results:
        if r.state == "skipped":
            step_outputs.append(f"[SKIPPED] {r.name}: {r.output}")
            continue
        any_ran = True
        status = "OK" if r.state == "ok" else "ERROR"
        step_outputs.append(f"[{status}] {r.name}: {r.output or r.error or r.state}")
        if r.state == "error":
            any_error = True

    output = "\n".join(step_outputs)

    if any_error:
        logger.warning("Script task %s failed", task_id)
        _report_failed(config, task, output, steps=steps)
    elif not any_ran:
        # Every step's when: predicate was false — the task ran
        # successfully in the sense that nothing went wrong; nothing
        # was applicable.
        logger.info("Script task %s skipped — no step matched when: predicates", task_id)
        _report_skipped(config, task, output, steps=steps)
    else:
        logger.info("Script task %s completed (%d step(s) ran)", task_id, len(results))
        _report_completed(config, task, output, steps=steps)


def _build_when_context(config, params: dict) -> dict:
    """Build the ``{agent, inputs, host}`` dict used by when: predicates.

    Pulled fresh per task so changes in platform state (e.g. a package
    manager installed mid-life) are picked up by the next deploy. The
    cost is one ``pkg_manager.detect()`` call per task, which is cheap
    (it's just ``which apt`` / ``which dnf`` etc.).
    """
    import platform as _plat
    try:
        from .pkg_manager import detect as _detect_pkg
        _pm = _detect_pkg()
        pkg = _pm.name if _pm else ""
    except Exception:
        pkg = ""

    machine = (_plat.machine() or "").lower()
    if machine in ("x86_64", "amd64"):
        arch = "amd64"
    elif machine in ("aarch64", "arm64"):
        arch = "arm64"
    elif machine.startswith("arm"):
        arch = "arm"
    else:
        arch = machine

    sysname = (_plat.system() or "").lower()
    os_name = (
        "linux" if sysname == "linux"
        else "darwin" if sysname == "darwin"
        else "windows" if sysname == "windows"
        else sysname
    )

    # So a step can ask for what it needs: an agent that predates the patch
    # policy's Apple steps, or whose owner does not allow them, skips those
    # steps instead of failing the whole patch run. The feature covers the
    # pair of actions, so each action answers for itself by name as well: a
    # Mac allowed to scan but not install skips the install, not the scan.
    names = [name for name in features.advertised(config)
             if name != "macos_updates"
             or config.task_allowed("macos_update_scan")
             or config.task_allowed("macos_update_install")]
    if "macos_updates" in names:
        names += [action for action in ("macos_update_scan", "macos_update_install")
                  if config.task_allowed(action)]

    return {
        "agent": {
            "os": os_name,
            "arch": arch,
            "pkg_manager": pkg,
            "hostname": _plat.node(),
            "features": names,
        },
        "inputs": (params.get("variables") or {}),
        "host": {},   # reserved for future server-pushed context
    }


def _report(config, task: dict, state: str, output: str, steps=None) -> None:
    """Post a task's result; one the server could not take for a reason that
    may pass is held in the outbox and sent again after the next check-in."""
    try:
        client.report_result(config, task["id"], state, output, steps=steps)
    except Exception as exc:
        if outbox.worth_retrying(exc) and outbox.keep(task["id"], state, output, steps):
            logger.warning("Could not report task %s (%s) yet: %s", task.get("id"), state, exc)
        else:
            logger.exception("Failed to report task %s result (%s)", task.get("id"), state)


def _report_completed(config, task: dict, output: str, steps=None) -> None:
    _report(config, task, "completed", output, steps)


def _report_rejected(config, task: dict, reason: str) -> None:
    _report(config, task, "rejected", reason)


def _report_failed(config, task: dict, error: str, steps=None) -> None:
    _report(config, task, "failed", error, steps)


def _report_not_applicable(config, task: dict, output: str, steps=None) -> None:
    _report(config, task, "not_applicable", output, steps)


def _report_skipped(config, task: dict, output: str, steps=None) -> None:
    _report(config, task, "skipped", output, steps)


#: What a task gets back when this agent cannot run it.
PRIVILEGE_MISMATCH = (
    "This agent's mode ({mode}) runs tasks as root, but its service still runs it as the "
    "unprivileged 'vigil-agent' user under the monitor-mode sandbox (read-only /usr and /etc), "
    "so every task would fail. Re-run the installer on this host to regenerate the service for "
    "its mode: curl -fsSL <server>/agent/install.sh | sudo bash")


def _privilege_mismatch(config) -> bool:
    """True when the mode needs root and this process is not root (POSIX only)."""
    if config.mode == "monitor":
        return False
    try:
        return os.geteuid() != 0
    except AttributeError:      # Windows has no geteuid
        return False


def _warn_on_privilege_mismatch(config) -> None:
    """Say so when the mode needs root and this process does not have it.

    The installer runs a monitor-mode agent as the unprivileged 'vigil-agent'
    user, because reading /proc needs nothing more. If someone later edits
    agent.yml to managed or full_control, the service unit still says
    User=vigil-agent — and without this the only symptom is every task failing
    with a permission error, one at a time, for as long as it takes someone to
    connect the two facts.

    This used to advise removing the User= line, which is not sufficient and
    was found not to be by running it: the monitor-mode unit also carries
    ProtectSystem=strict, and under that /boot is read-only *even for root* —

        # systemd-run --property=ProtectSystem=strict \
            /bin/sh -c 'id -u; mkdir -p /boot/vigil-probe-test'
        0
        mkdir: Read-only file system

    so a reprovision stage still fails with "[Errno 30] Read-only file
    system: '/boot/vigil-reprovision'". Re-running the installer regenerates
    the unit from the mode in agent.yml and is the only complete fix.

    A warning, not a refusal: an agent that stops monitoring because it cannot
    execute is worse than one that monitors and says it cannot execute.
    """
    if not _privilege_mismatch(config):
        return

    logger.warning(
        "Mode is %r but this agent is not running as root (uid=%d). Task "
        "execution needs root — systemctl, package installs and firewall "
        "changes will all fail. Either set mode back to 'monitor', or "
        "re-run the installer so the unit is regenerated for this mode: "
        "curl -fsSL <server>/agent/install.sh | sudo bash. Editing the unit "
        "by hand is not enough — dropping 'User=' still leaves "
        "ProtectSystem=strict, which makes /boot and /etc read-only even for "
        "root, so reprovision and package installs keep failing.",
        config.mode, os.geteuid())


#: Set by main() so run_agent() can be called with no arguments from the
#: Windows service host, which does not get the command line.
_cli_config_path: Path | None = None


def _warn_on_bootloader_dir() -> None:
    """Warn when the one-file build unpacked to a folder it cannot run from.

    The bootloader imports the bundled libraries from its unpack folder, and
    a noexec TMPDIR (issue #72) makes that fail in ways that never name the
    folder. The installer now sets TMPDIR under the agent data dir, so the
    warning points there; re-running it is the fix.

    A warning, not an error: metrics still collect and check-ins still post,
    and an agent that refuses to start over this stops monitoring a host that
    is mostly working.
    """
    problem = procenv.bundle_dir_problem()
    if not problem:
        return
    logger.warning(
        "The agent unpacked to %s, which is %s. Its bundled code and any "
        "task that shells out may fail from there. Re-running the installer "
        "points TMPDIR at a directory under the agent data dir: "
        "curl -fsSL <server>/agent/install.sh | sudo bash.",
        procenv.bundle_dir(), problem)


def main() -> None:
    global _cli_config_path

    # `allow-script` is a local admin command, not a task action — it must
    # never reach the executor. Dispatch before the agent parser so its flags
    # (which include its own -c) are handled by it.
    if len(sys.argv) > 1 and sys.argv[1] == "allow-script":
        from .allowscript import main as _allowscript_main

        sys.exit(_allowscript_main(sys.argv[2:], _cli_config_path))

    # `measure` reports what the agent costs this machine. It reads no config
    # and sends nothing, so it is dispatched before either is looked at.
    if len(sys.argv) > 1 and sys.argv[1] == "measure":
        from .measure import main as _measure_main

        sys.exit(_measure_main(sys.argv[2:]))

    # The two below are not for people. They run as the person at the screen, who
    # may not read agent.yml: the agent starts the first, Windows the second.
    if len(sys.argv) > 1 and sys.argv[1] == "rustdesk-session":
        from .rustdesk.helper import main as _rustdesk_main

        sys.exit(_rustdesk_main())
    if len(sys.argv) > 1 and sys.argv[1] == "rustdesk-restore":
        from .rustdesk.helper import restore_windows

        sys.exit(0 if restore_windows() else 1)

    # `preflight` is how a downloaded build proves itself before an update
    # swaps it in (update_guard). It needs the agent's config, nothing else.
    if len(sys.argv) > 1 and sys.argv[1] == "preflight":
        from .update_guard import preflight_main

        logging.basicConfig(level=logging.WARNING)
        sys.exit(preflight_main(sys.argv[2:], _cli_config_path))

    parser = argparse.ArgumentParser(description="Vigil monitoring agent")
    parser.add_argument("-c", "--config", type=Path, help="Path to agent.yml")
    parser.add_argument(
        "--log-level",
        default="INFO",
        choices=["DEBUG", "INFO", "WARNING", "ERROR"],
    )
    parser.add_argument(
        "--service",
        action="store_true",
        help="Run as a Windows service (used by install.ps1; not for interactive use)",
    )
    parser.add_argument(
        "--engine-proxy",
        action="store_true",
        help="Serve the read-only container engine socket for a monitor-mode agent "
             "(run as root by the vigil-engine-proxy service; not for interactive use)",
    )
    parser.add_argument(
        "--log-file",
        type=Path,
        help="Write logs here instead of stdout. Implied by --service, which has no console.",
    )
    args = parser.parse_args()

    _cli_config_path = args.config

    if args.service and os.name != "nt":
        # Refuse before touching the filesystem. The ProgramData fallback below
        # is a Windows path; on Linux it is just a filename containing a
        # backslash, and mkdir(parents=True) duly created a directory called
        # "C:\ProgramData" in the working directory. Found exactly that way.
        parser.error("--service is only supported on Windows")

    log_file = args.log_file
    if args.service and log_file is None:
        # A service has no stdout. Without this every log line goes nowhere and
        # a misbehaving agent is undiagnosable.
        log_file = Path(os.environ["ProgramData"]) / "Vigil" / "agent.log"
        try:
            log_file.parent.mkdir(parents=True, exist_ok=True)
        except (OSError, KeyError):
            log_file = None

    logging.basicConfig(
        level=getattr(logging, args.log_level),
        format="[%(asctime)s] %(levelname)s %(name)s %(message)s",
        datefmt="%Y-%m-%d %H:%M:%S",
        **({"filename": str(log_file)} if log_file else {}),
    )

    if args.engine_proxy:
        from .engine_proxy import run as _run_engine_proxy
        sys.exit(_run_engine_proxy())

    if args.service:
        from .winservice import run_service

        raise SystemExit(run_service())

    run_agent()


# Service watch (#101): names the server pushes down in the check-in response.
# Each reaches the service manager as one argument, never through a shell, so
# the spaces, "$" and parentheses Windows service names use are safe; anything
# outside this set is dropped on the floor. A leading dash is out: systemctl
# reads "-Hsome.host" as "ask that machine instead". Matches SERVICE_NAME_RE in
# the server's apps/services/models.py.
_SERVICE_NAME_RE = re.compile(
    r"[A-Za-z0-9_.@](?:[A-Za-z0-9_.@$() -]{0,118}[A-Za-z0-9_.@$()-])?")
# The local watch list holds process names; one like "Google Chrome" is not a
# service, so these keep to the narrower set.
_LOCAL_SERVICE_NAME_RE = re.compile(r"[A-Za-z0-9_.@][A-Za-z0-9_.@-]{0,119}")
_MAX_SERVICE_WATCH = 200


def _service_watch_names(server_names, config) -> list[str]:
    """The server's pushed service names, validated, unioned with the local
    watch list — for this loop's collection only. Nothing is written back to
    ``config`` or ``agent.yml``. A malformed list (not a list, or over-long) is
    ignored wholesale; a malformed entry is dropped on its own."""
    names: list[str] = []
    if isinstance(server_names, list) and len(server_names) <= _MAX_SERVICE_WATCH:
        for entry in server_names:
            if (isinstance(entry, str) and _SERVICE_NAME_RE.fullmatch(entry)
                    and entry not in names):
                names.append(entry)
    for entry in (getattr(config, "process_watch", None) or []):
        # A process name that cannot be a service name has no state to report.
        if (isinstance(entry, str) and _LOCAL_SERVICE_NAME_RE.fullmatch(entry)
                and entry not in names):
            names.append(entry)
    return names


def run_agent() -> None:
    """The check-in loop. Called directly by main(), or on a worker thread by
    the Windows service host."""
    config = load_config(_cli_config_path)
    _warn_on_privilege_mismatch(config)
    _warn_on_bootloader_dir()
    logger.info(
        "Vigil agent starting — server=%s mode=%s interval=%ds",
        config.server_url,
        config.mode,
        config.checkin_interval,
    )

    # Ensure data directory exists
    config.data_dir.mkdir(parents=True, exist_ok=True)

    nonce_store = NonceStore(config.data_dir)
    outbox.configure(config.data_dir)
    endpoints = failover.Endpoints(config)

    if verify.get_pinned_key(config.data_dir, config.server_public_key) is None:
        client.forget_confirmation(config)

    # Register with the server
    if not client.server_holds_our_key(config):
        try:
            client.register(config)
        except Exception:
            logger.exception("Registration failed — will retry on first checkin")

    # Only the main thread may install signal handlers. Under the Windows
    # service host this runs on a worker thread, where signal.signal() raises
    # ValueError — which would kill the loop before its first check-in.
    if threading.current_thread() is threading.main_thread():
        signal.signal(signal.SIGTERM, _handle_signal)
        signal.signal(signal.SIGINT, _handle_signal)

    verify_key = verify.get_pinned_key(config.data_dir, config.server_public_key)

    # Live sessions (QA-57). The thread itself does nothing until this host's
    # own agent.yml enables one, so starting it unconditionally is safe.
    sessions.start(config,
                   lambda: verify.get_pinned_key(config.data_dir, config.server_public_key),
                   lambda: _shutdown)

    # Device checks (S9). The thread runs only on a host whose own agent.yml
    # says poller: true; learn() ignores every list otherwise.
    poller = Poller(config)
    if config.poller:
        poller.start(lambda: _shutdown)

    # Discovery scans (S9). One scan at a time on its own thread; learn()
    # ignores every scan this agent is not configured or unable to verify.
    scanner = discovery.Scanner(config)

    # Log shipping (logs.2). The read-side thread only moves once the server's
    # check-in hands it rules, so the thread is harmless while config.log_ship
    # is on and nothing ships; the kill switch off means no thread at all.
    shipper = Shipper(config, store=CursorStore(
        Path(config.data_dir) / "logship" / "cursors.json"))
    if config.log_ship:
        shipper.start(lambda: _shutdown)

    # A volume backup or restore that a stop of the agent cut short: containers it
    # had stopped must not stay down until somebody notices.
    volume_worker.start(config)

    # Native backup status has its own daemon loop.  PowerShell and restic can
    # be slow, so they never sit between collection and the check-in request.
    backup_watcher = backup_watch.BackupWatch(config)
    backup_watcher.start(lambda: _shutdown)

    # ── Main checkin loop ────────────────────────────────────────────────
    # Hardware inventory shifts at human timescales — refresh once per hour
    # rather than on every checkin to avoid wasting cycles on dmidecode.
    # Docker image update checks hit the Docker Hub registry, which rate-
    # limits anonymous clients. Even with HEAD requests (which don't count
    # against the pull budget) there's no reason to re-check often — a
    # published image moving is a once-in-days event. The interval comes
    # from `docker_check_interval` in agent.yml (default 6 hours, floor 5
    # minutes); a docker-mutating task or a check_docker_updates task sets
    # the collector's recheck flag, which forces a refresh on the next pass
    # so alerts fire/resolve promptly after remediation. Results are shipped
    # once per refresh — re-sending them on every checkin would only insert
    # duplicate points with stale timestamps the alert engine ignores.
    # An update in flight (update_guard): confirmed by the first check-in
    # that works, rolled back if they keep failing.
    probation = update_guard.Probation(config.data_dir,
                                       restart=update_guard.restart_service)
    consecutive_failures = 0
    inventory_refresh_after = 0.0  # monotonic deadline; 0 → refresh now
    docker_refresh_after = 0.0    # monotonic deadline; 0 → check now
    software_refresh_after = 0.0  # monotonic deadline; 0 → collect now
    network_refresh_after = 0.0   # monotonic deadline; 0 → collect now
    posture_refresh_after = 0.0   # monotonic deadline; 0 → probe now
    accounts_refresh_after = 0.0  # monotonic deadline; 0 → inventory now
    storage_refresh_after = 0.0   # monotonic deadline; 0 → read the disks now
    storage_health: dict | None = None     # the last reading
    storage_unsent = False                 # the server does not have it yet
    server_software_digest: str | None = None  # the digest the server holds
    server_service_watch = None  # last check-in's pushed service names (#101)
    last_software_sent = 0.0      # monotonic; underpins the resend-every-24h rule
    last_inventory: dict | None = None
    _cached_docker_metrics: list[dict] = []
    docker_payload_pending = False  # fresh results awaiting a successful checkin
    # Windows Event Log rules (issue #100) pushed by the server on the last
    # check-in. Held here only, never merged into config or written to agent.yml.
    log_watch_rules: list[dict] = []
    while not _shutdown:
        try:
            metrics = collector.collect_all(
                config,
                service_names=_service_watch_names(server_service_watch, config),
                log_watch_rules=log_watch_rules,
            )
            inventory_payload = None
            if time.monotonic() >= inventory_refresh_after:
                try:
                    last_inventory = collector.collect_inventory(config.data_dir)
                except Exception:
                    logger.exception("Inventory collection failed")
                    last_inventory = None
                # Always send on the first refresh; otherwise hourly.
                inventory_refresh_after = time.monotonic() + 3600
                inventory_payload = last_inventory
            # Security posture (103.1): AV, disk encryption and local admins
            # move on patch-tuesday timescales — an hourly probe is plenty,
            # and like the inventory the fresh snapshot rides exactly one
            # check-in. The collector never raises, but a broken probe module
            # must not end the loop either.
            security_posture_payload = None
            if time.monotonic() >= posture_refresh_after:
                try:
                    posture = collector.collect_security_posture()
                except Exception:
                    logger.exception("Security posture collection failed")
                    posture = None
                posture_refresh_after = time.monotonic() + 3600
                security_posture_payload = posture or None
            # Local accounts and key fingerprints are a slow snapshot too.
            # None means the probe could not answer and keeps the old report;
            # an empty list is a real report and clears the server's rows.
            accounts_inventory_payload = None
            if time.monotonic() >= accounts_refresh_after:
                try:
                    accounts = collector.collect_accounts_inventory()
                except Exception:
                    logger.exception("Account inventory collection failed")
                    accounts = None
                accounts_refresh_after = time.monotonic() + 3600
                accounts_inventory_payload = accounts
            if time.monotonic() >= storage_refresh_after:
                try:
                    storage_health = collector.collect_storage_health(storage_health)
                    storage_unsent = storage_health is not None
                except Exception:
                    logger.exception("Disk health collection failed")
                storage_refresh_after = time.monotonic() + config.storage_health_interval
            if collector.consume_docker_recheck():
                docker_refresh_after = 0.0
            if time.monotonic() >= docker_refresh_after:
                try:
                    _cached_docker_metrics = collector.collect_docker_updates()
                    docker_payload_pending = True
                except Exception:
                    logger.exception("Docker update check failed")
                docker_refresh_after = time.monotonic() + config.docker_check_interval
            if docker_payload_pending:
                metrics.extend(_cached_docker_metrics)
            # Container snapshot is local-only (Docker socket) and cheap enough
            # to refresh every checkin so the monitor shows live stats. None
            # when Docker is unavailable — the server then keeps the last set.
            try:
                docker_containers = collector.collect_docker_containers()
            except Exception:
                logger.exception("Docker container collection failed")
                docker_containers = None
            try:
                docker_resources = (collector.collect_docker_resources()
                                    if docker_containers is not None else None)
            except Exception:
                logger.exception("Docker image/volume/network collection failed")
                docker_resources = None
            # Installed software: collect on schedule (and on demand through
            # app_inventory, which fills the pending payload directly). Send
            # the pending list only when the server doesn't already hold this
            # digest — unless it's been a day, which re-proves the inventory
            # after a server-side reset.
            if time.monotonic() >= software_refresh_after:
                try:
                    software.collect_now()
                except Exception:
                    logger.exception("Software inventory collection failed")
                software_refresh_after = time.monotonic() + config.software_interval
            software_payload = software.take_pending()
            if (
                software_payload is not None
                and software_payload.get("digest") == server_software_digest
                and time.monotonic() - last_software_sent < 86400
            ):
                software_payload = None
            windows_updates = windows_update.summary()
            update_list = windows_update.take_update_list()
            engines = _container_engines()
            # Network map: sockets and addresses move faster than the rest of
            # the inventory but not faster than 5 minutes, and the snapshot is
            # one row on the server — sending it every check-in would only
            # rewrite it with what it already holds.
            network_payload = None
            if time.monotonic() >= network_refresh_after:
                try:
                    network_payload = netmap.collect_network()
                except Exception:
                    logger.exception("Network map collection failed")
                network_refresh_after = time.monotonic() + 300
            # Bound as defaults so each attempt sends this iteration's
            # payloads. A plain closure would also do — failover.checkin calls
            # it before the loop re-binds — but defaults say it out loud.
            update_report = probation.report()
            check_results = poller.take_results()
            scan_result = scanner.take_result()
            try:
                response = failover.checkin(
                    endpoints,
                    lambda metrics=metrics, inventory=inventory_payload,
                           containers=docker_containers, resources=docker_resources,
                           updates=windows_updates, software=software_payload,
                           update_list=update_list, engines=engines,
                           network=network_payload, agent_update=update_report,
                           check_results=check_results,
                           scan_result=scan_result,
                           posture=security_posture_payload,
                           accounts=accounts_inventory_payload,
                           storage=({**storage_health,
                                     "refresh_interval": config.storage_health_interval}
                                    if storage_unsent else None): client.checkin(
                        config, metrics,
                        inventory=inventory,
                        docker_containers=containers,
                        docker_resources=resources,
                        reboot_required=collector.reboot_required(),
                        windows_updates=updates,
                        software=software,
                        windows_update_list=update_list,
                        container_engines=engines,
                        network=network,
                        agent_update=agent_update,
                        check_results=check_results,
                        scan_result=scan_result,
                        security_posture=posture,
                        accounts_inventory=accounts,
                        storage_health=storage,
                        verify_key=verify_key,
                        pq_key=verify.get_pq_key(config.data_dir, config.server_public_key),
                    ),
                )
            except Exception:
                poller.restore_results(check_results)
                if scan_result is not None:
                    scanner.restore_result(scan_result)
                windows_update.restore_update_list(update_list)
                # The list never reached the server. Put it back so the next
                # pass retries it — unless a newer collection already landed
                # in the meantime, which supersedes it.
                with software._pending_lock:
                    if software_payload is not None and software._pending is None:
                        software._pending = software_payload
                raise
            consecutive_failures = 0
            probation.checkin_succeeded(reported=update_report is not None)
            docker_payload_pending = False
            storage_unsent = False
            server_software_digest = response.get("software_digest")
            # Names for next loop's service points; validated when used, never
            # persisted, so a host that drops the list stops reporting them.
            server_service_watch = response.get("service_watch")
            # Event Log rules for the next collection (issue #100): validated
            # here (cap, regex, bad entries dropped with a log line) and kept
            # only in this loop variable, never in config or agent.yml.
            log_watch_rules = collector.validate_log_watch_rules(
                response.get("log_watch_rules"))
            if software_payload is not None:
                last_software_sent = time.monotonic()

            # Handle public key (TOFU pinning)
            pub_key_b64 = response.get("public_key")
            if pub_key_b64:
                try:
                    verify_key = verify.pin_public_key(config.data_dir, pub_key_b64,
                                                       config.server_public_key)
                except KeyMismatchError:
                    logger.critical(
                        "SERVER PUBLIC KEY HAS CHANGED. This could indicate a compromised server. "
                        "All tasks will be rejected until the key pin is manually reset. "
                        "If this is a legitimate key rotation, delete %s/server_public_key.pin",
                        config.data_dir,
                    )
                    verify_key = None  # Reject all tasks from now on

            # A next signing key on offer (sprint M3 phase 3): held only when
            # the key trusted above signed it, then acknowledged next check-in.
            if response.get("key_rotation") and verify_key is not None:
                if verify.learn_rotation(config.data_dir, response["key_rotation"],
                                         config.server_public_key):
                    verify_key = verify.get_pinned_key(config.data_dir, config.server_public_key)

            # The server's post-quantum key, introduced by the Ed25519 key above.
            # Learned before anything else is checked: once pinned, every task,
            # every signed list and every session ticket needs an ML-DSA
            # signature too.
            if response.get("public_key_pq") and verify_key is not None:
                verify.learn_pq_key(config.data_dir, response["public_key_pq"],
                                    config.server_public_key)

            # One lookup for the whole pass: what each learner and each task
            # below verifies with. pq.3 moved it up here so the three lists get
            # the same key the tasks do.
            pq_key = verify.get_pq_key(config.data_dir, config.server_public_key)

            # Fallback addresses, accepted only if signed for this agent
            endpoints.learn(response, verify_key, pq_key)
            client.learn_agent_key(config, response, verify_key, pq_key)
            poller.learn(response, verify_key, pq_key)
            scanner.learn(response, verify_key, pq_key)
            shipper.learn(response, verify_key, pq_key)

            # Results that could not be delivered earlier go first: the server
            # answered this check-in, so it is likely to take them now.
            outbox.flush(lambda tid, st, out, steps: client.report_result(
                config, tid, st, out, steps=steps))

            # Process tasks
            tasks = response.get("tasks", [])
            if tasks and pq_key is verify.PQ_UNUSABLE:
                logger.critical(
                    "The server's post-quantum key is pinned but cannot be used (this "
                    "agent's cryptography cannot check ML-DSA, or a key rotation lacked "
                    "its post-quantum half). Rejecting all tasks. To go back to Ed25519 "
                    "alone on purpose, delete %s",
                    config.data_dir / verify.PQ_PIN_FILENAME,
                )
            if tasks:
                _process_tasks(tasks, config, nonce_store, verify_key, pq_key)

            status = response.get("status", "unknown")
            logger.debug("Checkin complete — status=%s tasks=%d", status, len(tasks))

        except Exception as exc:
            consecutive_failures += 1
            if probation.checkin_failed(exc):
                # The previous agent is back on disk and a restart is coming.
                logger.error("Stopping: the update was rolled back")
                break
            # Back off on repeated failures, cap at 5 minutes
            backoff = min(consecutive_failures * config.checkin_interval, 300)
            logger.exception(
                "Checkin failed (attempt %d), next retry in %ds",
                consecutive_failures,
                backoff,
            )
            _sleep_interruptible(backoff)
            continue

        _sleep_interruptible(config.checkin_interval)

    logger.info("Agent shut down")


def _sleep_interruptible(seconds: float) -> None:
    """Sleep in small increments so signal handlers can interrupt promptly."""
    end = time.monotonic() + seconds
    while not _shutdown and time.monotonic() < end:
        time.sleep(min(1.0, end - time.monotonic()))


if __name__ == "__main__":
    main()
