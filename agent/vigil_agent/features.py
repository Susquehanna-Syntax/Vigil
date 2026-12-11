"""The task-language features this agent understands.

The server refuses to dispatch tasks that need a feature this list does not
name — an agent that cannot read a construct would silently misread it (a
pre-phase-04 agent would ignore ``relevant:`` and run the fix on every host
it is told to).

One feature is not about the task language but about this host: ``docker_live``
says a live Docker session here would find an engine. That is why the check-in
asks :func:`advertised` rather than sending this tuple.
"""

# signed_v2 (SEC-4): the server signs when it sent a task and to which agent,
# and this agent refuses any task that is not signed that way.
# stack_source (2026.14.1): stack_deploy places a Git stack's source folder
# from a ticketed, sha256-checked archive.
# remote_sessions (2026.15.0): this agent knows how to open a live shell,
# container shell or RDP pipe when asked. Whether it *will* is its own config's
# business — the feature only says it understands being asked at all.
# stack_build (2026.15.1): stack_deploy and docker_compose_up take build: true
# and run ``up --build``, so a Git stack's new commit is rebuilt, not reused.
# update_guard (2026.17): update_agent has the new build prove itself before
# the swap, keeps the old binary until a check-in confirms the new one, rolls
# back if none does, and reports the outcome as ``agent_update``.
# device_checks (S9): this agent runs the signed device checks it is handed
# when its own agent.yml says ``poller: true``, and reports ``check_results``.

#: The task-language features: what this agent can *read*. Static, so these
#: are a constant.
FEATURES = ("relevant", "branches", "boost", "signed_v2", "stack_source",
            "remote_sessions", "stack_build", "update_guard", "device_checks")

#: What this host can *serve*, which changes between check-ins: see
#: ``advertised``. The server opens a live docker session only on a host whose
#: features carry ``docker_live``, so advertising it is how the Containers page
#: learns this host has an engine worth watching. Whether the agent actually
#: serves one is its own config's decision, made again per ticket.
DOCKER_LIVE = "docker_live"

# After the constants: a probe module that grows to ask about features must not
# find this one half-initialised.
from . import engine_probe


def advertised(config) -> list[str]:
    """Every feature to report at check-in: the static list, plus what this
    host can serve right now."""
    out = [*FEATURES]
    if _live_docker_configured(config) and engine_probe.available():
        out.append(DOCKER_LIVE)
    return out


def _live_docker_configured(config) -> bool:
    """Whether *config* will serve a live docker session at all. The property,
    not the raw flag: what a monitor-mode agent serves is narrower than what it
    is configured with, and this asks the wider question on purpose — its reads
    stay available there."""
    return bool(config and config.live_docker_allowed)
