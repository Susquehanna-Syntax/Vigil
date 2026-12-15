"""Service state for server-pushed requirements: is each named service running?

``check_service`` answers this one task at a time; the requirement evaluator
needs the same answer on every scrape as a ``service/running`` point. The query
is the very one ``check_service`` makes — ``systemctl is-active`` matched against
``active`` — so a unit is judged by the service manager's own name, the way the
operator already judges it, and not by a process name.

An empty answer means no service manager answered at all (systemctl is missing,
or the unit cannot be consulted). That is "cannot tell", not "stopped", so it
emits no point rather than a false outage a silent or non-systemd host would
only recover from when it stopped phoning home.
"""

from ._common import _point


def _service_state(name: str) -> bool | None:
    """True running, False stopped, None when the state cannot be determined."""
    # Imported lazily: the actions module pulls in ``executor``, which imports
    # this package in turn, so a module-level import here would close the cycle.
    from ..actions.services import _systemctl_query

    answer = _systemctl_query("is-active", name)
    if answer == "":
        return None
    return answer == "active"


def collect_service_state(names: list[str]) -> list[dict]:
    """One ``service/running`` point per named service whose state is known."""
    points = []
    for name in names or []:
        running = _service_state(name)
        if running is None:
            continue
        points.append(_point("service", "running", 1 if running else 0, {"name": name}))
    return points
