"""Aggregate scrape: run every metric collector and keep going when one breaks.

The named pairs and the per-collector ``except`` are the point: on a real host
one unusable counter (no PDH access for the monitor-mode service account) must
not drop the other categories' points with it.
"""

from . import _common
from .basic import collect_cpu, collect_disk, collect_memory, collect_network
from .eventlog import collect_event_log
from .logwatch import collect_log_watch
from .gpu import collect_gpu
from .processes import collect_top_processes
from .services import collect_service_state
from .temperatures import collect_temperatures
from .zfs import collect_zfs


def collect_all(config=None, service_names=None, log_watch_rules=None) -> list[dict]:
    """Collect all available system metrics.

    ``config`` is optional so existing callers and tests keep working; without
    it nothing is watched and GPU telemetry stays at the core set.
    ``service_names`` is the already-validated list the caller wants reported as
    ``service/running`` — the agent builds it per loop from the server's pushed
    names unioned with the local watch list, so it is a fresh argument rather
    than anything read off ``config``.
    ``log_watch_rules`` are the server-pushed Event Log and journal/syslog
    rules (issue #100) from the last check-in; without them both collectors
    are no-ops.
    """
    watch = list(getattr(config, "process_watch", None) or [])
    services = list(service_names or [])
    rules = list(log_watch_rules or [])
    allow_security_log = bool(getattr(config, "allow_security_log", False))
    extended = bool(getattr(config, "gpu_extended", False))
    metrics = []
    # Named pairs rather than bare callables: two of these need arguments, and
    # a lambda would log "<lambda> failed" when one of them breaks.
    collectors = [
        ("collect_cpu", collect_cpu),
        ("collect_memory", collect_memory),
        ("collect_disk", collect_disk),
        ("collect_network", collect_network),
        ("collect_top_processes",
         lambda: collect_top_processes(watch=watch)),
        ("collect_temperatures", collect_temperatures),
        ("collect_gpu", lambda: collect_gpu(extended)),
        ("collect_service_state", lambda: collect_service_state(services)),
        ("collect_zfs", collect_zfs),
        ("collect_event_log",
         lambda: collect_event_log(rules, allow_security_log=allow_security_log)),
        ("collect_log_watch", lambda: collect_log_watch(rules)),
    ]
    for name, fn in collectors:
        try:
            metrics.extend(fn())
        except Exception:
            _common.logger.exception("Collector %s failed", name)
    return metrics
