"""What the check-in loop reads from this machine, and how often.

Metrics and containers are read at every check-in. Everything else moves more
slowly, or costs more to read, and has a clock of its own.

``Readings.gather()`` returns the arguments ``client.checkin()`` sends. After it,
the loop calls ``arrived()`` when the server answered, or ``not_delivered()`` when
it did not, so that a rare reading is sent again rather than lost.
"""

import logging
import time

from . import collector, netmap, software, windows_update

logger = logging.getLogger("vigil")

HOUR = 3600
#: The software list is sent again after a day even when the server says it holds
#: it, so that a server that was reset gets it back.
RESEND_SOFTWARE_AFTER = 24 * HOUR
#: Sockets and addresses move faster than the inventory, but the server keeps one
#: row for them: sending it at every check-in would only rewrite it.
NETWORK_EVERY = 300


class Clock:
    """When something that is read now and then is due. At first, at once."""

    def __init__(self):
        self._due_at = 0.0  # time.monotonic()

    def is_due(self) -> bool:
        return time.monotonic() >= self._due_at

    def wait(self, seconds: float) -> None:
        self._due_at = time.monotonic() + seconds

    def make_due(self) -> None:
        self._due_at = 0.0


def _read(what: str, collect):
    """collect()'s answer; None, and a line in the log, when it fails. No reading
    may end the loop."""
    try:
        return collect()
    except Exception:
        logger.exception("%s failed", what)
        return None


class Readings:
    def __init__(self, config):
        self._config = config
        self._inventory_clock = Clock()
        self._posture_clock = Clock()
        self._accounts_clock = Clock()
        self._storage_clock = Clock()
        self._docker_updates_clock = Clock()
        self._software_clock = Clock()
        self._network_clock = Clock()

        self._docker_updates: list[dict] = []
        self._docker_updates_unsent = False
        self._storage: dict | None = None
        self._storage_unsent = False
        self._server_software_digest: str | None = None  # of the list the server holds
        self._software_sent_at = 0.0  # time.monotonic()

        # What the last gather() took out of its queue, to put back if it is lost.
        self._software_taken: dict | None = None
        self._update_list_taken: list | None = None

    def gather(self, service_names: list[str], log_watch_rules: list[dict]) -> dict:
        """Read what is due. *service_names* and *log_watch_rules* are what the
        server asked this host to watch."""
        metrics = collector.collect_all(
            self._config, service_names=service_names, log_watch_rules=log_watch_rules)
        inventory = self._hourly(self._inventory_clock, "Inventory collection",
                                 self._collect_inventory)
        posture = self._hourly(self._posture_clock, "Security posture collection",
                               collector.collect_security_posture)
        # None means the accounts could not be read, and the server keeps the last
        # list. An empty list is an answer, and clears it.
        accounts = self._hourly(self._accounts_clock, "Account inventory collection",
                                collector.collect_accounts_inventory)
        self._read_storage()
        self._read_docker_updates()
        if self._docker_updates_unsent:
            metrics.extend(self._docker_updates)
        # These two only ask the local Docker socket. None without Docker: the
        # server then keeps the last set.
        containers = _read("Docker container collection", collector.collect_docker_containers)
        resources = None
        if containers is not None:
            resources = _read("Docker image/volume/network collection",
                              collector.collect_docker_resources)
        self._software_taken = self._read_software()
        windows_updates = windows_update.summary()
        self._update_list_taken = windows_update.take_update_list()
        return {
            "metrics": metrics,
            "inventory": inventory,
            "security_posture": posture or None,
            "accounts_inventory": accounts,
            "storage_health": self._storage_to_send(),
            "docker_containers": containers,
            "docker_resources": resources,
            "software": self._software_taken,
            "windows_updates": windows_updates,
            "windows_update_list": self._update_list_taken,
            "network": self._read_network(),
        }

    def arrived(self, response: dict) -> None:
        """The server took the last reading and answered *response*."""
        self._docker_updates_unsent = False
        self._storage_unsent = False
        self._server_software_digest = response.get("software_digest")
        if self._software_taken is not None:
            self._software_sent_at = time.monotonic()

    def not_delivered(self) -> None:
        """The last reading is lost: put back what will not be read again soon."""
        windows_update.restore_update_list(self._update_list_taken)
        software.put_back(self._software_taken)

    @staticmethod
    def _hourly(clock: Clock, what: str, collect):
        """The reading if an hour has passed, else None: each is sent once."""
        if not clock.is_due():
            return None
        reading = _read(what, collect)
        clock.wait(HOUR)
        return reading

    def _collect_inventory(self) -> dict:
        return collector.collect_inventory(self._config.data_dir)

    def _read_storage(self) -> None:
        if not self._storage_clock.is_due():
            return
        try:
            self._storage = collector.collect_storage_health(self._storage)
            self._storage_unsent = self._storage is not None
        except Exception:
            logger.exception("Disk health collection failed")
        self._storage_clock.wait(self._config.storage_health_interval)

    def _storage_to_send(self) -> dict | None:
        if not self._storage_unsent:
            return None
        return {**self._storage, "refresh_interval": self._config.storage_health_interval}

    def _read_docker_updates(self) -> None:
        """Whether newer images exist. This asks the image registry, which limits
        how often anonymous clients may, so it runs every `docker_check_interval`
        (agent.yml). A task that changed containers makes it due at once, so that
        its alert clears. The points are sent once: repeating them would only add
        old ones."""
        if collector.consume_docker_recheck():
            self._docker_updates_clock.make_due()
        if not self._docker_updates_clock.is_due():
            return
        try:
            self._docker_updates = collector.collect_docker_updates()
            self._docker_updates_unsent = True
        except Exception:
            logger.exception("Docker update check failed")
        self._docker_updates_clock.wait(self._config.docker_check_interval)

    def _read_software(self) -> dict | None:
        """The software list, unless the server already holds this very one. An
        app_inventory task leaves its list in the same place."""
        if self._software_clock.is_due():
            _read("Software inventory collection", software.collect_now)
            self._software_clock.wait(self._config.software_interval)
        pending = software.take_pending()
        if pending is None:
            return None
        server_has_it = pending.get("digest") == self._server_software_digest
        sent_today = time.monotonic() - self._software_sent_at < RESEND_SOFTWARE_AFTER
        return None if server_has_it and sent_today else pending

    def _read_network(self) -> dict | None:
        if not self._network_clock.is_due():
            return None
        network = _read("Network map collection", netmap.collect_network)
        self._network_clock.wait(NETWORK_EVERY)
        return network
