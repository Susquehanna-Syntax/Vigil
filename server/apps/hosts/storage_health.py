"""Disk health and RAID state as an agent last read them (issue #102).

``passed`` is null for a disk nobody could ask. That is unknown: it opens no
alert, and it closes none.
"""

from __future__ import annotations

from datetime import timedelta

from django.utils.timezone import now

#: The agent's own caps, applied again to what arrives.
MAX_DEVICES = 64
MAX_ARRAYS = 32
MAX_STR = 120

#: How often an agent re-reads its disks: what agent.yml allows, and its default.
MIN_INTERVAL = 300
MAX_INTERVAL = 86400
DEFAULT_INTERVAL = 3600

#: How much of a name fits in an alert's key.
KEY_NAME = 35

ARRAY_STATES = ("active", "recovering", "degraded", "inactive")
COUNTS = ("reallocated", "pending", "uncorrectable")
FLAGS = ("smartctl_missing", "scan_failed")


def ingest_storage_health(host, raw) -> bool:
    """Store an agent's snapshot; False when it is not one."""
    if not isinstance(raw, dict):
        return False
    interval = _count(raw.get("refresh_interval")) or DEFAULT_INTERVAL
    host.storage_health = {
        "devices": [_device(row) for row in _rows(raw.get("devices"), "device")[:MAX_DEVICES]],
        "arrays": [_array(row) for row in _rows(raw.get("arrays"), "name")[:MAX_ARRAYS]],
        # A snapshot is trusted for twice this, so an agent cannot pick any number.
        "refresh_interval": min(max(interval, MIN_INTERVAL), MAX_INTERVAL),
        **{flag: True for flag in FLAGS if raw.get(flag) is True},
    }
    host.storage_health_at = now()
    host.save(update_fields=["storage_health", "storage_health_at"])
    return True


def is_fresh(host) -> bool:
    """Whether the snapshot still counts: one missed refresh is allowed."""
    age = timedelta(seconds=2 * host.storage_health["refresh_interval"])
    return host.storage_health_at >= now() - age


def source_key(host_id, name: str = "") -> str:
    """The alert's key: ``Alert.source_key`` holds 80 characters, 45 of them ours."""
    return f"storage:{host_id}:{name[:KEY_NAME]}"


def problems(snapshot: dict) -> dict[str, tuple[str, str]]:
    """What is wrong, as ``{disk or array: (severity, sentence)}``."""
    found = {}
    for disk in snapshot["devices"]:
        lost = ", ".join(f"{disk[name]} {name}" for name in COUNTS if disk[name])
        if disk["passed"] is False:
            text = "reports that it is failing" + (f" (sectors: {lost})" if lost else "")
            found[disk["device"]] = ("critical", f"Disk {label(disk)} {text}")
        elif lost:
            found[disk["device"]] = ("warning", f"Disk {label(disk)} is losing sectors: {lost}")
    for array in snapshot["arrays"]:
        if array["state"] == "degraded":
            count = array["failed_disks"]
            missing = f": {count} disk{'s' if count > 1 else ''} missing or failed" if count else ""
            found[array["name"]] = ("critical", f"Array {array['name']} is degraded{missing}")
        elif array["state"] == "inactive":
            found[array["name"]] = ("warning", f"Array {array['name']} is not running")
    return found


def is_known(snapshot: dict, name: str) -> bool:
    """Whether the snapshot says anything about *name*, as an alert's key has it.

    One that is gone was replaced, unless the agent could not look at all."""
    for disk in snapshot["devices"]:
        if disk["device"][:KEY_NAME] == name:
            return disk["passed"] is not None
    if any(array["name"][:KEY_NAME] == name for array in snapshot["arrays"]):
        return True
    return not any(snapshot.get(flag) for flag in FLAGS)


def label(disk: dict) -> str:
    return f"{disk['device']} ({disk['model']})" if disk["model"] else disk["device"]


def _device(row: dict) -> dict:
    passed = row.get("passed")
    return {"device": _text(row["device"]), "model": _text(row.get("model")),
            "passed": passed if isinstance(passed, bool) else None,
            **{name: _count(row.get(name)) for name in (*COUNTS, "temperature")}}


def _array(row: dict) -> dict:
    state = row.get("state")
    # A state this server has no name for is not known to be fine.
    return {"name": _text(row["name"]), "level": _text(row.get("level")),
            "state": state if state in ARRAY_STATES else "degraded",
            "failed_disks": _count(row.get("failed_disks")) or 0}


def _rows(value, name: str) -> list[dict]:
    rows = value if isinstance(value, list) else []
    return [row for row in rows if isinstance(row, dict) and _text(row.get(name))]


def _count(value) -> int | None:
    whole = isinstance(value, int) and not isinstance(value, bool)
    return value if whole and value >= 0 else None


def _text(value) -> str:
    return value.strip()[:MAX_STR] if isinstance(value, str) else ""
