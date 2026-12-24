"""Disk health and RAID state (issue #102).

Collected on its own slow clock and sent as one snapshot. Every probe says only
what it read: a disk nobody could ask has ``passed: None``, which means unknown
and never healthy, and a probe that failed as a whole sets ``scan_failed`` so
the server does not take a missing disk for a repaired one.
"""

import json
import re
import time
from collections import Counter

from ..procenv import clean_env
from ._common import _warn_once, shutil, subprocess, sys

_MAX_DEVICES = 64
_MAX_ARRAYS = 32
_MAX_STR = 120

_PROBE_TIMEOUT = 20
#: For all disks together. The check-in waits for this, and a host with several
#: dying disks must not look offline because of them.
_TOTAL_SECONDS = 60

_MDSTAT_PATH = "/proc/mdstat"

# One start of PowerShell for both. The health values are enums, which
# ConvertTo-Json writes as numbers unless they are made strings first. The
# primordial pool is Windows' list of unpooled disks, not a pool.
_PS_STORAGE = (
    "$ErrorActionPreference='Stop';"
    "@{disks=@(Get-PhysicalDisk | Select-Object DeviceId,FriendlyName,"
    "@{n='Health';e={\"$($_.HealthStatus)\"}});"
    "pools=@(Get-StoragePool | Where-Object {-not $_.IsPrimordial} | Select-Object FriendlyName,"
    "@{n='Health';e={\"$($_.HealthStatus)\"}})} | ConvertTo-Json -Depth 3 -Compress")
#: By name, or by number where the enum did not turn into one.
_WINDOWS_HEALTH = {"healthy": True, "0": True, "warning": False, "1": False,
                   "unhealthy": False, "2": False}

#: SMART attributes that count lost sectors.
_COUNTS = {"reallocated": 5, "pending": 197, "uncorrectable": 198}


def collect_storage_health(previous: dict | None = None) -> dict | None:
    """``{"devices", "arrays", "smartctl_missing"?, "scan_failed"?}``, or None
    when there is nothing to say. *previous* is the last answer: a sleeping disk
    keeps what it said then rather than being woken to say it again."""
    if sys.platform == "win32":
        return _windows()
    if not sys.platform.startswith("linux"):
        return None
    snapshot: dict = {"devices": [], "arrays": _mdstat_arrays()}
    if not shutil.which("smartctl"):
        snapshot["smartctl_missing"] = True
        return snapshot
    devices = _smart_devices(previous or {})
    if devices is None:
        snapshot["scan_failed"] = True
    else:
        snapshot["devices"] = devices
    return snapshot


# ── SMART ────────────────────────────────────────────────────────────────────


def _smart_devices(previous: dict) -> list[dict] | None:
    scan = _json_probe(["smartctl", "--scan-open", "-j"])
    if scan is None:
        return None
    found = [entry for entry in scan.get("devices") or []
             if isinstance(entry, dict) and _clip(entry.get("name")).startswith("/")]
    # Disks behind a RAID controller share its name and differ only in type.
    shared = Counter(entry["name"] for entry in found)
    before = {record["device"]: record for record in previous.get("devices", [])}
    deadline = time.monotonic() + _TOTAL_SECONDS
    records = []
    for entry in found[:_MAX_DEVICES]:
        name = entry["name"]
        label = _clip(entry.get("info_name") if shared[name] > 1 else name)
        data = None
        if time.monotonic() < deadline:
            data = _json_probe(["smartctl", "-j", "-i", "-H", "-A", "-n", "standby",
                                "-d", str(entry.get("type") or "auto"), name])
        if data is not None and _asleep(data) and label in before:
            records.append(before[label])
        else:
            records.append(_smart_record(label, data or {}))
    return records


def _asleep(data: dict) -> bool:
    """Whether smartctl left the disk alone (``-n standby``)."""
    if "smart_status" in data:
        return False
    messages = (data.get("smartctl") or {}).get("messages") or []
    return any(re.search(r"(STANDBY|SLEEP)\w* mode", str(m.get("string"))) for m in messages)


def _smart_record(label: str, data: dict) -> dict:
    table = (data.get("ata_smart_attributes") or {}).get("table") or []
    raw = {row.get("id"): (row.get("raw") or {}).get("value") for row in table}
    counts = {name: _whole(raw.get(ident)) for name, ident in _COUNTS.items()}
    if counts["reallocated"] is None:
        counts["reallocated"] = _whole(data.get("scsi_grown_defect_list"))
    passed = (data.get("smart_status") or {}).get("passed")
    return {"device": label,
            "model": _clip(data.get("model_name") or data.get("scsi_model_name")),
            "passed": passed if isinstance(passed, bool) else None,
            **counts,
            "temperature": _whole((data.get("temperature") or {}).get("current"))}


def _json_probe(argv: list[str]) -> dict | None:
    """What a probe printed, or None. Its exit code says nothing here: smartctl
    reports a failing disk through it, with the JSON all the same."""
    try:
        proc = subprocess.run(argv, capture_output=True, encoding="utf-8", errors="replace",
                              timeout=_PROBE_TIMEOUT, env=clean_env())
        data = json.loads(proc.stdout or "")
    except (subprocess.TimeoutExpired, OSError, ValueError) as exc:
        _warn_once(f"disk health ({argv[0]})", exc)
        return None
    return data if isinstance(data, dict) else None


# ── Linux software RAID ──────────────────────────────────────────────────────


def _mdstat_arrays() -> list[dict]:
    """The arrays in /proc/mdstat, which anyone may read (mdadm needs root)."""
    try:
        with open(_MDSTAT_PATH, encoding="utf-8", errors="replace") as handle:
            text = handle.read()
    except OSError:
        return []
    arrays = [array for block in re.split(r"\n(?=\S)", text) if (array := _array(block))]
    return arrays[:_MAX_ARRAYS]


def _array(block: str) -> dict | None:
    header = re.match(r"(md\S*) : (\w+)(.*)", block)
    # Firmware RAID (Intel, DDF) lists its container as an array that never runs.
    if not header or re.search(r"super external:[^/]", block):
        return None
    name, word, rest = header.groups()
    level = re.search(r"\b(raid\d+|linear|multipath|faulty)\b", rest)
    # "[2/1] [U_]": two disks wanted, one working.
    slots = re.search(r"\[(\d+)/(\d+)\] \[[U_]+\]", block)
    failed = max(int(slots[1]) - int(slots[2]), 0) if slots else 0
    if word != "active":
        state = "inactive"
    elif failed:
        state = "degraded"  # also while a new disk is being filled
    elif re.search(r"\b(resync|recovery|reshape) *=", block):
        state = "recovering"
    else:
        state = "active"
    return {"name": _clip(name), "level": level[1] if level else "", "state": state,
            "failed_disks": failed}


# ── Windows ──────────────────────────────────────────────────────────────────


def _windows() -> dict:
    data = _json_probe(["powershell", "-NoProfile", "-NonInteractive", "-Command", _PS_STORAGE])
    if data is None:
        return {"devices": [], "arrays": [], "scan_failed": True}
    return {
        "devices": [{"device": f"Disk {_clip(row.get('DeviceId'))}",
                     "model": _clip(row.get("FriendlyName")),
                     "passed": _windows_health(row)}
                    for row in _rows(data.get("disks"))[:_MAX_DEVICES]],
        "arrays": [{"name": _clip(row.get("FriendlyName")), "level": "",
                    "state": "degraded" if _windows_health(row) is False else "active",
                    "failed_disks": 0}
                   for row in _rows(data.get("pools"))[:_MAX_ARRAYS]],
    }


def _windows_health(row: dict) -> bool | None:
    return _WINDOWS_HEALTH.get(_clip(row.get("Health")).lower())


def _rows(value) -> list[dict]:
    return [row for row in value or [] if isinstance(row, dict)]


def _whole(value) -> int | None:
    return value if isinstance(value, int) and not isinstance(value, bool) else None


def _clip(value) -> str:
    return str(value if value is not None else "").strip()[:_MAX_STR]
