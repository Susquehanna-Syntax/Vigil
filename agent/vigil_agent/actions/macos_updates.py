"""macOS software update scan and label install.

macOS system updates are their own feed next to brew: the label the scanner
prints is what the install action passes back, so the rows are keyed by label
and keep the fields that decision needs. Listing is read-only and asks for
nothing the agent's normal user does not have; installing one label at a time
keeps the decision auditable and never asks Apple for the broad ``--all`` run.
executor re-exports every name defined here.
"""

from __future__ import annotations

import json
import sys

from ..config import AgentConfig
from ..executor import ActionOutput

#: The held-result file and the task transcript are both bounded, so a scan
#: that listed absurd amounts of software reports as much as fits.
_MAX_RESULT_BYTES = 64 * 1024

#: Seconds. Asking Apple can take several minutes on a slow line.
_SCAN_TIMEOUT = 900

#: Seconds. Apple updates can be large and can sit in an install queue.
_INSTALL_TIMEOUT = 3600

_LABEL_PREFIX = "* Label:"

#: ``Action:`` values that mean the machine comes back on its own afterwards.
_RESTART_ACTIONS = frozenset({"restart", "shutdown"})

#: Install transcripts that mean the update needs a later restart.
_RESTART_NOTICES = (
    "restart is required",
    "restart of your system is required",
    "restart your system",
    "restart your computer",
    "requires a restart",
    "requires restart",
    "must be restarted",
    "need to restart",
    "needs to restart",
    "need a restart",
    "needs a restart",
)


def _fields(line: str) -> dict[str, str]:
    """``Title: X, Version: 1.2, Recommended: YES,`` → lowercased keys."""
    out = {}
    for part in line.split(","):
        key, sep, value = part.partition(":")
        if sep and key.strip():
            out[key.strip().lower()] = value.strip()
    return out


def parse_softwareupdate_list(text: str) -> list[dict]:
    """Every ``* Label:`` block in a ``softwareupdate --list`` transcript.

    Tolerates the header lines, a missing ``Version:`` (older listings) and a
    missing ``Action:`` (a listing taken before Apple started printing it).
    """
    rows: list[dict] = []
    current: dict | None = None
    for line in (text or "").splitlines():
        stripped = line.strip()
        if stripped.startswith(_LABEL_PREFIX):
            label = stripped[len(_LABEL_PREFIX):].strip()
            if not label:
                current = None
                continue
            current = {"label": label[:300], "title": label[:300], "version": "",
                       "restart_required": False, "recommended": False}
            rows.append(current)
            continue
        if current is None or ":" not in stripped:
            continue
        fields = _fields(stripped)
        if not fields:
            continue
        current["title"] = (fields.get("title") or current["label"])[:300]
        current["version"] = fields.get("version", "")[:120]
        current["recommended"] = fields.get("recommended", "").upper() == "YES"
        action = fields.get("action", "").lower()
        restart = fields.get("restart", "").upper() == "YES"
        current["restart_required"] = restart or action in _RESTART_ACTIONS
    return rows


def _pack(rows: list[dict]) -> ActionOutput:
    """JSON for the rows, truncated from the tail until it fits the cap."""
    kept = list(rows)
    truncated = False
    while True:
        payload = json.dumps({
            "kind": "macos_update_scan",
            "supported": True,
            "count": len(kept),
            "truncated": truncated,
            "updates": kept,
        })
        if len(payload.encode("utf-8")) <= _MAX_RESULT_BYTES or not kept:
            return ActionOutput(payload, {"count": len(kept)})
        kept.pop()
        truncated = True


def _macos_update_scan(_params: dict, _config: AgentConfig) -> str:
    """Return the macOS software updates this host can install, as JSON."""
    from ..executor import _run

    if sys.platform != "darwin":
        raise ValueError("macos_update_scan is only supported on macOS")
    text = _run(["softwareupdate", "--list"], timeout=_SCAN_TIMEOUT)
    rows = parse_softwareupdate_list(text)
    # Nothing found is only an answer when macOS says so. Reading an error as
    # "up to date" would clear the updates the server already knows about.
    if not rows and "no new software" not in text.lower():
        raise RuntimeError(f"softwareupdate gave no list: {text[:500]}")
    return _pack(rows)


def _install_labels(params: dict) -> list[str]:
    """Comma-separated labels, stripped and deduplicated in input order."""
    raw = params.get("labels") or ""
    values = raw if isinstance(raw, list) else str(raw).split(",")
    labels: list[str] = []
    seen: set[str] = set()
    for value in values:
        label = str(value).strip()
        if not label or label in seen:
            continue
        # Apple never prints a label that begins with "-"; one that does would
        # reach softwareupdate as an option of its own instead of a product.
        if label.startswith("-"):
            raise ValueError(f"not an update label: {label[:60]!r}")
        seen.add(label)
        labels.append(label)
    return labels


def _restart_flag(params: dict) -> bool:
    """The ``restart`` parameter as a bool. Resolved task inputs arrive as
    strings, so "false" must not read as a request to reboot the machine."""
    value = params.get("restart")
    if value in (None, "", False, "false", "False"):
        return False
    if value in (True, "true", "True"):
        return True
    raise ValueError("restart must be true or false")


def _restart_required(output: str) -> bool:
    """True when a successful install transcript says a restart is needed."""
    text = (output or "").lower()
    return any(phrase in text for phrase in _RESTART_NOTICES)


def _macos_update_install(params: dict, _config: AgentConfig) -> str:
    """Install approved Apple updates one label at a time, as JSON."""
    from ..executor import _run

    if sys.platform != "darwin":
        raise ValueError("macos_update_install is only supported on macOS")

    labels = _install_labels(params)
    restart = _restart_flag(params)
    # A patch policy sends every Mac the labels any of them was offered. This
    # one installs only what its own last scan found, so the rest are not
    # failures. --no-scan reads that scan's list instead of asking Apple again.
    offered = {row["label"] for row in
               parse_softwareupdate_list(_run(["softwareupdate", "--list", "--no-scan"],
                                              timeout=_SCAN_TIMEOUT))}
    not_offered = [label for label in labels if label not in offered]
    to_install = [label for label in labels if label in offered]
    installed: list[str] = []
    failed: list[dict] = []
    reboot_required = False

    for label in to_install:
        cmd = ["softwareupdate", "--install", label, "--no-scan"]
        # Restart after the last one only: earlier, it would stop the rest.
        if restart and label == to_install[-1]:
            cmd.append("--restart")
        try:
            output = _run(cmd, timeout=_INSTALL_TIMEOUT)
        except Exception as exc:
            failed.append({"label": label, "error": str(exc)})
            continue
        installed.append(label)
        if not restart and _restart_required(output):
            reboot_required = True

    payload = {
        "kind": "macos_update_install",
        "supported": True,
        "restart_requested": restart,
        "labels": labels,
        "not_offered": not_offered,
        "installed": installed,
        "failed": failed,
        "reboot_required": reboot_required,
    }
    return ActionOutput(
        json.dumps(payload),
        {
            "installed_count": len(installed),
            "failed_count": len(failed),
            "reboot_required": reboot_required,
        },
    )
