"""macOS software update scan: what ``softwareupdate --list`` says is waiting.

macOS system updates are their own feed next to brew: the label the scanner
prints is what a later install phase passes back, so the rows are keyed by
label and keep the fields that decision needs. Read-only, no sudo — listing
available software asks for nothing the agent's normal user does not have.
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

_LABEL_PREFIX = "* Label:"

#: ``Action:`` values that mean the machine comes back on its own afterwards.
_RESTART_ACTIONS = frozenset({"restart", "shutdown"})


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
