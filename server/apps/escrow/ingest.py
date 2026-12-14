"""Turn a ``recovery_keys_collect`` task result into sealed rows, minus its keys.

The agent's result is the only place plaintext recovery keys exist on the
server side, and only for the microseconds before this module is done with
them: every key is sealed into a RecoveryKey, and the output string — plus
any playbook step result that echoed it — comes back with the key material
replaced before anything saves or logs it.

Detection mirrors the firewall/Trivy ingest hooks: ``task.action`` for a
single-step task, ``task.params.steps`` for a task run through ``_script``.

Nothing here may raise into the task-result endpoint: a host's result must
land even when escrow is broken. A sealing failure is therefore reported in
the stored output — and the keys still come out of the text, via the known
BitLocker password shape, so a broken escrow never means a leaked result.
"""

from __future__ import annotations

import json
import logging
import re

from django.db import transaction
from django.utils.timezone import now

from apps.hosts.crypto import encrypt_secret

from .models import RecoveryKey

logger = logging.getLogger(__name__)

#: The agent-side feature string (esc.1a): the host's check-in lists it once
#: the running agent implements the recovery_keys_collect action.
FEATURE = "recovery_escrow"

REDACTED = "[key sealed]"

#: The BitLocker recovery password shape: eight groups of six digits. Used to
#: scrub key material even when sealing failed and we have no plaintext to
#: string-match on.
_BITLOCKER_RE = re.compile(r"\d{6}(?:-\d{6}){7}")


def involves_recovery_keys(task) -> bool:
    steps = (task.params or {}).get("steps") or []
    return (task.action == "recovery_keys_collect"
            or any(isinstance(s, dict) and s.get("action") == "recovery_keys_collect"
                   for s in steps))


def find_payloads(text: str) -> list[dict]:
    """Every recovery-keys payload in *text*, in order (a task may run the
    action more than once)."""
    found = []
    if not text or "{" not in text:
        return found
    decoder = json.JSONDecoder()
    start = 0
    while True:
        idx = text.find("{", start)
        if idx < 0:
            return found
        try:
            candidate, end = decoder.raw_decode(text, idx)
        except ValueError:
            start = idx + 1
            continue
        start = end
        if (isinstance(candidate, dict) and "volumes" in candidate
                and "keys_collected" in candidate):
            found.append(candidate)


def payload_keys(payload) -> list[str]:
    """Every plaintext key a payload carries, whether or not it gets sealed."""
    keys = []
    for volume in payload.get("volumes") or []:
        if not isinstance(volume, dict):
            continue
        for protector in volume.get("protectors") or []:
            if isinstance(protector, dict) and protector.get("key"):
                keys.append(str(protector["key"]))
    return keys


def find_payload(text: str):
    """The first JSON object in *text* that is a recovery-keys payload.

    A multi-step task's output is the runtime transcript, so the object is
    located inside the text rather than assumed to be all of it. The
    discriminator needs both agent payload keys; the transcript's other JSON
    fragments belong to unrelated steps and must not be mistaken for one.
    """
    if not text or "{" not in text:
        return None
    decoder = json.JSONDecoder()
    start = 0
    while True:
        idx = text.find("{", start)
        if idx < 0:
            return None
        try:
            candidate, end = decoder.raw_decode(text, idx)
        except ValueError:
            start = idx + 1
            continue
        start = end
        if (isinstance(candidate, dict) and "volumes" in candidate
                and "keys_collected" in candidate):
            return candidate


ACTION = "recovery_keys_collect"


def signed_mode(params) -> str:
    """collect or rotate, as the server signed it: never the agent's word."""
    mode = str((params or {}).get("action") or "collect").strip().lower()
    return "rotate" if mode == "rotate" else "collect"


def seal(task, payload, mode: str) -> list[str]:
    """Write every key in *payload* to RecoveryKey; return the plaintexts.

    *mode* is the server-side one (see ``signed_mode``). A rotate retires a
    volume's old protectors, but only once that volume's new key is stored,
    in the same transaction: a rotate that brought back no key for a volume
    leaves the key it had.
    """
    with transaction.atomic():
        return _seal(task, payload, mode)


def _seal(task, payload, mode: str) -> list[str]:
    host = task.host
    sealed: list[str] = []
    for volume in payload.get("volumes") or []:
        if not isinstance(volume, dict):
            continue
        name = str(volume.get("volume") or "")
        stored_pids: list[str] = []
        for protector in volume.get("protectors") or []:
            if not isinstance(protector, dict):
                continue
            key = str(protector.get("key") or "")
            if not key:
                continue
            pid = str(protector.get("id") or "")
            previous = RecoveryKey.objects.filter(
                host=host, volume=name, protector_id=pid).first()
            changed = previous is None or previous.get_key() != key
            defaults = {"sealed_key": encrypt_secret(key), "collected_at": now()}
            if changed:
                defaults["revealed_at"] = None
                defaults["revealed_by"] = None
            RecoveryKey.objects.update_or_create(
                host=host, volume=name, protector_id=pid, defaults=defaults)
            stored_pids.append(pid)
            sealed.append(key)
        if mode == "rotate" and stored_pids:
            # The old protector is gone from the machine; its row would be a
            # key that no longer unlocks anything.
            (RecoveryKey.objects.filter(host=host, volume=name)
             .exclude(protector_id__in=stored_pids).delete())
    return sealed


def _redact(text, sealed: list[str]) -> str:
    for key in sealed:
        if key:
            text = text.replace(key, REDACTED)
    return _BITLOCKER_RE.sub(REDACTED, text)


def _is_payload(value) -> bool:
    return isinstance(value, dict) and "volumes" in value and "keys_collected" in value


def _payloads_in(value, found: list) -> None:
    """Every recovery-keys payload anywhere in *value*: a JSON object inside
    a string, or an object already decoded, at any depth."""
    if isinstance(value, str):
        found.extend(find_payloads(value))
    elif isinstance(value, dict):
        if _is_payload(value):
            found.append(value)
        for item in value.values():
            _payloads_in(item, found)
    elif isinstance(value, (list, tuple)):
        for item in value:
            _payloads_in(item, found)


def _redact_deep(value, sealed: list[str]):
    """*value* with every string at any depth redacted; shape unchanged."""
    if isinstance(value, str):
        return _redact(value, sealed)
    if isinstance(value, dict):
        return {k: _redact_deep(v, sealed) for k, v in value.items()}
    if isinstance(value, (list, tuple)):
        return [_redact_deep(v, sealed) for v in value]
    return value


def _redact_steps(steps, sealed: list[str]):
    return _redact_deep(steps, sealed) if isinstance(steps, list) else steps


def _persist_sources(task, output, steps) -> list[tuple[str, object]]:
    """(mode, value) pairs whose payloads may be stored: the task's own output
    when the task itself is the escrow action, and the results of the steps
    the server signed as the escrow action, matched by step id. Any other
    task's or step's output can be stripped but is never evidence."""
    params = task.params or {}
    sources: list[tuple[str, object]] = []
    if task.action == ACTION:
        sources.append((signed_mode(params), output or ""))
    signed = {}
    for step in params.get("steps") or []:
        if (isinstance(step, dict) and step.get("action") == ACTION
                and isinstance(step.get("id"), str)):
            signed[step["id"]] = step
    if signed and isinstance(steps, list):
        for entry in steps:
            if isinstance(entry, dict) and entry.get("id") in signed:
                step_params = signed[entry["id"]].get("params")
                sources.append((signed_mode(step_params if isinstance(step_params, dict)
                                            else {}), entry.get("result")))
    return sources


def _mentions_payload(value) -> bool:
    if isinstance(value, str):
        return "keys_collected" in value
    if isinstance(value, dict):
        return "keys_collected" in value or any(_mentions_payload(v) for v in value.values())
    if isinstance(value, (list, tuple)):
        return any(_mentions_payload(v) for v in value)
    return False


def maybe_ingest(task, output: str, steps):
    """(output, steps) with every recovery key stripped out, and the keys of
    the task's own escrow action sealed away.

    Runs before the task row is written, so the plaintext never reaches the
    database or a log line. Stripping applies to every task's result; storing
    applies only to what ``_persist_sources`` allows.
    """
    if not (involves_recovery_keys(task) or _mentions_payload(output)
            or _mentions_payload(steps)):
        return output, steps

    plaintexts: list[str] = []
    found: list[dict] = []
    _payloads_in(output or "", found)
    _payloads_in(steps, found)
    for payload in found:
        # Every key leaves the text whether or not it is stored: a FileVault
        # key has no fixed shape for the fallback pattern to catch.
        plaintexts += payload_keys(payload)

    sealed: list[str] = []
    failed = False
    seen: set[str] = set()
    for mode, value in _persist_sources(task, output, steps):
        payloads: list[dict] = []
        _payloads_in(value, payloads)
        for payload in payloads:
            mark = json.dumps(payload, sort_keys=True, default=str)
            if mark in seen or not payload.get("keys_collected"):
                continue
            seen.add(mark)
            try:
                sealed += seal(task, payload, mode)
            except Exception as exc:  # noqa: BLE001 — the result must land regardless
                failed = True
                logger.warning("host %s: recovery-key ingest failed: %s",
                               task.host_id, type(exc).__name__)

    output = _redact(output or "", plaintexts)
    if sealed:
        output = f"{output}\n[ESCROW] {len(sealed)} key(s) sealed"
    if failed:
        output = (f"{output}\n[ESCROW INGEST FAILED] recovery keys were stripped "
                  "from this result but not stored — collect again once the "
                  "instance key is available")
    return output, _redact_steps(steps, plaintexts)
