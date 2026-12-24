"""Numeric agent-version comparison for dispatch-time safety gates.

Versions like ``2026.10.0`` must compare *numerically* per dotted segment:
the lexical string comparison says ``"2026.10.0" < "2026.9.0"`` and would
refuse exactly the hosts that are current.
"""
import re


_VERSION = re.compile(r"([0-9]+(?:\.[0-9]+)*)(-(?:rc|ex)[0-9]+)?")


def _read(version: str) -> tuple[tuple[int, ...], bool] | None:
    """((2027, 1, 0), False) for "2027.1.0-rc1"; the flag says it is a final
    release. None when it is not a version."""
    match = _VERSION.fullmatch(str(version))
    if match is None:
        return None
    return tuple(int(part) for part in match.group(1).split(".")), match.group(2) is None


def version_at_least(version: str, minimum: str) -> bool:
    """True when ``version`` is >= ``minimum``, compared numerically. A release
    candidate or experimental build comes just before its own release:
    2027.1.0-rc1 is newer than 2026.17.0 and older than 2027.1.0.

    An empty, missing, or unparseable version returns False — unknown means
    too old, which means unsafe.
    """
    have, need = _read(version), _read(minimum)
    return have is not None and need is not None and have >= need


def agent_supported(version: str, minimum: str) -> bool:
    """True when ``version`` sits inside the supported agent window.

    The window is one declared minimum per server release
    (``settings.VIGIL_AGENT_MIN_SUPPORTED``, issue #67). Being below it only
    means "flagged and alerted" — nothing refuses a task on the window; the
    safety gates have their own pinned versions for that.

    An empty or unparseable reported version is False: an agent we cannot
    place is not provably inside the window. An empty ``minimum`` means no
    window is declared, which supports everything.
    """
    if not str(minimum or "").strip():
        return True
    return version_at_least(version, minimum)
