"""Numeric agent-version comparison for dispatch-time safety gates.

Versions like ``2026.10.0`` must compare *numerically* per dotted segment:
the lexical string comparison says ``"2026.10.0" < "2026.9.0"`` and would
refuse exactly the hosts that are current.
"""


def version_at_least(version: str, minimum: str) -> bool:
    """True when ``version`` is >= ``minimum``, compared numerically.

    An empty, missing, or unparseable version returns False — unknown means
    too old, which means unsafe.
    """
    try:
        v = tuple(int(p) for p in str(version).split("."))
        m = tuple(int(p) for p in str(minimum).split("."))
    except (ValueError, TypeError):
        return False
    return bool(v) and v >= m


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
