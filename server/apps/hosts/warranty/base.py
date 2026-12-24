"""The vendor provider interface for warranty lookup (#107.2, Business).

One thing the whole feature hangs on: with no keys set, nothing leaves the box.
Every provider's ``configured()`` is the gate, and every network call funnels
through :func:`http_json` so a single seam enforces the timeout and maps a
vendor's failure onto the two states the task records — ``not_found`` (a clean
"no such serial") and :class:`VendorError` (everything else that went wrong).
:class:`Unsupported` is the third voice: a vendor we can never ask at all.
"""
from __future__ import annotations

from dataclasses import dataclass
from datetime import date
from typing import Protocol, runtime_checkable

import requests
from django.utils.dateparse import parse_date, parse_datetime

#: One hard ceiling on a vendor round-trip. A lookup runs in a background task,
#: but a hung vendor socket must not hold a worker hostage for its default.
DEFAULT_TIMEOUT = 10


@dataclass(frozen=True)
class WarrantyResult:
    """What a vendor says the coverage is. ``end`` is the date cover runs out."""

    end: date | None = None
    start: date | None = None
    service_level: str = ""


class Unsupported(Exception):
    """This vendor cannot be looked up at all — no public API, or the access
    our account has does not include coverage. Not an error to retry."""


class VendorError(Exception):
    """The vendor call failed in a way worth retrying: 5xx, transport, bad
    body. The task records ``error`` and leaves any known end date alone."""


@runtime_checkable
class WarrantyProvider(Protocol):
    """A vendor's warranty lookup. One module per vendor implements this."""

    name: str

    def configured(self) -> bool:
        """True only when this vendor's API keys are present. With False, the
        task skips the host and no request is ever built."""
        ...

    def lookup(self, serial: str) -> WarrantyResult | None:
        """Ask the vendor for *serial*. ``None`` means not found; raise
        :class:`VendorError` on a failure and :class:`Unsupported` if this
        vendor cannot answer."""
        ...


def http_json(method: str, url: str, *, headers=None, params=None, json=None,
              data=None, timeout: float = DEFAULT_TIMEOUT):
    """One request to a vendor, decoded. ``None`` for a clean 404, the parsed
    body for anything 2xx, :class:`VendorError` for everything else."""
    try:
        resp = requests.request(method, url, headers=headers, params=params,
                                json=json, data=data, timeout=timeout)
    except requests.RequestException as exc:
        raise VendorError(f"{url}: {exc}") from exc
    if resp.status_code == 404:
        return None
    try:
        resp.raise_for_status()
    except Exception as exc:
        raise VendorError(f"{url}: HTTP {resp.status_code}") from exc
    try:
        return resp.json()
    except ValueError as exc:
        raise VendorError(f"{url}: body was not JSON") from exc


def as_date(value) -> date | None:
    """Parse a vendor date, tolerating the ISO datetime forms they return.

    A value we cannot read becomes ``None`` rather than a guess, so a changed
    vendor response shows up as ``not_found`` instead of a wrong end date."""
    if not value or not isinstance(value, str):
        return None
    value = value.strip()
    parsed = parse_datetime(value)
    if parsed is not None:
        return parsed.date()
    return parse_date(value[:10])


def latest(dates: list[date | None]) -> date | None:
    """The furthest-out date a vendor returned for one serial."""
    known = [d for d in dates if d is not None]
    return max(known) if known else None


# ── the registry ─────────────────────────────────────────────────────────────
# Each vendor module registers its singleton on import; importing the
# ``apps.hosts.warranty`` package is what fills PROVIDERS (see __init__.py),
# so this list is the whole set of vendors the lookup knows about.
PROVIDERS: list = []

#: Manufacturer prefixes (lowercase) → provider name. ``Hewlett-Packard`` is
#: spelled out because dmidecode reports it in full as often as "HP".
_MANUFACTURER_PREFIXES = (
    ("dell", "dell"),
    ("lenovo", "lenovo"),
    ("hewlett", "hp"),
    ("hp", "hp"),
    ("apple", "apple"),
    ("framework", "framework"),
    ("microsoft", "microsoft"),
)


def register(provider) -> None:
    PROVIDERS.append(provider)


def provider_for_manufacturer(manufacturer):
    """The provider for an agent-reported manufacturer string, or None."""
    text = (manufacturer or "").strip().lower()
    if not text:
        return None
    name = next((n for prefix, n in _MANUFACTURER_PREFIXES if text.startswith(prefix)), None)
    if name is None:
        return None
    return next((p for p in PROVIDERS if p.name == name), None)
