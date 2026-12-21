"""One host's warranty refresh: the decision logic behind every entry point.

Both the weekly sweep and the per-host endpoint funnel through
:func:`refresh_host`, so "off", "not ours to ask" and "already fresh"
mean the same thing everywhere.
"""

from __future__ import annotations

from datetime import timedelta

from django.utils import timezone

from .base import PROVIDERS, Unsupported, VendorError, provider_for_manufacturer

#: A check younger than this is not repeated, sweep or button alike.
FRESHNESS = timedelta(days=7)


def configured_provider(manufacturer):
    """The vendor for a manufacturer only if its keys are set, else None.

    Framework's provider is always unconfigured, so this answers None for
    it: nothing is ever sent without credentials.
    """
    provider = provider_for_manufacturer(manufacturer)
    if provider is None or not provider.configured():
        return None
    return provider


def refresh_host(host_id) -> str:
    """Look up one host's warranty and store the outcome; return the status.

    "skipped" (off, unknown manufacturer, no serial, no configured vendor,
    or a check inside :data:`FRESHNESS`) writes no row and sends no request.
    Otherwise the row records "ok", "not_found", "error" or "unsupported",
    and a date a person typed (provider "manual") is never overwritten.
    """
    from vigil.licensing import has_feature

    if not has_feature("warranty_lookup"):
        return "skipped"

    from apps.hosts.models import Host, HostInventory, HostLifecycle

    host = Host.objects.filter(pk=host_id).first()
    if host is None:
        return "skipped"
    inventory = HostInventory.objects.filter(host_id=host.pk).first()
    serial = ((inventory.service_tag if inventory else "") or "").strip()
    if not serial:
        return "skipped"
    provider = configured_provider(inventory.manufacturer if inventory else "")
    if provider is None:
        return "skipped"

    row = HostLifecycle.objects.filter(host_id=host.pk).first()
    if row is not None and row.warranty_checked_at is not None \
            and timezone.now() - row.warranty_checked_at < FRESHNESS:
        return "skipped"

    try:
        result = provider.lookup(serial)
    except Unsupported:
        outcome, result = "unsupported", None
    except VendorError:
        outcome, result = "error", None
    else:
        outcome = "ok" if result is not None else "not_found"

    row, _ = HostLifecycle.objects.get_or_create(host_id=host.pk)
    manual = row.warranty_provider == HostLifecycle.Provider.MANUAL
    if outcome == "ok" and not manual:
        row.warranty_end = result.end
        row.warranty_provider = provider.name
    elif outcome == "not_found" and not manual:
        row.warranty_provider = provider.name
    row.warranty_status = outcome
    row.warranty_checked_at = timezone.now()
    row.save()
    return outcome
