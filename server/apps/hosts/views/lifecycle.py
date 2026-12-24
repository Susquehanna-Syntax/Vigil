"""Every host's warranty and lifecycle as CSV, for refresh planning (#107)."""

import csv
import io

from django.http import HttpResponse
from django.utils.timezone import localdate
from drf_spectacular.types import OpenApiTypes
from drf_spectacular.utils import extend_schema
from rest_framework import status
from rest_framework.decorators import api_view, permission_classes
from rest_framework.permissions import IsAuthenticated
from rest_framework.response import Response

from apps.accounts.permissions import IsAdmin
from apps.reports.widgets import _cell as _csv_cell
from vigil import licensing, scoping

from ..models import Host, HostInventory, HostLifecycle

CSV_COLUMNS = ("hostname", "serial", "manufacturer", "model", "warranty_end",
               "warranty_provider", "warranty_status", "state", "assigned_user",
               "days_remaining")


@extend_schema(responses={(200, "text/csv"): OpenApiTypes.BINARY})
@api_view(["GET"])
@permission_classes([IsAuthenticated, IsAdmin])
def lifecycle_csv(request):
    """The hosts this admin can see, one row each. Business only."""
    if not licensing.has_feature("warranty_lookup"):
        return Response(licensing.upgrade_body("warranty_lookup"), status=status.HTTP_403_FORBIDDEN)
    hosts = scoping.filter_by_site(
        Host.objects.exclude(status=Host.Status.REJECTED).select_related("inventory", "lifecycle"),
        request.user).order_by("hostname")
    today = localdate()
    buffer = io.StringIO()
    writer = csv.writer(buffer, lineterminator="\n")
    writer.writerow(CSV_COLUMNS)
    for host in hosts:
        inventory = getattr(host, "inventory", None) or HostInventory()
        lifecycle = getattr(host, "lifecycle", None) or HostLifecycle()
        ends = lifecycle.warranty_end
        row = [host.hostname, inventory.service_tag, inventory.manufacturer, inventory.model_name,
               ends.isoformat() if ends else "", lifecycle.warranty_provider,
               lifecycle.warranty_status, lifecycle.state, lifecycle.assigned_user]
        # _csv_cell keeps every cell from being read as a formula. The last one is
        # our own number, and may be negative.
        writer.writerow([  # nosemgrep: csv-writer-injection
            *map(_csv_cell, row), (ends - today).days if ends else ""])
    response = HttpResponse(buffer.getvalue(), content_type="text/csv")
    response["Content-Disposition"] = 'attachment; filename="lifecycle.csv"'
    return response
