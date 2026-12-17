"""Security requirements API and the fleet posture CSV (103.2).

Admin-only, like the maintenance windows this follows: a requirement is what
compliance *means* for a site, so setting one is an admin's call. The rows
carry a plain ``site_id`` (null = global, covering every site without a row
of its own), and the evaluator that acts on them is
``alerts.evaluate_security_requirements``.

The CSV is for questionnaires: one row per host the caller can see, cells
worded exactly as the host drawer words them — a host whose agent never
reported a posture is "not reported" (blank cells), never a failure.
"""

import csv
import io

from django.http import HttpResponse
from django.shortcuts import get_object_or_404
from drf_spectacular.types import OpenApiTypes
from drf_spectacular.utils import extend_schema
from rest_framework import status
from rest_framework.decorators import api_view, permission_classes
from rest_framework.permissions import IsAuthenticated
from rest_framework.response import Response

from apps.accounts.permissions import IsAdmin
from vigil import scoping

from .. import security_posture
from ..api_schema import HostsErrorSerializer, SecurityRequirementSerializer
from ..models import Host, SecurityRequirement

CSV_COLUMNS = ("hostname", "site", "av_on", "signature_age_days",
               "encrypted_volumes", "total_volumes", "admin_count")

_MAX_AGE_DAYS = 3650
_MAX_ADMINS = 100_000

#: A cell starting with one of these runs as a formula in spreadsheet apps.
#: Hosts name themselves, so the hostname is not ours to trust — the fleet
#: CSV gets the same guard the reports CSV already applies (widgets._cell).
_FORMULA_START = ("=", "+", "-", "@", "\t", "\r")


def _csv_cell(value):
    if isinstance(value, str) and value.startswith(_FORMULA_START):
        return "'" + value
    return value


def _visible(user):
    return scoping.filter_by_site_field(SecurityRequirement.objects.all(), user)


def _row(req: SecurityRequirement) -> dict:
    return {
        "id": str(req.id),
        "site_id": str(req.site_id) if req.site_id else None,
        "require_av": req.require_av,
        "max_signature_age_days": req.max_signature_age_days,
        "require_encryption": req.require_encryption,
        "max_local_admins": req.max_local_admins,
        "enabled": req.enabled,
        "created_at": req.created_at.isoformat() if req.created_at else None,
    }


def _err(sentence):
    return Response({"error": sentence}, status=400)


def _whole_number(data, field, low, high, allow_null=False, default=None):
    """(value, error) for an optional int field; *default* for absent."""
    if field not in data:
        return default, None
    value = data[field]
    if value is None:
        if allow_null:
            return None, None
        return None, _err(f"{field} must be a whole number between {low} and {high}.")
    # bool is an int subclass: True as an age cap is a typo, not 1.
    if isinstance(value, bool) or not isinstance(value, int) or not low <= value <= high:
        return None, _err(f"{field} must be a whole number between {low} and {high}"
                          f"{', or null' if allow_null else ''}.")
    return value, None


def _taken(site_id, but=None):
    """A site has one requirement: with two, the older one would quietly do
    nothing."""
    if SecurityRequirement.objects.filter(site_id=site_id).exclude(pk=but).exists():
        return _err("This site already has a security requirement. Edit that one.")
    return None


#: The value an absent flag takes on a create: the model's own defaults. A
#: create that omits a checkbox must not send None into a non-null column.
_FLAG_DEFAULTS = {"require_av": False, "require_encryption": False, "enabled": True}


def _clean(data, partial=False):
    """Validated field values, or an error response. Absent fields keep
    their stored value on a PATCH and the model default on create."""
    values = {}
    for field in ("require_av", "require_encryption", "enabled"):
        if field in data or not partial:
            values[field] = data.get(field, _FLAG_DEFAULTS[field])
            if not isinstance(values[field], bool):
                return values, _err(f"{field} must be true or false.")
    age, err = _whole_number(data, "max_signature_age_days", 0, _MAX_AGE_DAYS,
                             default=7 if not partial else None)
    if err:
        return values, err
    if age is not None:
        values["max_signature_age_days"] = age
    admins, err = _whole_number(data, "max_local_admins", 0, _MAX_ADMINS, allow_null=True)
    if err:
        return values, err
    if "max_local_admins" in data:
        values["max_local_admins"] = admins
    return values, None


@extend_schema(methods=["GET"], responses=SecurityRequirementSerializer(many=True))
@extend_schema(methods=["POST"], request=SecurityRequirementSerializer,
               responses={201: SecurityRequirementSerializer, 400: HostsErrorSerializer})
@api_view(["GET", "POST"])
@permission_classes([IsAuthenticated, IsAdmin])
def security_requirement_index(request):
    if request.method == "GET":
        return Response([_row(req) for req in _visible(request.user)])

    data = request.data
    site_id, denied = scoping.site_for_write(request.user, data.get("site_id"))
    if denied:
        return denied
    values, err = _clean(data)
    if err is not None:
        return err
    if taken := _taken(site_id):
        return taken
    req = SecurityRequirement(site_id=site_id, **values)
    req.save()
    return Response(_row(req), status=status.HTTP_201_CREATED)


@extend_schema(methods=["GET"], responses=SecurityRequirementSerializer)
@extend_schema(methods=["PATCH"], request=SecurityRequirementSerializer,
               responses={200: SecurityRequirementSerializer, 400: HostsErrorSerializer})
@extend_schema(methods=["DELETE"], responses={204: None})
@api_view(["GET", "PATCH", "DELETE"])
@permission_classes([IsAuthenticated, IsAdmin])
def security_requirement_detail(request, requirement_id):
    req = get_object_or_404(_visible(request.user), pk=requirement_id)
    if request.method == "GET":
        return Response(_row(req))
    if denied := scoping.write_denied(request.user, req):
        return denied
    if request.method == "DELETE":
        req.delete()
        return Response(status=status.HTTP_204_NO_CONTENT)

    data = request.data
    if "site_id" in data:
        site_id, denied = scoping.site_for_write(request.user, data["site_id"])
        if denied:
            return denied
        if taken := _taken(site_id, but=req.pk):
            return taken
        req.site_id = site_id

    values, err = _clean(data, partial=True)
    if err is not None:
        return err
    for field, value in values.items():
        setattr(req, field, value)
    req.save()
    return Response(_row(req))


@extend_schema(responses={(200, "text/csv"): OpenApiTypes.BINARY})
@api_view(["GET"])
@permission_classes([IsAuthenticated, IsAdmin])
def security_posture_csv(request):
    """Every visible host's posture as one CSV row, for compliance paperwork.

    Columns match the host drawer exactly (103.1): not_reported and blank are
    "the agent never said", a value is what the agent said. Requirements do
    not enter here — the CSV reports the fleet as it is, not as it should be.
    """
    hosts = list(scoping.filter_by_site(
        Host.objects.exclude(status=Host.Status.REJECTED), request.user).order_by("hostname"))
    scoping.prime_site_ids(hosts)
    names = _site_names(hosts)
    buffer = io.StringIO()
    writer = csv.writer(buffer, lineterminator="\n")
    writer.writerow(CSV_COLUMNS)
    for host in hosts:
        cells = security_posture.posture_csv_row(host.security_posture)
        # _csv_cell keeps every cell from being read as a formula.
        writer.writerow([  # nosemgrep: csv-writer-injection
            _csv_cell(host.hostname),
            _csv_cell(names.get(str(host.pk), "")),
            _csv_cell(cells["av_on"]),
            _csv_cell(cells["signature_age_days"]),
            _csv_cell(cells["encrypted_volumes"]),
            _csv_cell(cells["total_volumes"]),
            _csv_cell(cells["admin_count"]),
        ])
    response = HttpResponse(buffer.getvalue(), content_type="text/csv")
    response["Content-Disposition"] = 'attachment; filename="security-posture.csv"'
    return response


def _site_names(hosts) -> dict:
    """host id -> site name for the CSV's site column. A global host — or a
    Free install, which has no sites app at all — has no name: blank cell."""
    mods = scoping._sites_models()
    if mods is None:
        return {}
    ids = {sid for host in hosts if (sid := scoping.site_id_of(host)) is not None}
    if not ids:
        return {}
    by_site = dict(mods.Site.objects.filter(pk__in=ids).values_list("id", "name"))
    return {str(host.pk): by_site.get(scoping.site_id_of(host), "")
            for host in hosts if scoping.site_id_of(host) is not None}
