"""Admin API for service requirements (#101): list, create, update, delete.

Admin only, the same gate as policies. Each requirement reports the hosts its
tags and site cover and whether each one's agent actually advertises the
feature — so the page never shows a host as watched when no agent will report.
"""
from django.core.exceptions import ValidationError
from django.shortcuts import get_object_or_404
from drf_spectacular.utils import extend_schema
from rest_framework import status
from rest_framework.decorators import api_view, permission_classes
from rest_framework.permissions import IsAuthenticated
from rest_framework.response import Response

from apps.accounts.permissions import IsAdmin
from vigil import scoping

from .api_schema import (
    ServiceRequirementErrorSerializer,
    ServiceRequirementListSerializer,
    ServiceRequirementSerializer,
    ServiceRequirementWriteSerializer,
)
from .models import ServiceRequirement
from .requirements import requirement_hosts

_EDITABLE = ("name", "target_tags", "enabled", "severity", "grace_seconds",
             "auto_restart")


def _hosts_row(req) -> list[dict]:
    return [
        {"host_id": str(host.id), "hostname": host.hostname,
         "supports_service_watch": "service_watch" in (host.agent_features or [])}
        for host in requirement_hosts(req).only("id", "hostname", "agent_features")
    ]


def _row(req) -> dict:
    return {
        "id": str(req.id),
        "name": req.name,
        "target_tags": req.target_tags or [],
        "site_id": str(req.site_id) if req.site_id else None,
        "enabled": req.enabled,
        "severity": req.severity,
        "grace_seconds": req.grace_seconds,
        "auto_restart": req.auto_restart,
        "hosts": _hosts_row(req),
        "created_at": req.created_at.isoformat() if req.created_at else None,
        "updated_at": req.updated_at.isoformat() if req.updated_at else None,
    }


def _write(request, req, data) -> Response | None:
    """Apply validated *data* to *req*; returns an error Response or None.

    Sites follow the policy rule: a new requirement is created in a site the
    caller may write, an existing one is edited under the caller's role in its
    own site, and a full_clean is what enforces the name and grace bounds.
    """
    if not req._state.adding:
        if denied := scoping.write_denied(request.user, req):
            return denied
    if req._state.adding or "site_id" in data:
        sid, denied = scoping.site_for_write(request.user, data.get("site_id"))
        if denied:
            return denied
        req.site_id = sid
    for field in _EDITABLE:
        if field in data:
            setattr(req, field, data[field])
    try:
        req.full_clean(exclude=["created_at", "updated_at"])
    except ValidationError as exc:
        return Response({"detail": exc.messages}, status=status.HTTP_400_BAD_REQUEST)
    renamed = not req._state.adding and not ServiceRequirement.objects.filter(
        pk=req.pk, name=req.name).exists()
    req.save()
    if renamed:
        # The clock was running for the service it used to name.
        req.states.update(down_since=None, restart_count=0, last_restart_at=None,
                          window_started_at=None)
    return None


@extend_schema(methods=["GET"], responses={200: ServiceRequirementListSerializer,
                                           403: ServiceRequirementErrorSerializer})
@extend_schema(methods=["POST"], request=ServiceRequirementWriteSerializer,
               responses={201: ServiceRequirementSerializer,
                          400: ServiceRequirementErrorSerializer,
                          403: ServiceRequirementErrorSerializer})
@api_view(["GET", "POST"])
@permission_classes([IsAuthenticated, IsAdmin])
def requirement_index(request):
    if request.method == "GET":
        qs = scoping.filter_by_site_field(ServiceRequirement.objects.all(), request.user)
        return Response({"results": [_row(req) for req in qs]})
    serializer = ServiceRequirementWriteSerializer(data=request.data)
    serializer.is_valid(raise_exception=True)
    req = ServiceRequirement()
    if error := _write(request, req, serializer.validated_data):
        return error
    return Response(_row(req), status=status.HTTP_201_CREATED)


@extend_schema(methods=["GET"], responses={200: ServiceRequirementSerializer,
                                           403: ServiceRequirementErrorSerializer,
                                           404: ServiceRequirementErrorSerializer})
@extend_schema(methods=["PUT"], request=ServiceRequirementWriteSerializer,
               responses={200: ServiceRequirementSerializer,
                          400: ServiceRequirementErrorSerializer,
                          403: ServiceRequirementErrorSerializer})
@extend_schema(methods=["DELETE"], request=None, responses={204: None})
@api_view(["GET", "PUT", "DELETE"])
@permission_classes([IsAuthenticated, IsAdmin])
def requirement_detail(request, requirement_id):
    req = get_object_or_404(
        scoping.filter_by_site_field(ServiceRequirement.objects.all(), request.user),
        pk=requirement_id)
    if request.method == "GET":
        return Response(_row(req))
    if request.method == "DELETE":
        if denied := scoping.write_denied(request.user, req):
            return denied
        req.delete()
        return Response(status=status.HTTP_204_NO_CONTENT)
    serializer = ServiceRequirementWriteSerializer(data=request.data, partial=True)
    serializer.is_valid(raise_exception=True)
    if error := _write(request, req, serializer.validated_data):
        return error
    return Response(_row(req))
