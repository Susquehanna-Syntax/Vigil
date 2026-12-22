"""/api/v1/backups/: the jobs, and the URL their tools report to."""

from __future__ import annotations

from django.conf import settings
from django.db import transaction
from django.shortcuts import get_object_or_404
from django.urls import reverse
from django.utils.timezone import now
from drf_spectacular.utils import extend_schema
from rest_framework import status
from rest_framework.decorators import (
    api_view, authentication_classes, permission_classes, throttle_classes,
)
from rest_framework.permissions import AllowAny, IsAuthenticated
from rest_framework.response import Response
from rest_framework.throttling import AnonRateThrottle

from apps.accounts.permissions import IsAdmin, is_admin_of, not_admin_of
from apps.hosts.models import Host
from vigil import hooks, scoping

from . import reports
from .api_schema import (
    BackupErrorSerializer, BackupJobSerializer, BackupJobTokenSerializer, BackupReportedSerializer,
    BackupReportSerializer,
)
from .models import BackupJob


class _ReportThrottle(AnonRateThrottle):
    """Per address. Many jobs may report from behind one, each at most every few minutes."""

    scope = "backup_report"
    rate = "600/hour"


def _judge_soon():
    from apps.alerts.tasks import evaluate_backup_jobs

    transaction.on_commit(evaluate_backup_jobs.delay, robust=True)   # else the next pass does it


@scoping.system_view(reason="backup report: the job's own token is the access control")
@extend_schema(auth=[], request=BackupReportSerializer, responses={
    200: BackupReportedSerializer, 400: BackupErrorSerializer, 401: BackupErrorSerializer})
@api_view(["POST"])
@authentication_classes([])
@permission_classes([AllowAny])
@throttle_classes([_ReportThrottle])
def report(request, job_id):
    job = reports.job_for(job_id, request.headers.get("Authorization", ""))
    if job is None:
        return Response({"detail": "Unknown job or wrong token."}, status=status.HTTP_401_UNAUTHORIZED)
    body = BackupReportSerializer(data=request.data)
    body.is_valid(raise_exception=True)
    data = body.validated_data
    stored = reports.store(job, data["status"], data.get("message") or "", data.get("finished_at"))
    if stored:
        _judge_soon()
    return Response({"stored": stored})


@extend_schema(methods=["GET"], responses=BackupJobSerializer(many=True))
@extend_schema(methods=["POST"], request=BackupJobSerializer, responses={
    201: BackupJobTokenSerializer, 403: BackupErrorSerializer})
@api_view(["GET", "POST"])
@permission_classes([IsAuthenticated, IsAdmin])
def jobs(request):
    if request.method == "GET":
        found = list(BackupJob.objects.select_related("host"))
        scoping.prime_site_ids([job.host for job in found])
        mine = [job for job in found if is_admin_of(request.user, job.host)]
        return Response(BackupJobSerializer(mine, many=True).data)
    body = BackupJobSerializer(data=request.data)
    body.fields["host"].queryset = Host.objects.all()   # those of the caller's sites
    body.is_valid(raise_exception=True)
    if denied := not_admin_of(request.user, [body.validated_data["host"]]):
        return denied
    token, token_hash = reports.new_token()
    job = body.save(token_hash=token_hash)
    _changed(request, job, "created")
    return _with_token(request, job, token, status.HTTP_201_CREATED)


@extend_schema(methods=["PATCH"], request=BackupJobSerializer, responses={
    200: BackupJobSerializer, 403: BackupErrorSerializer})
@extend_schema(methods=["DELETE"], responses={204: None, 403: BackupErrorSerializer})
@api_view(["PATCH", "DELETE"])
@permission_classes([IsAuthenticated, IsAdmin])
def job_detail(request, job_id):
    job = get_object_or_404(BackupJob.objects.select_related("host"), pk=job_id)
    if denied := not_admin_of(request.user, [job.host]):
        return denied
    if request.method == "DELETE":
        _changed(request, job, "deleted")
        job.delete()
        return Response(status=status.HTTP_204_NO_CONTENT)
    body = BackupJobSerializer(job, data=request.data, partial=True)
    body.fields["host"].queryset = Host.objects.all()
    body.is_valid(raise_exception=True)
    turned_on = body.validated_data.get("enabled") and not job.enabled
    job = body.save(**({"waiting_since": now()} if turned_on else {}))
    _changed(request, job, "updated")
    return Response(BackupJobSerializer(job).data)


@extend_schema(request=None, responses={200: BackupJobTokenSerializer, 403: BackupErrorSerializer})
@api_view(["POST"])
@permission_classes([IsAuthenticated, IsAdmin])
def job_rotate(request, job_id):
    """A new token. The old one stops working at once."""
    job = get_object_or_404(BackupJob.objects.select_related("host"), pk=job_id)
    if denied := not_admin_of(request.user, [job.host]):
        return denied
    token, job.token_hash = reports.new_token()
    job.save(update_fields=["token_hash"])
    _changed(request, job, "token changed")
    return _with_token(request, job, token)


def _with_token(request, job, token, code=status.HTTP_200_OK):
    path = reverse("backup-job-report", args=[job.pk])
    public = (settings.VIGIL_PUBLIC_URL or "").strip().rstrip("/")
    response = Response({"job": BackupJobSerializer(job).data, "token": token,
                         "report_url": public + path if public else request.build_absolute_uri(path)}, status=code)
    response["Cache-Control"] = "no-store"
    return response


def _changed(request, job, change):
    _judge_soon()
    hooks.emit("backup_job_changed", job=job, user=request.user, change=change)
