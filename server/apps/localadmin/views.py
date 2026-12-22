"""/api/v1/local-admin/: policies, a host's passwords, reveal and rotate.

Admins only. A password leaves in one response, the reveal, which needs a
two-factor code, is announced on the hook bus for the Business audit log, and
puts the password up for replacement.
"""

from __future__ import annotations

from django.shortcuts import get_object_or_404
from django.utils.timezone import now
from drf_spectacular.utils import extend_schema
from rest_framework import status
from rest_framework.decorators import api_view, permission_classes
from rest_framework.permissions import IsAuthenticated
from rest_framework.response import Response

from apps.accounts.permissions import IsAdmin, is_admin_of
from apps.hosts.models import Host
from apps.tasks.authz import run_denied
from vigil import hooks, scoping

from .api_schema import (
    LocalAdminErrorSerializer,
    LocalAdminHostSerializer,
    LocalAdminPolicyListSerializer,
    LocalAdminPolicySerializer,
    LocalAdminQueuedSerializer,
    LocalAdminRevealRequestSerializer,
    LocalAdminRevealSerializer,
    LocalAdminRotateRequestSerializer,
)
from .models import LocalAdminPolicy, LocalAdminSecret
from .rotation import AFTER_REVEAL, RotationRefused, policy_for, refusal, rotate, settle


def _instance_admins_only(request):
    # A tag reaches hosts of every site.
    if scoping.is_instance_admin(request.user):
        return None
    return Response({"detail": "install admins only"}, status=status.HTTP_403_FORBIDDEN)


def _needs_code(request, what):
    from apps.accounts.totp import require_totp_confirmation

    if error := require_totp_confirmation(request.user, request.data):
        return Response({"detail": f"{what} needs confirmation: {error}", "needs_totp": True},
                        status=status.HTTP_401_UNAUTHORIZED)
    return None


@extend_schema(methods=["GET"], responses={200: LocalAdminPolicyListSerializer})
@extend_schema(methods=["POST"], request=LocalAdminPolicySerializer,
               responses={201: LocalAdminPolicySerializer, 403: LocalAdminErrorSerializer})
@api_view(["GET", "POST"])
@permission_classes([IsAuthenticated, IsAdmin])
def policies(request):
    if request.method == "GET":
        rows = LocalAdminPolicy.objects.all()
        return Response({"policies": LocalAdminPolicySerializer(rows, many=True).data,
                         "defaults": LocalAdminPolicySerializer(LocalAdminPolicy()).data})
    if denied := _instance_admins_only(request):
        return denied
    body = LocalAdminPolicySerializer(data=request.data)
    body.is_valid(raise_exception=True)
    policy = body.save(created_by=request.user)
    hooks.emit("local_admin_policy_saved", policy=policy, user=request.user, change="created")
    return Response(body.data, status=status.HTTP_201_CREATED)


@extend_schema(methods=["PATCH"], request=LocalAdminPolicySerializer,
               responses={200: LocalAdminPolicySerializer, 403: LocalAdminErrorSerializer})
@extend_schema(methods=["DELETE"], request=None, responses={204: None})
@api_view(["PATCH", "DELETE"])
@permission_classes([IsAuthenticated, IsAdmin])
def policy_detail(request, policy_id):
    if denied := _instance_admins_only(request):
        return denied
    policy = get_object_or_404(LocalAdminPolicy, pk=policy_id)
    if request.method == "DELETE":
        # The hosts keep their passwords, and Vigil keeps them readable.
        policy.delete()
        hooks.emit("local_admin_policy_saved", policy=policy, user=request.user, change="deleted")
        return Response(status=status.HTTP_204_NO_CONTENT)
    body = LocalAdminPolicySerializer(policy, data=request.data, partial=True)
    body.is_valid(raise_exception=True)
    body.save()
    hooks.emit("local_admin_policy_saved", policy=policy, user=request.user, change="updated")
    return Response(body.data)


@extend_schema(responses={200: LocalAdminHostSerializer})
@api_view(["GET"])
@permission_classes([IsAuthenticated, IsAdmin])
def host_passwords(request, host_id):
    """What Vigil holds for one host, without any password in it."""
    host, denied = scoping.host_or_404(request, host_id)
    if denied:
        return denied
    settle(host)
    return Response(_host_row(host, policy_for(host)))


def _host_row(host, policy) -> dict:
    return {
        "host": str(host.pk),
        "hostname": host.hostname,
        "policy": policy.name if policy else None,
        "refusal": refusal(host),
        "passwords": [{
            "id": s.pk, "account": s.account, "state": s.state, "created_at": s.created_at,
            "set_at": s.set_at, "rotation_due": s.rotation_due, "revealed_at": s.revealed_at,
            "revealed_by": s.revealed_by.get_username() if s.revealed_by else None,
        } for s in host.local_admin_secrets.all()],
    }


@extend_schema(responses={200: LocalAdminHostSerializer(many=True)})
@api_view(["GET"])
@permission_classes([IsAuthenticated, IsAdmin])
def hosts(request):
    """Every host with a password here or a policy that covers it, of the sites
    the caller is an admin of. No password is in it."""
    policies = list(LocalAdminPolicy.objects.filter(enabled=True))
    waiting = Host.objects.filter(local_admin_secrets__state=LocalAdminSecret.State.PENDING)
    for host in waiting:
        settle(host)
    found = scoping.prime_site_ids(Host.objects.order_by("hostname").prefetch_related(
        "local_admin_secrets__revealed_by"))
    rows = [_host_row(host, policy_for(host, policies)) for host in found
            if is_admin_of(request.user, host)]
    return Response([row for row in rows if row["policy"] or row["passwords"]])


@extend_schema(request=LocalAdminRevealRequestSerializer, responses={
    200: LocalAdminRevealSerializer, 401: LocalAdminErrorSerializer})
@api_view(["POST"])
@permission_classes([IsAuthenticated, IsAdmin])
def reveal(request, host_id):
    host, denied = scoping.host_or_404(request, host_id)
    if denied:
        return denied
    if denied := run_denied(request.user, [host]):
        return denied
    wanted = str(request.data.get("password_id") or "")
    secret = host.local_admin_secrets.filter(pk=wanted).first() if wanted.isdecimal() else None
    if secret is None:
        return Response({"detail": "Not found"}, status=status.HTTP_404_NOT_FOUND)
    if denied := _needs_code(request, "Showing a local admin password"):
        return denied
    settle(host)
    secret = host.local_admin_secrets.filter(pk=secret.pk).first()
    if secret is None:
        return Response({"detail": "Not found"}, status=status.HTTP_404_NOT_FOUND)

    password = secret.get_password()
    secret.revealed_at, secret.revealed_by = now(), request.user
    if secret.state == LocalAdminSecret.State.CURRENT:
        soon = secret.revealed_at + AFTER_REVEAL
        secret.rotation_due = min(secret.rotation_due or soon, soon)
    secret.save(update_fields=["revealed_at", "revealed_by", "rotation_due"])
    hooks.emit("local_admin_revealed", host=host, user=request.user, account=secret.account,
               state=secret.state)
    answer = Response({"account": secret.account, "password": password,
                       "rotation_due": secret.rotation_due})
    answer["Cache-Control"] = "no-store"
    return answer


@extend_schema(request=LocalAdminRotateRequestSerializer, responses={
    202: LocalAdminQueuedSerializer, 401: LocalAdminErrorSerializer, 409: LocalAdminErrorSerializer})
@api_view(["POST"])
@permission_classes([IsAuthenticated, IsAdmin])
def rotate_now(request, host_id):
    host, denied = scoping.host_or_404(request, host_id)
    if denied:
        return denied
    if denied := run_denied(request.user, [host]):
        return denied
    if denied := _needs_code(request, "Changing the local admin password"):
        return denied
    try:
        task = rotate(host, request.user)
    except RotationRefused as exc:
        return Response({"detail": str(exc)}, status=status.HTTP_409_CONFLICT)
    hooks.emit("local_admin_rotated", host=host, user=request.user, task=task)
    return Response({"task": str(task.pk)}, status=status.HTTP_202_ACCEPTED)
