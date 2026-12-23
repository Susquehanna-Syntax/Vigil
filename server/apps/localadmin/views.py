"""/api/v1/local-admin/: policies, a host's passwords, reveal and rotate.

Admins only. A password leaves in one response, the reveal, which needs a
two-factor code, is announced on the hook bus for the Business audit log, and
puts the password up for replacement.
"""

from __future__ import annotations

from django.shortcuts import get_object_or_404
from django.db.models import Count
from django.utils.timezone import now
from drf_spectacular.utils import extend_schema
from rest_framework import status
from rest_framework.decorators import api_view, permission_classes
from rest_framework.permissions import IsAuthenticated
from rest_framework.response import Response

from apps.accounts.permissions import IsAdmin, is_admin_of
from apps.hosts.models import Host, HostAccount
from apps.remote.models import os_family
from apps.tasks.authz import run_denied
from vigil import hooks, scoping

from .api_schema import (
    LocalAdminErrorSerializer,
    LocalAdminHostSerializer,
    LocalAdminKnownAccountSerializer,
    LocalAdminPolicyListSerializer,
    LocalAdminPolicySerializer,
    LocalAdminQueuedSerializer,
    LocalAdminRevealRequestSerializer,
    LocalAdminRevealSerializer,
    LocalAdminRotateAllSerializer,
    LocalAdminRotateRequestSerializer,
)
from .models import LocalAdminPolicy, LocalAdminSecret
from .rotation import (
    RotationRefused,
    end_shared,
    policies_for,
    refusal,
    rotate,
    rotate_all,
    seen,
    settle,
)


def _instance_admins_only(request):
    # A policy can reach hosts of every site.
    if scoping.is_instance_admin(request.user):
        return None
    return Response({"detail": "install admins only"}, status=status.HTTP_403_FORBIDDEN)


def _willing_hosts():
    return Host.objects.filter(agent_allow_local_admin=True)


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
    if denied := _needs_code(request, "Looking after an account"):
        return denied
    policy = body.save(created_by=request.user)
    hooks.emit("local_admin_policy_saved", policy=policy, user=request.user, change="created")
    if policy.enabled:
        rotate_all(policy, _willing_hosts(), request.user)     # one machine, to begin with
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
    if denied := _needs_code(request, "Changing which passwords Vigil looks after"):
        return denied
    before = (policy.windows_account, policy.linux_account)
    policy = body.save()
    if before != (policy.windows_account, policy.linux_account):
        policy.proven_at = None     # another account: one machine first again
        policy.save(update_fields=["proven_at"])
    if policy.shared_password is not None and not policy.same_everywhere:
        end_shared(policy, now())   # each machine gets its own at the next pass
        policy.shared_password = policy.shared_since = policy.shared_until = None
        policy.save(update_fields=["shared_password", "shared_since", "shared_until"])
    hooks.emit("local_admin_policy_saved", policy=policy, user=request.user, change="updated")
    return Response(body.data)


@extend_schema(request=LocalAdminRotateRequestSerializer, responses={
    202: LocalAdminRotateAllSerializer, 401: LocalAdminErrorSerializer, 403: LocalAdminErrorSerializer})
@api_view(["POST"])
@permission_classes([IsAuthenticated, IsAdmin])
def policy_rotate(request, policy_id):
    """New passwords now, on every host of a policy. While no host has confirmed
    one, a single host is tried."""
    if denied := _instance_admins_only(request):
        return denied
    policy = get_object_or_404(LocalAdminPolicy, pk=policy_id)
    if denied := _needs_code(request, "Changing these passwords"):
        return denied
    waiting = Host.objects.filter(local_admin_secrets__policy=policy,
                                  local_admin_secrets__state=LocalAdminSecret.State.PENDING)
    for host in waiting.distinct():
        settle(host)
    policy.refresh_from_db()
    queued = rotate_all(policy, _willing_hosts(), request.user)
    hooks.emit("local_admin_policy_saved", policy=policy, user=request.user, change="rotated")
    return Response({"queued": queued}, status=status.HTTP_202_ACCEPTED)


@extend_schema(responses={200: LocalAdminKnownAccountSerializer(many=True)})
@api_view(["GET"])
@permission_classes([IsAuthenticated, IsAdmin])
def known_accounts(request):
    """The admin accounts hosts report, to choose from when adding one."""
    if denied := _instance_admins_only(request):
        return denied
    counts = {}
    for row in (HostAccount.objects.filter(admin=True).exclude(name="root")
                .values("name", "host__os").annotate(hosts=Count("host", distinct=True)).order_by()):
        system = os_family(row["host__os"])
        if system in ("windows", "linux"):
            counts[row["name"], system] = counts.get((row["name"], system), 0) + row["hosts"]
    return Response([{"name": name, "system": system, "hosts": hosts} for (name, system), hosts
                     in sorted(counts.items(), key=lambda item: (-item[1], item[0]))])


@extend_schema(responses={200: LocalAdminHostSerializer(many=True)})
@api_view(["GET"])
@permission_classes([IsAuthenticated, IsAdmin])
def host_passwords(request, host_id):
    """What Vigil holds for one host, without any password in it."""
    host, denied = scoping.host_or_404(request, host_id)
    if denied:
        return denied
    settle(host)
    return Response(_host_rows(host, policies_for(host)))


def _problem(secret) -> str:
    """What the host said when it could not set this password (scrubbed when it arrived)."""
    if secret.state != LocalAdminSecret.State.UNCONFIRMED or secret.task is None:
        return ""
    return (secret.task.result_output or "").strip()[:200]


def _host_rows(host, covered) -> list[dict]:
    """One row for each account of *host* that is looked after, or was."""
    accounts = {account.lower(): (account, policy) for account, policy in covered.items()}
    passwords = {}
    for secret in host.local_admin_secrets.all():
        accounts.setdefault(secret.account.lower(), (secret.account, None))
        passwords.setdefault(secret.account.lower(), []).append(secret)
    why_not = refusal(host)
    return [{
        "host": str(host.pk),
        "hostname": host.hostname,
        "account": account,
        "policy": policy.name if policy else None,
        "policy_id": policy.pk if policy else None,
        "refusal": why_not,
        "passwords": [{
            "id": s.pk, "account": s.account, "state": s.state, "created_at": s.created_at,
            "set_at": s.set_at, "rotation_due": s.rotation_due, "revealed_at": s.revealed_at,
            "revealed_by": s.revealed_by.get_username() if s.revealed_by else None,
            "shared": s.shared, "problem": _problem(s),
        } for s in passwords.get(key, ())],
    } for key, (account, policy) in sorted(accounts.items())]


@extend_schema(responses={200: LocalAdminHostSerializer(many=True)})
@api_view(["GET"])
@permission_classes([IsAuthenticated, IsAdmin])
def hosts(request):
    """Every host with a password here or a policy that covers it, of the sites
    the caller is an admin of. No password is in it."""
    enabled = list(LocalAdminPolicy.objects.filter(enabled=True))
    waiting = Host.objects.filter(local_admin_secrets__state=LocalAdminSecret.State.PENDING)
    for host in waiting.distinct():
        settle(host)
    found = scoping.prime_site_ids(Host.objects.order_by("hostname").prefetch_related(
        "local_admin_secrets__revealed_by", "local_admin_secrets__task"))
    return Response([row for host in found if is_admin_of(request.user, host)
                     for row in _host_rows(host, policies_for(host, enabled))])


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
    # It opens other machines too, so an admin of this one's site is not enough.
    if secret.shared and (denied := _instance_admins_only(request)):
        return denied
    if denied := _needs_code(request, "Showing a local admin password"):
        return denied
    settle(host)
    secret = host.local_admin_secrets.filter(pk=secret.pk).first()
    if secret is None:
        return Response({"detail": "Not found"}, status=status.HTTP_404_NOT_FOUND)

    password = secret.get_password()
    seen(secret, request.user)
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
    covered = policies_for(host)
    account = request.data.get("account") or (next(iter(covered)) if len(covered) == 1 else None)
    policy = covered.get(account) if isinstance(account, str) else None
    if policy is None:
        return Response({"detail": "Say which account, one that Vigil looks after on this host."},
                        status=status.HTTP_409_CONFLICT)
    if policy.same_everywhere:
        return Response({"detail": f"{account} has one password on all its machines. "
                                   "Change it for all of them."}, status=status.HTTP_409_CONFLICT)
    try:
        task = rotate(host, policy, request.user)
    except RotationRefused as exc:
        return Response({"detail": str(exc)}, status=status.HTTP_409_CONFLICT)
    hooks.emit("local_admin_rotated", host=host, user=request.user, task=task)
    return Response({"task": str(task.pk)}, status=status.HTTP_202_ACCEPTED)
