"""/api/v1/ssh-keys/: the sets, and where they are in place.

A key set lets people log in to machines, so every change needs an install admin
(a tag reaches hosts of every site) and a two-factor code.
"""

from __future__ import annotations

from django.db import transaction
from django.shortcuts import get_object_or_404
from drf_spectacular.utils import extend_schema
from rest_framework import status
from rest_framework.decorators import api_view, permission_classes
from rest_framework.permissions import IsAuthenticated
from rest_framework.response import Response

from apps.accounts.permissions import IsAdmin, is_admin_of
from vigil import hooks, scoping

from .api_schema import SshKeysErrorSerializer, SshKeySetSerializer, SshKeySetsSerializer
from .models import SshKeyPlacement, SshKeySet
from .placing import digest, refusal


def _change_denied(request):
    from apps.accounts.totp import require_totp_confirmation

    if not scoping.is_instance_admin(request.user):
        return Response({"detail": "install admins only"}, status=status.HTTP_403_FORBIDDEN)
    if error := require_totp_confirmation(request.user, request.data):
        return Response({"detail": f"Changing SSH keys needs confirmation: {error}", "needs_totp": True},
                        status=status.HTTP_401_UNAUTHORIZED)
    return None


def _changed(request, key_set, change):
    from .tasks import reconcile_ssh_keys

    transaction.on_commit(reconcile_ssh_keys.delay, robust=True)   # else the next pass does it
    hooks.emit("ssh_key_set_changed", key_set=key_set, user=request.user, change=change)


def _placement(row, sets) -> dict:
    key_set = sets.get(row.set_id)
    wanted = key_set is not None and key_set.enabled and key_set.user == row.user \
        and key_set.tag in (row.host.tags or [])
    why = refusal(row.host)
    if row.error:
        state, detail = "failed", row.error
    elif not wanted:
        state, detail = "removing", why
    elif row.applied == digest(key_set):
        state, detail = "applied", ""
    else:
        state, detail = ("refused", why) if why else ("waiting", "")
    return {"host": str(row.host_id), "hostname": row.host.hostname, "set_id": str(row.set_id),
            "set_name": row.set_name, "user": row.user, "state": state, "detail": detail,
            "sent_at": row.sent_at}


@extend_schema(methods=["GET"], responses={200: SshKeySetsSerializer})
@extend_schema(methods=["POST"], request=SshKeySetSerializer, responses={
    201: SshKeySetSerializer, 401: SshKeysErrorSerializer, 403: SshKeysErrorSerializer})
@api_view(["GET", "POST"])
@permission_classes([IsAuthenticated, IsAdmin])
def key_sets(request):
    if request.method == "GET":
        sets = {s.pk: s for s in SshKeySet.objects.all()}
        rows = list(SshKeyPlacement.objects.select_related("host").order_by("set_name", "host__hostname"))
        scoping.prime_site_ids([row.host for row in rows])
        return Response({"sets": SshKeySetSerializer(sets.values(), many=True).data,
                         "placements": [_placement(r, sets) for r in rows if is_admin_of(request.user, r.host)]})
    body = SshKeySetSerializer(data=request.data)
    body.is_valid(raise_exception=True)
    if denied := _change_denied(request):
        return denied
    key_set = body.save(created_by=request.user)
    _changed(request, key_set, "created")
    return Response(SshKeySetSerializer(key_set).data, status=status.HTTP_201_CREATED)


@extend_schema(methods=["PATCH"], request=SshKeySetSerializer, responses={
    200: SshKeySetSerializer, 401: SshKeysErrorSerializer, 403: SshKeysErrorSerializer})
@extend_schema(methods=["DELETE"], responses={204: None, 401: SshKeysErrorSerializer})
@api_view(["PATCH", "DELETE"])
@permission_classes([IsAuthenticated, IsAdmin])
def key_set_detail(request, set_id):
    key_set = get_object_or_404(SshKeySet, pk=set_id)
    if request.method == "DELETE":
        if denied := _change_denied(request):
            return denied
        _changed(request, key_set, "deleted")
        key_set.delete()
        return Response(status=status.HTTP_204_NO_CONTENT)
    body = SshKeySetSerializer(key_set, data=request.data, partial=True)
    body.is_valid(raise_exception=True)
    if denied := _change_denied(request):
        return denied
    key_set = body.save()
    _changed(request, key_set, "updated")
    return Response(SshKeySetSerializer(key_set).data)
