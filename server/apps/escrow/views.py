"""The /api/v1/escrow/ endpoints: per-host card, collect, reveal, rotate.

Pattern-for-pattern with the stacks .env reveal (M11): admin-only, TOTP on
the door, an event on the bus so the Business audit logs it, and the secret
travelling in exactly one response.
"""

from __future__ import annotations

from drf_spectacular.utils import extend_schema
from rest_framework import status
from rest_framework.decorators import api_view, permission_classes
from rest_framework.permissions import IsAuthenticated
from rest_framework.response import Response

from apps.accounts.permissions import IsAdmin
from apps.hosts.models import Host
from apps.tasks.authz import run_denied
from apps.tasks.models import Task
from vigil import hooks, scoping

from .api_schema import (
    EscrowErrorSerializer,
    EscrowHostSerializer,
    EscrowQueuedSerializer,
    EscrowRevealRequestSerializer,
    EscrowRevealSerializer,
    EscrowRotateRequestSerializer,
    EscrowTotpErrorSerializer,
)
from .ingest import FEATURE, find_payload
from .models import RecoveryKey
from .tasks import EscrowNotAllowed, queue_recovery_keys


def _host_or_none(request, host_id) -> Host | None:
    try:
        host = Host.objects.get(pk=host_id)
    except (Host.DoesNotExist, ValueError):
        return None
    if not scoping.host_in_scope(request.user, host, app="inventory"):
        return None
    return host


_NOT_OPTED_IN = ("this host's agent has not opted in — set "
                 "allow_recovery_escrow: true in its agent.yml")
_NOT_ADVERTISED = ("needs agent 2027.1 — this host has not reported "
                   "the recovery_escrow feature")


def _totp_error(request, words: str) -> Response | None:
    from apps.accounts.totp import require_totp_confirmation

    if error := require_totp_confirmation(request.user, request.data):
        return Response(
            {"detail": f"{words} needs confirmation: {error}", "needs_totp": True},
            status=status.HTTP_401_UNAUTHORIZED,
        )
    return None


def _sealed_local_admin(host) -> dict:
    """acct.2's sealed admin account, when this host was built with one.

    A macOS rotate needs credentials that can unlock FileVault; the rebuild
    profile that installed the machine is the one place Vigil keeps such an
    account sealed. Hosts never rebuilt carry nothing, and the agent refuses
    the rotate with its own clear message.
    """
    try:
        from apps.reprovision.models import RebuildJob
    except ImportError:  # pragma: no cover - reprovision ships with the core
        return {}
    job = (RebuildJob.objects.filter(host=host, profile__isnull=False)
           .select_related("profile").order_by("-requested_at").first())
    profile = job.profile if job else None
    if not profile or not profile.admin_username:
        return {}
    from apps.hosts.crypto import decrypt_secret

    password = decrypt_secret(bytes(profile.admin_password_encrypted or b""))
    if not password:
        return {}
    return {"admin_username": profile.admin_username, "admin_password": password}


@extend_schema(responses={200: EscrowHostSerializer, 404: EscrowErrorSerializer})
@api_view(["GET"])
@permission_classes([IsAuthenticated, IsAdmin])
def host_escrow(request, host_id):
    """Everything the drawer's Encryption card shows for one host.

    Volume/protection state comes from the last recovery result the agent
    reported (that stored copy is already key-stripped); the escrow answer
    comes from RecoveryKey itself, which is what reveal actually acts on.
    No key material is ever in this response.
    """
    host = _host_or_none(request, host_id)
    if host is None:
        return Response({"error": "Not found"}, status=status.HTTP_404_NOT_FOUND)

    snapshot, collected_at = None, None
    # Only the escrow action's own results: any other task's output (a
    # run_command echoing JSON) must not be able to paint this card.
    for task in Task.objects.filter(host=host, state=Task.State.COMPLETED,
                                    action="recovery_keys_collect",
                                    completed_at__isnull=False) \
                            .order_by("-completed_at")[:20]:
        snapshot = find_payload(task.result_output or "")
        if snapshot:
            collected_at = task.completed_at
            break

    volumes = [{
        "volume": str(v.get("volume") or ""),
        "protection": str(v.get("protection") or "unknown"),
        "protected": bool(v.get("protected")),
        "key_available": bool(v.get("key_available")),
        "added": bool(v.get("added")),
        "protectors": len(v.get("protectors") or []),
    } for v in (snapshot or {}).get("volumes") or []]

    keys = [{
        "id": row.pk,
        "volume": row.volume,
        "protector_id": row.protector_id,
        "collected_at": row.collected_at,
        "revealed_at": row.revealed_at,
    } for row in RecoveryKey.objects.filter(host=host)]

    return Response({
        "host": str(host.id),
        "advertised": FEATURE in (host.agent_features or []),
        "allowed": bool(host.agent_allow_recovery_escrow),
        "platform": (snapshot or {}).get("platform"),
        "action": (snapshot or {}).get("action"),
        "collected_at": collected_at,
        "volumes": volumes,
        "keys": keys,
    })


def start(host, user, action: str) -> Task:
    """Queue a "collect" or a "rotate". Raises EscrowNotAllowed with the reason."""
    if FEATURE not in (host.agent_features or []):
        raise EscrowNotAllowed(_NOT_ADVERTISED)
    if not host.agent_allow_recovery_escrow:
        raise EscrowNotAllowed(_NOT_OPTED_IN)
    rotating = action == "rotate"
    task = queue_recovery_keys(host, user, action=action, add_if_missing=True,
                               admin_credentials=_sealed_local_admin(host) if rotating else None)
    if rotating:
        hooks.emit("recovery_keys_rotated", host=host, user=user, task=task)
    return task


@extend_schema(request=None, responses={
    202: EscrowQueuedSerializer, 400: EscrowErrorSerializer,
    404: EscrowErrorSerializer})
@api_view(["POST"])
@permission_classes([IsAuthenticated, IsAdmin])
def collect_now(request, host_id):
    """Queue a collect on demand; the weekly beat asks the same question.

    The consent that matters is the agent's own (``allow_recovery_escrow``
    in agent.yml) — this refuses early, with the reason, rather than letting
    the task go out and fail on the host.
    """
    host = _host_or_none(request, host_id)
    if host is None:
        return Response({"error": "Not found"}, status=status.HTTP_404_NOT_FOUND)
    if err := run_denied(request.user, [host]):
        return err
    try:
        task = start(host, request.user, "collect")
    except EscrowNotAllowed as exc:
        return Response({"error": str(exc)}, status=status.HTTP_400_BAD_REQUEST)
    return Response({"task": str(task.id)}, status=status.HTTP_202_ACCEPTED)


@extend_schema(request=EscrowRevealRequestSerializer, responses={
    200: EscrowRevealSerializer, 401: EscrowTotpErrorSerializer,
    404: EscrowErrorSerializer})
@api_view(["POST"])
@permission_classes([IsAuthenticated, IsAdmin])
def reveal_key(request, host_id):
    """The key in the clear — TOTP, every time, and the audit row remembers.

    Existence first (a key of another host is simply not here), confirmation
    second: the TOTP gates unsealing, not the shape of the row.
    """
    host = _host_or_none(request, host_id)
    if host is None:
        return Response({"error": "Not found"}, status=status.HTTP_404_NOT_FOUND)
    # At least as strict as collect and rotate: a key in the clear is more
    # than either of them hands out.
    if err := run_denied(request.user, [host]):
        return err
    try:
        row = RecoveryKey.objects.get(pk=request.data.get("key_id"), host=host)
    except (RecoveryKey.DoesNotExist, ValueError, TypeError):
        return Response({"error": "Not found"}, status=status.HTTP_404_NOT_FOUND)
    if err := _totp_error(request, "Showing a recovery key"):
        return err

    plaintext = row.get_key()
    from django.utils.timezone import now

    row.revealed_at = now()
    row.revealed_by = request.user
    row.save(update_fields=["revealed_at", "revealed_by"])
    hooks.emit("recovery_key_revealed", host=host, user=request.user,
               key_id=row.pk, volume=row.volume)
    return Response({"key": plaintext, "volume": row.volume,
                     "protector_id": row.protector_id})


@extend_schema(request=EscrowRotateRequestSerializer, responses={
    202: EscrowQueuedSerializer, 400: EscrowErrorSerializer,
    401: EscrowTotpErrorSerializer, 404: EscrowErrorSerializer})
@api_view(["POST"])
@permission_classes([IsAuthenticated, IsAdmin])
def rotate_keys(request, host_id):
    """Queue a rotate: new protector in, the revealed one on its way out.

    Rotating changes the machine's key material, so it carries the same TOTP
    and audit treatment as the reveal that prompted it. The task arrives
    sealed-but-plaintext inside the signed envelope (the agent's own
    ``allow_recovery_escrow`` gate is what lets it run); the result replaces
    the stored records through the same ingest that collected them.
    """
    host = _host_or_none(request, host_id)
    if host is None:
        return Response({"error": "Not found"}, status=status.HTTP_404_NOT_FOUND)
    if err := run_denied(request.user, [host]):
        return err
    if err := _totp_error(request, "Rotating recovery keys"):
        return err
    try:
        task = start(host, request.user, "rotate")
    except EscrowNotAllowed as exc:
        return Response({"error": str(exc)}, status=status.HTTP_400_BAD_REQUEST)
    return Response({"task": str(task.id)}, status=status.HTTP_202_ACCEPTED)
