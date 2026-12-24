"""Lost-device lock and wipe endpoints (phase lock.1b).

The agent half (``device_lock`` / ``device_unlock`` / ``device_wipe``) shipped
in lock.1a and refuses these actions unless its owner turned them on in
agent.yml; the two flags it reports at check-in are what these views honour,
so the dashboard can never reach a machine whose operator declined. On top of
that the server adds what the operator's local config cannot express:
2FA on every call, an audit row on every mutation, and — because a wipe is
irreversible and macOS/Linux have no MDM fallback — a second admin's approval
within 24 hours for the wipe alone.

Preconditions known before the code is spent are checked first: a refused
request must leave the one-time code good for the corrected retry, the same
rule ``host_update_agent`` follows for its duplicate check.
"""
from datetime import timedelta

from drf_spectacular.utils import extend_schema

from ..api_schema import (
    HostsErrorSerializer,
    HostsLockRequestSerializer,
    HostsTaskQueuedSerializer,
    HostsTotpSerializer,
    HostsUnlockSerializer,
    HostsWipeApprovalSerializer,
    HostsWipeRequestedSerializer,
)
from ..models import DangerousActionApproval
from ._common import *  # noqa: F401,F403

#: The approval window from the phase spec: a stale "wipe that laptop" request
#: must not survive the week it was made in.
APPROVAL_WINDOW = timedelta(hours=24)

#: Feature strings the lock.1a agent advertises; an older agent that says
#: neither gets "needs agent 2027.1" instead of a task it would refuse.
LOCK_FEATURE = "device_lock"
WIPE_FEATURE = "device_wipe_windows"

#: The message becomes the lock screen text on the device — long enough for a
#: contact number, short enough to stay sane in the agent's payload.
MAX_MESSAGE_LEN = 500


def _audit(user, action: str, target: str) -> None:
    """Audit a mutation. Core must not hard-depend on apps_business."""
    try:
        from apps_business.audits.models import record
    except ImportError:
        return
    record(action, user=user, target=target)


def _capability_denied(request, host):
    """A viewer must not be able to lock a machine, code or no code.

    ``hosts/update_agent`` is the existing "drive this agent" capability —
    the same one the forced self-update requires; a lost-device action is no
    less a task dispatch than that."""
    if not can(request.user, scoping.scope_of(host), "hosts", "update_agent"):
        return Response({"error": "Not permitted"}, status=status.HTTP_403_FORBIDDEN)
    return None


def agent_refusal(host, action):
    """Why this host's agent would refuse *action*, or None to run it.

    Mirrors ``apps.tasks.refusals`` (the warning the deploy picker shows):
    the flag the agent reported, a monitor-mode agent that runs nothing, and
    an agent too old to know the action at all."""
    flag = "agent_allow_device_wipe" if action == "device_wipe" else "agent_allow_device_lock"
    feature = WIPE_FEATURE if action == "device_wipe" else LOCK_FEATURE
    if not getattr(host, flag):
        setting = "allow_device_wipe" if action == "device_wipe" else "allow_device_lock"
        return (f"The agent on this host has not enabled {setting} in agent.yml — "
                "a device action would be refused there")
    if host.mode == Host.Mode.MONITOR:
        return "Host is in monitor mode — it does not execute tasks"
    if feature not in (host.agent_features or []):
        return f"needs agent 2027.1 — this host's agent does not advertise {feature}"
    return None


def live_task(host, action):
    return Task.objects.filter(
        host=host, action=action,
        state__in=[Task.State.PENDING, Task.State.DISPATCHED, Task.State.EXECUTING],
    ).first()


def _queued(task):
    return Response({"status": "queued", "task_id": str(task.id)},
                    status=status.HTTP_201_CREATED)


def _already_queued(task):
    return Response({"status": "already_queued", "task_id": str(task.id)},
                    status=status.HTTP_409_CONFLICT)


def _is_admin(request, host) -> bool:
    """Wipes are admins only — request and approval both. ``can()`` above
    answers "may drive the agent"; this answers "may end a machine"."""
    from apps.accounts.permissions import is_admin_of
    return is_admin_of(request.user, host)


def _lock_params(host, message) -> dict:
    """The lock message, and the accounts Vigil holds a password of: locking
    those too would leave nobody a way in."""
    params = {"message": message[:MAX_MESSAGE_LEN]}
    managed = host.local_admin_secrets.exclude(state="previous").values_list("account", flat=True)
    if managed := sorted(set(managed)):
        params["managed_admins"] = managed
    return params


def _host_action(request, host, action):
    """lock/unlock share everything but the action name, the audit verb and
    the message; *action* is the task action either way."""
    from apps.accounts.totp import require_totp_confirmation

    message = ""
    if action == "device_lock":
        message = str(request.data.get("message") or "").strip()
        if not message:
            return Response(
                {"error": "A message is required — the agent shows it on the locked device."},
                status=status.HTTP_400_BAD_REQUEST)
    refusal = agent_refusal(host, action)
    if refusal:
        return Response({"error": refusal}, status=status.HTTP_400_BAD_REQUEST)
    # Checked before the code is spent, like the update-agent duplicate guard.
    existing = live_task(host, action)
    if existing:
        return _already_queued(existing)
    error = require_totp_confirmation(request.user, request.data)
    if error:
        return Response({"error": error}, status=status.HTTP_401_UNAUTHORIZED)
    return _queued(start(host, request.user, action, message))


def start(host, user, action, message="") -> Task:
    """Send the lock or the unlock. The caller has asked everything there is to ask."""
    task = Task.objects.create(
        host=host,
        requested_by=user,
        action=action,
        params=_lock_params(host, message) if action == "device_lock" else {},
        risk_level=Task.RiskLevel.HIGH,
        state=Task.State.PENDING,
        nonce=secrets.token_hex(32),
    )
    _audit(user, f"host.{action}", host.hostname)
    return task


@extend_schema(request=HostsLockRequestSerializer,
               responses={201: HostsTaskQueuedSerializer,
                          400: HostsErrorSerializer,
                          401: HostsErrorSerializer,
                          403: HostsErrorSerializer,
                          404: HostsErrorSerializer,
                          409: HostsTaskQueuedSerializer})
@api_view(["POST"])
@permission_classes([IsAuthenticated])
def host_lock(request, host_id):
    """Put a lost or stolen machine into lost mode: the agent locks every
    session, shows *message* at the login screen and reboots. 2FA-gated,
    audited, and refused unless the agent opted in at check-in."""
    host, denied = scoping.host_or_404(request, host_id)
    if denied:
        return denied
    denied = _capability_denied(request, host)
    if denied:
        return denied
    return _host_action(request, host, "device_lock")


@extend_schema(request=HostsUnlockSerializer,
               responses={201: HostsTaskQueuedSerializer,
                          400: HostsErrorSerializer,
                          401: HostsErrorSerializer,
                          403: HostsErrorSerializer,
                          404: HostsErrorSerializer,
                          409: HostsTaskQueuedSerializer})
@api_view(["POST"])
@permission_classes([IsAuthenticated])
def host_unlock(request, host_id):
    """Leave lost mode: the agent reverses exactly what its lock recorded.
    Same gate as the lock — the flags say the agent accepts the action, the
    code says who is asking."""
    host, denied = scoping.host_or_404(request, host_id)
    if denied:
        return denied
    denied = _capability_denied(request, host)
    if denied:
        return denied
    return _host_action(request, host, "device_unlock")


@extend_schema(request=HostsWipeApprovalSerializer,
               responses={201: HostsWipeRequestedSerializer,
                          400: HostsErrorSerializer,
                          401: HostsErrorSerializer,
                          403: HostsErrorSerializer,
                          404: HostsErrorSerializer,
                          409: HostsErrorSerializer})
@api_view(["POST"])
@permission_classes([IsAuthenticated])
def host_wipe_request(request, host_id):
    """Ask for a wipe (Windows only — the agent says so; there is no MDM
    from here on macOS or Linux). Nothing is destroyed by this call.

    The requester's 2FA opens the request, not the wipe: it stands for 24
    hours for a *different* admin to approve. The hostname has to be typed
    out first, and that is checked before the code is spent, so a typo costs
    a correction and not a fresh code.
    """
    from apps.accounts.totp import require_totp_confirmation

    host, denied = scoping.host_or_404(request, host_id)
    if denied:
        return denied
    denied = _capability_denied(request, host)
    if denied:
        return denied
    if str(request.data.get("confirm_hostname") or "").strip() != host.hostname:
        return Response(
            {"error": "Type the hostname to confirm the wipe."},
            status=status.HTTP_400_BAD_REQUEST)
    if refusal := wipe_refusal(host):
        return Response({"error": refusal}, status=status.HTTP_400_BAD_REQUEST)
    # A second request would only date the first one's clock. Before the code
    # is spent, for the same reason as the hostname.
    if _pending_wipe(host):
        return Response({"error": "A wipe request for this host is already awaiting approval."},
                        status=status.HTTP_409_CONFLICT)
    if not _is_admin(request, host):
        return Response({"error": "Administrator access required to request a wipe."},
                        status=status.HTTP_403_FORBIDDEN)
    error = require_totp_confirmation(request.user, request.data)
    if error:
        return Response({"error": error}, status=status.HTTP_401_UNAUTHORIZED)
    approval = request_wipe(host, request.user)
    return Response({"status": "pending_approval", "approval_id": str(approval.id),
                     "expires_at": approval.expires_at.isoformat()},
                    status=status.HTTP_201_CREATED)


def wipe_refusal(host):
    """Why this host cannot be wiped, or None.

    Every 2027.1 agent advertises the feature; only Windows has the MDM wipe. Said
    now rather than after two admins have signed off."""
    if refusal := agent_refusal(host, "device_wipe"):
        return refusal
    if "windows" not in (host.os or "").lower():
        return ("Remote wipe is Windows only: there is no MDM wipe on macOS or Linux. "
                "Lock the device instead.")
    return None


def request_wipe(host, user) -> DangerousActionApproval:
    """Open the request that a different admin has to approve."""
    approval = DangerousActionApproval.objects.create(
        requester=user, host=host, action="device_wipe", expires_at=now() + APPROVAL_WINDOW)
    _audit(user, "host.device_wipe_request", host.hostname)
    return approval


def pending_wipe_approval(host):
    """The one wipe request a second admin still stands behind, if any
    (lock.1b refuses a second pending request, so there is at most one)."""
    return DangerousActionApproval.objects.filter(
        host=host, action="device_wipe", approved_at__isnull=True,
        expires_at__gt=now()).first()


def _pending_wipe(host):
    return pending_wipe_approval(host) is not None


@extend_schema(request=HostsTotpSerializer,
               responses={201: HostsTaskQueuedSerializer,
                          400: HostsErrorSerializer,
                          401: HostsErrorSerializer,
                          403: HostsErrorSerializer,
                          404: HostsErrorSerializer,
                          409: HostsErrorSerializer,
                          410: HostsErrorSerializer})
@api_view(["POST"])
@permission_classes([IsAuthenticated])
def host_wipe_approve(request, host_id, approval_id):
    """A second admin's approval is what queues the wipe.

    The requester is refused their own request — 4-eyes is the whole point —
    and a request whose 24 hours have passed is gone rather than waiting.
    The wipe task then carries the requester's name; the approval row says
    who agreed to it.
    """
    from apps.accounts.totp import require_totp_confirmation

    host, denied = scoping.host_or_404(request, host_id)
    if denied:
        return denied
    denied = _capability_denied(request, host)
    if denied:
        return denied
    approval = get_object_or_404(DangerousActionApproval, pk=approval_id, host=host)
    if not _is_admin(request, host):
        return Response({"error": "Administrator access required to approve a wipe."},
                        status=status.HTTP_403_FORBIDDEN)
    if approval.requester_id == request.user.id:
        return Response({"error": "The admin who requested the wipe cannot approve it themselves."},
                        status=status.HTTP_403_FORBIDDEN)
    if approval.approved_at is not None:
        return Response({"error": "This wipe request has already been approved."},
                        status=status.HTTP_409_CONFLICT)
    if now() >= approval.expires_at:
        return Response({"error": "This wipe request has expired; request it again."},
                        status=status.HTTP_410_GONE)
    error = require_totp_confirmation(request.user, request.data)
    if error:
        return Response({"error": error}, status=status.HTTP_401_UNAUTHORIZED)
    # Claim the request atomically: two admins approving at once must queue
    # one wipe, not two.
    claimed = DangerousActionApproval.objects.filter(
        pk=approval.pk, approved_at__isnull=True, expires_at__gt=now(),
    ).update(approver=request.user, approved_at=now())
    if not claimed:
        return Response({"error": "This wipe request has already been approved."},
                        status=status.HTTP_409_CONFLICT)
    task = Task.objects.create(
        host=host,
        requested_by=approval.requester,
        action="device_wipe",
        params={},
        risk_level=Task.RiskLevel.HIGH,
        state=Task.State.PENDING,
        nonce=secrets.token_hex(32),
    )
    _audit(request.user, "host.device_wipe", host.hostname)
    return _queued(task)


#: How the lock.1a agent's output line names the accounts it left enabled.
_SKIPPED_MARK = "; skipped (name not safe to pass to a command): "


def _lock_report(task):
    """Which accounts stayed enabled when the lock ran. A single-action task
    reports its output line and no structured data (and the step-result
    store keeps scalars only, so a list would be dropped there anyway), so
    the names come from the line the agent wrote. Nothing found, nothing
    shown: a banner must not invent names."""
    output = task.result_output or ""
    if _SKIPPED_MARK not in output:
        return []
    tail = output.split(_SKIPPED_MARK, 1)[1].splitlines()[0]
    return [name.strip()[:60] for name in tail.split(", ") if name.strip()][:50]


def lost_mode_state(host) -> dict:
    """What the drawer banner shows: is the machine lost right now, and is a
    wipe waiting on someone else. Derived from task outcomes rather than a
    stored flag — the agent's report is the only witness of what the device
    actually did, and a newer unlock retires the lock the same way it
    happened on the machine."""
    last = (Task.objects.filter(host=host, action__in=("device_lock", "device_unlock"),
                                state=Task.State.COMPLETED)
            .order_by("-completed_at", "-id").first())
    locked = bool(last and last.action == "device_lock")
    approval = pending_wipe_approval(host)
    return {
        "locked": locked,
        "locked_at": last.completed_at.isoformat() if locked and last.completed_at else None,
        "skipped_users": _lock_report(last) if locked else [],
        "wipe_pending": approval is not None,
        # Who to put on the drawer's Approve button (lock.1c), and who may
        # not press it: the requester sees the wait, never the button.
        "wipe_request": None if approval is None else {
            "id": approval.id,
            "requester": approval.requester.username,
            "expires_at": approval.expires_at.isoformat(),
        },
    }


def lost_device_permissions(request, host) -> dict:
    """What this user may do from the drawer's lost-device controls (lock.1c).

    The same checks the endpoints apply, so the drawer never offers a button
    the server would refuse for who the user is: ``drive`` is the lock/unlock
    capability, ``wipe`` the admin rule behind a wipe request, and
    ``approve`` that rule for someone other than the requester of the
    pending wipe.
    """
    drive = _capability_denied(request, host) is None
    admin = drive and _is_admin(request, host)
    approval = pending_wipe_approval(host)
    return {
        "drive": drive,
        "wipe": admin,
        "approve": bool(admin and approval is not None
                        and approval.requester_id != request.user.id),
    }
