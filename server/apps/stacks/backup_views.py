"""Backup plans, their backups and restores, and what the agent asks while it works.

A plan is about folders of a machine or the Docker volumes of a stack; the Backups page
and the stack editor use the same addresses. It sends data away, on a schedule, and may
run commands in containers, so saving one takes the same confirmation as a deploy. So do a run, a restore and a download.
"""

import base64
import re
from pathlib import PurePosixPath, PureWindowsPath

from django.core import signing
from django.core.exceptions import ValidationError
from django.db import transaction
from django.http import StreamingHttpResponse
from django.urls import reverse
from drf_spectacular.types import OpenApiTypes
from drf_spectacular.utils import OpenApiParameter, extend_schema
from requests import RequestException
from rest_framework import status
from rest_framework.decorators import api_view, permission_classes, throttle_classes
from rest_framework.permissions import AllowAny, IsAuthenticated
from rest_framework.response import Response
from rest_framework.throttling import UserRateThrottle

from apps.accounts.permissions import IsAdmin
from apps.hosts.authentication import authenticate_agent
from apps.hosts.crypto import decrypt_secret, encrypt_secret
from apps.hosts.models import Host
from apps.instance import sealing
from apps.instance.offsite import Bucket, OffsiteError
from apps.remote.models import os_family
from apps.tasks.authz import run_denied
from vigil import hooks, scoping

from . import backups
from .api_schema import (
    StacksBackupDeleteSerializer,
    StacksBackupDownloadSerializer,
    StacksBackupPartsAskSerializer,
    StacksBackupPartsSerializer,
    StacksBackupPlanFilesSerializer,
    StacksBackupPlanNewSerializer,
    StacksBackupPlansSerializer,
    StacksBackupPolicySerializer,
    StacksBackupPolicyWriteSerializer,
    StacksBackupReportSerializer,
    StacksBackupRestoreAskSerializer,
    StacksBackupRestoreRowSerializer,
    StacksBackupsIndexSerializer,
    StacksBackupSourceSerializer,
    StacksBackupStoreSerializer,
    StacksBackupStoresSerializer,
    StacksBackupStoreWriteSerializer,
    StacksErrorSerializer,
    StacksOkSerializer,
    StacksTaskSerializer,
    StacksTotpSerializer,
)
from .models import BackupStore, ManagedStack, VolumeBackup, VolumeBackupPolicy, VolumeRestore
from .views import _confirmed, _stack_or_404

_SHOWN = 50
_DOWNLOAD_SALT = "vigil.volume-backup-download"
_DOWNLOAD_SECONDS = 120


class _DownloadThrottle(UserRateThrottle):
    """A download is a whole volume, decrypted, through this server."""

    scope = "volume_backup_download"
    rate = "20/hour"


# ── Rows ─────────────────────────────────────────────────────────────────────


def _iso(moment):
    return moment.isoformat() if moment else None


def _job(row) -> dict:
    return {"id": str(row.id), "state": row.state, "created_at": _iso(row.created_at),
            "started_at": _iso(row.started_at), "finished_at": _iso(row.finished_at),
            "error": row.error, "warning": row.warning}


def _backup(row) -> dict:
    return {**_job(row), "policy": str(row.policy_id), "volume": row.volume, "size": row.size,
            "sha256": row.sha256, "object_key": row.object_key}


def _restore(row) -> dict:
    return {**_job(row), "backup": str(row.backup_id), "volume": row.backup.volume,
            "in_place": row.in_place, "target": row.target,
            "requested_by": getattr(row.requested_by, "username", "")}


def _state(policy, last) -> str:
    """How the last run went, all of its files together: failed, running, ok, waiting for
    a first one, or off."""
    if last is None:
        return "waiting" if policy.enabled else "off"
    run = policy.backups.filter(task_id=last.task_id) if last.task_id \
        else policy.backups.filter(pk=last.pk)
    states = set(run.values_list("state", flat=True))
    if VolumeBackup.State.FAILED in states:
        return "failed"
    if states & set(VolumeBackup.OPEN):
        return "running"
    return "ok" if policy.enabled else "off"


def _policy(row) -> dict:
    last = row.backups.first()
    good = row.backups.filter(finished_at__isnull=False, error="").order_by("-finished_at").first()
    return {
        "id": str(row.id), "name": row.label, "host": str(row.host_id),
        "hostname": row.host.hostname, "stack": str(row.stack_id) if row.stack_id else None,
        "stack_name": row.stack.name if row.stack_id else "", "folders": row.folders,
        "volumes": row.volumes, "cron": row.cron, "retention": row.retention,
        "store": str(row.store_id) if row.store_id else None,
        "store_name": row.store.name if row.store_id else "",
        "pre_hook": row.pre_hook, "post_hook": row.post_hook,
        "stop_services": row.stop_services, "enabled": row.enabled,
        "last_run": _backup(last) if last else None,
        "state": _state(row, last), "last_good_at": _iso(good.finished_at) if good else None,
        "can_back_up": f"{'volume' if row.stack_id else 'folder'}_backup" in (
            row.host.agent_features or []),
    }


# ── What a policy may say ────────────────────────────────────────────────────


def _hook(value, services, name):
    """One command in one of the stack's services: its arguments, no shell."""
    if not value:
        return None
    if not isinstance(value, dict) or value.get("service") not in services:
        raise ValueError(f"'{name}': pick one of the stack's services")
    argv = value.get("argv")
    if not isinstance(argv, list) or not 1 <= len(argv) <= 32 or not all(
            isinstance(arg, str) and 0 < len(arg) < 500 and "\0" not in arg for arg in argv):
        raise ValueError(f"'{name}': the command must be 1 to 32 arguments")
    return {"service": value["service"], "argv": argv}


def _flag(value, name) -> bool:
    if not isinstance(value, bool):
        raise ValueError(f"'{name}' must be true or false")
    return value


def _apply(policy, data, full_admin: bool) -> None:
    """Put the fields of *data* on *policy*. Raises ValueError or BackupError."""
    before = policy.store_id
    if "name" in data:
        policy.name = str(data["name"] or "").strip()
        if len(policy.name) > 120:
            raise ValueError("'name' is too long")
    for name in ("stop_services", "enabled"):
        if name in data:
            setattr(policy, name, _flag(data[name], name))
    if "cron" in data:
        policy.cron = str(data["cron"]).strip()
        backups.parse_cron(policy.cron)
    if "retention" in data:
        keep = data["retention"]
        if type(keep) is not int or not 1 <= keep <= 3650:
            raise ValueError("'retention' must be a whole number from 1 to 3650")
        policy.retention = keep
    if policy.stack:
        _apply_volumes(policy, data)
    else:
        if "folders" in data:
            policy.folders = checked_folders(data["folders"], os_family(policy.host.os))
        if not policy.folders:
            raise ValueError("name at least one folder to back up")
    if "store" in data:
        chosen = _store(data["store"])
        if chosen and chosen.pk != policy.store_id and not chosen.shared and not full_admin:
            raise ValueError("there is no such storage place")
        policy.store = chosen
    if policy._state.adding and policy.store is None:
        backups._target(policy)     # says so when Vigil has no storage of its own
    if before != policy.store_id and policy.backups.filter(
            state__in=[*VolumeBackup.OPEN, VolumeBackup.State.SUCCESS]).exists():
        raise ValueError("this plan has backups in its present storage; add a new plan for "
                         "another one")


def checked_folders(value, family: str) -> list[str]:
    """Full paths, each once, none inside another. Raises ValueError."""
    if not isinstance(value, list) or not 1 <= len(value) <= 50 \
            or not all(isinstance(path, str) for path in value):
        raise ValueError("'folders' must be a list of 1 to 50 paths")
    windows = family == "windows"
    kind = PureWindowsPath if windows else PurePosixPath
    found = list(dict.fromkeys(kind(path.strip()) for path in value))
    for path in found:
        if not path.is_absolute() or ".." in path.parts or "\0" in str(path) \
                or len(str(path)) > 200:
            example = r"C:\Shares\Finance" if windows else "/srv/shares/finance"
            raise ValueError(f"{path} is not a full path, such as {example}")
        if inner := [other for other in found if other != path and other.is_relative_to(path)]:
            raise ValueError(f"{inner[0]} is already part of {path}")
    return [str(path) for path in found]


def _store(value) -> BackupStore | None:
    if not value:
        return None
    try:
        return BackupStore.objects.get(pk=value)
    except (BackupStore.DoesNotExist, ValidationError, TypeError, ValueError):
        raise ValueError("there is no such storage place") from None


def _apply_volumes(policy, data) -> None:
    if "volumes" in data:
        known, asked = backups.named_volumes(policy.stack), data["volumes"] or []
        if not isinstance(asked, list) or not all(isinstance(name, str) for name in asked):
            raise ValueError("'volumes' must be a list of names")
        if unknown := [name for name in asked if name not in known]:
            raise ValueError(f"the compose file declares no volume {unknown[0]}")
        policy.volumes = list(dict.fromkeys(asked))
    services = backups.services(policy.stack)
    for name in ("pre_hook", "post_hook"):
        if name in data:
            setattr(policy, name, _hook(data[name], services, name))


def _wrong(exc) -> Response:
    return Response({"detail": str(exc)}, status=status.HTTP_400_BAD_REQUEST)


def _missing() -> Response:
    return Response({"detail": "Not found"}, status=status.HTTP_404_NOT_FOUND)


def _may(request, host) -> Response | None:
    """None when this admin may run things on *host* and confirmed it."""
    return run_denied(request.user, [host]) or _confirmed(request)


def _plan(request, policy_id) -> VolumeBackupPolicy | None:
    policy = VolumeBackupPolicy.objects.select_related("host", "stack", "store").filter(
        pk=policy_id).first()
    return policy if policy and scoping.host_in_scope(request.user, policy.host) else None


# ── Policies ─────────────────────────────────────────────────────────────────


@extend_schema(methods=["GET"], responses={200: StacksBackupsIndexSerializer,
                                           404: StacksErrorSerializer})
@extend_schema(methods=["POST"], request=StacksBackupPolicyWriteSerializer,
               responses={201: StacksBackupPolicySerializer, 400: StacksErrorSerializer,
                          401: StacksErrorSerializer, 404: StacksErrorSerializer})
@api_view(["GET", "POST"])
@permission_classes([IsAuthenticated, IsAdmin])
def stack_backups(request, stack_id):
    """The stack's backup policies and latest backups and restores. POST adds a policy."""
    stack = _stack_or_404(request, stack_id)
    if stack is None:
        return _missing()
    if request.method == "GET":
        features = stack.host.agent_features or []
        return Response({
            "policies": [_policy(row) for row in
                         stack.backup_policies.select_related("host", "stack", "store")],
            "backups": [_backup(row) for row in
                        VolumeBackup.objects.filter(policy__stack=stack)[:_SHOWN]],
            "restores": [_restore(row) for row in VolumeRestore.objects.filter(
                backup__policy__stack=stack).select_related("backup", "requested_by")[:_SHOWN]],
            "volumes": backups.named_volumes(stack), "services": backups.services(stack),
            "can_back_up": "volume_backup" in features, "can_restore": "volume_restore" in features,
        })
    policy = VolumeBackupPolicy(stack=stack, host=stack.host)
    return _save(request, policy, status.HTTP_201_CREATED)


@extend_schema(methods=["GET"], responses={200: StacksBackupPlansSerializer})
@extend_schema(methods=["POST"], request=StacksBackupPlanNewSerializer,
               responses={201: StacksBackupPolicySerializer, 400: StacksErrorSerializer,
                          401: StacksErrorSerializer, 404: StacksErrorSerializer})
@api_view(["GET", "POST"])
@permission_classes([IsAuthenticated, IsAdmin])
def backup_plans(request):
    """Every backup Vigil makes itself. POST adds one: for a ``stack``, or for the
    ``folders`` of a ``host``."""
    if request.method == "GET":
        # Per object, as the rest of these views: not only by the active site.
        rows = [row for row in VolumeBackupPolicy.objects.select_related("host", "stack", "store")
                if scoping.host_in_scope(request.user, row.host)]
        return Response({"plans": [_policy(row) for row in rows]})
    stack_id, host_id = request.data.get("stack"), request.data.get("host")
    model, wanted = (ManagedStack, stack_id) if stack_id else (Host, host_id)
    try:
        found = model.objects.filter(pk=wanted).first()
    except (ValidationError, ValueError, TypeError):
        found = None
    host = found.host if found and stack_id else found
    if host is None or not scoping.host_in_scope(request.user, host):
        return _missing()
    return _save(request, VolumeBackupPolicy(host=host, stack=found if stack_id else None),
                 status.HTTP_201_CREATED)


@extend_schema(responses={200: StacksBackupPlanFilesSerializer, 404: StacksErrorSerializer})
@api_view(["GET"])
@permission_classes([IsAuthenticated, IsAdmin])
def backup_plan_files(request, policy_id):
    """One plan with its latest backups and restores."""
    policy = _plan(request, policy_id)
    if not policy:
        return _missing()
    features = policy.host.agent_features or []
    kind = "volume" if policy.stack_id else "folder"
    return Response({
        "plan": _policy(policy),
        "backups": [_backup(row) for row in policy.backups.all()[:_SHOWN]],
        "restores": [_restore(row) for row in VolumeRestore.objects.filter(
            backup__policy=policy).select_related("backup", "requested_by")[:_SHOWN]],
        "can_back_up": f"{kind}_backup" in features,
        "can_restore": f"{kind}_restore" in features})


# ── Storage places ───────────────────────────────────────────────────────────


def _place(row) -> dict:
    return {"id": str(row.id), "name": row.name, "s3_url": row.s3_url,
            "s3_bucket": row.s3_bucket, "s3_region": row.s3_region,
            "s3_access_key": row.s3_access_key, "s3_secret_set": bool(row.s3_secret_encrypted),
            "shared": row.shared,
            "plans": row.policies.count()}


@extend_schema(methods=["GET"], responses={200: StacksBackupStoresSerializer})
@extend_schema(methods=["POST"], request=StacksBackupStoreWriteSerializer,
               responses={201: StacksBackupStoreSerializer, 400: StacksErrorSerializer,
                          401: StacksErrorSerializer, 403: StacksErrorSerializer})
@api_view(["GET", "POST"])
@permission_classes([IsAuthenticated, IsAdmin])
def backup_stores(request):
    """Where backups can go. Any admin may use one that is shared; only a full admin sets
    one up, and sees the others and the address and login name of each."""
    full = scoping.is_instance_admin(request.user)
    if request.method == "GET":
        rows = [_place(row) for row in BackupStore.objects.all() if full or row.shared]
        shown = ("id", "name")
        return Response({"stores": rows if full else [{k: row[k] for k in shown} for row in rows],
                         "vigil_storage": backups.vigil_has_storage(), "can_manage": full})
    return _save_store(request, BackupStore(created_by=request.user), status.HTTP_201_CREATED)


@extend_schema(methods=["PATCH"], request=StacksBackupStoreWriteSerializer,
               responses={200: StacksBackupStoreSerializer, 400: StacksErrorSerializer,
                          401: StacksErrorSerializer, 403: StacksErrorSerializer,
                          404: StacksErrorSerializer})
@extend_schema(methods=["DELETE"], request=StacksTotpSerializer,
               responses={204: None, 400: StacksErrorSerializer, 401: StacksErrorSerializer,
                          403: StacksErrorSerializer, 404: StacksErrorSerializer})
@api_view(["PATCH", "DELETE"])
@permission_classes([IsAuthenticated, IsAdmin])
def backup_store(request, store_id):
    """Change a storage place, or forget one that no plan uses."""
    row = BackupStore.objects.filter(pk=store_id).first()
    if row is None:
        return _missing()
    if request.method == "PATCH":
        return _save_store(request, row, status.HTTP_200_OK)
    if refused := _full_admin(request):
        return refused
    if row.policies.exists():
        return _wrong("Backups still go there. Move or delete those plans first")
    name = row.name
    row.delete()
    hooks.emit("backup_store_changed", store=name, user=request.user, change="deleted")
    return Response(status=status.HTTP_204_NO_CONTENT)


def _full_admin(request) -> Response | None:
    if not scoping.is_instance_admin(request.user):
        return Response({"detail": "Only a full admin can set up storage places"},
                        status=status.HTTP_403_FORBIDDEN)
    return _confirmed(request)


def _save_store(request, row, code) -> Response:
    if refused := _full_admin(request):
        return refused
    data, before = request.data, (row.s3_url, row.s3_bucket)
    try:
        for name, longest in (("name", 80), ("s3_url", 300), ("s3_bucket", 120),
                              ("s3_region", 60), ("s3_access_key", 200)):
            if name in data:
                value = str(data[name] or "").strip()
                if len(value) > longest:
                    raise ValueError(f"'{name}' is too long")
                setattr(row, name, value)
        if "shared" in data:
            row.shared = _flag(data["shared"], "shared")
        if not row.name:
            raise ValueError("give it a name")
        if BackupStore.objects.filter(name=row.name).exclude(pk=row.pk).exists():
            raise ValueError("there already is a storage place with this name")
        if "s3_secret" in data:     # left out: the stored one stays
            secret = str(data["s3_secret"] or "")
            row.s3_secret_encrypted = encrypt_secret(secret) if secret else b""
        elif before[0] and before[0] != row.s3_url and row.s3_secret_encrypted:
            raise ValueError("type the secret again when the address changes")
        try:
            Bucket(row.s3_url, row.s3_bucket, "", "", "")
        except OffsiteError:
            raise ValueError("it needs an address such as https://s3.example.com and a "
                             "bucket name") from None
        backups.check_own_target(row.s3_url)
        if before != (row.s3_url, row.s3_bucket) and VolumeBackup.objects.filter(
                policy__store=row, state__in=[*VolumeBackup.OPEN, VolumeBackup.State.SUCCESS]
        ).exists():
            raise ValueError("there are backups in it; add a new place for another address")
    except (ValueError, backups.BackupError) as exc:
        return _wrong(exc)
    row.save()
    hooks.emit("backup_store_changed", store=row.name, user=request.user, change="saved")
    return Response(_place(row), status=code)


# ── Saving and running a plan ────────────────────────────────────────────────


def _save(request, policy, code) -> Response:
    if refused := _may(request, policy.host):
        return refused
    try:
        with transaction.atomic():
            if not policy._state.adding:
                # The lock start_backup takes: no run starts while its storage changes.
                policy = VolumeBackupPolicy.objects.select_for_update().get(pk=policy.pk)
            _apply(policy, request.data, scoping.is_instance_admin(request.user))
            policy.created_by = request.user
            policy.save()
            backups.sync_schedule(policy)
    except (ValueError, backups.BackupError) as exc:
        return _wrong(exc)
    hooks.emit("volume_backup_policy_saved", policy=policy, user=request.user)
    return Response(_policy(policy), status=code)


@extend_schema(methods=["PATCH"], request=StacksBackupPolicyWriteSerializer,
               responses={200: StacksBackupPolicySerializer, 400: StacksErrorSerializer,
                          401: StacksErrorSerializer, 404: StacksErrorSerializer})
@extend_schema(methods=["DELETE"], request=StacksBackupDeleteSerializer,
               responses={204: None, 400: StacksErrorSerializer, 401: StacksErrorSerializer,
                          404: StacksErrorSerializer})
@api_view(["PATCH", "DELETE"])
@permission_classes([IsAuthenticated, IsAdmin])
def backup_plan(request, policy_id):
    """Change a policy, or delete it together with the files of its backups. With
    ``keep_files`` the files stay in the storage, where nothing can open them any more."""
    policy = _plan(request, policy_id)
    if not policy:
        return _missing()
    if request.method == "PATCH":
        return _save(request, policy, status.HTTP_200_OK)
    if refused := _may(request, policy.host):
        return refused
    stack, label = policy.stack, policy.label
    keep_files = request.data.get("keep_files") is True
    try:
        backups.delete_policy(policy, keep_files)
    except (backups.BackupError, OffsiteError) as exc:
        return _wrong(f"The policy was not deleted: {exc}")
    except RequestException:
        return _wrong("The policy was not deleted: the storage cannot be reached")
    hooks.emit("volume_backup_policy_deleted", stack=stack, policy=policy, label=label,
               policy_id=str(policy_id), user=request.user, kept_files=keep_files)
    return Response(status=status.HTTP_204_NO_CONTENT)


@extend_schema(request=StacksTotpSerializer,
               responses={201: StacksTaskSerializer, 400: StacksErrorSerializer,
                          401: StacksErrorSerializer, 404: StacksErrorSerializer})
@api_view(["POST"])
@permission_classes([IsAuthenticated, IsAdmin])
def backup_plan_run(request, policy_id):
    """Back up now."""
    policy = _plan(request, policy_id)
    if not policy:
        return _missing()
    if refused := _may(request, policy.host):
        return refused
    try:
        task = backups.start_backup(policy, request.user)
    except backups.BackupError as exc:
        return _wrong(exc)
    hooks.emit("volume_backup_started", policy=policy, user=request.user, task=task)
    return Response({"task": str(task.id)}, status=status.HTTP_201_CREATED)


# ── Getting it back ──────────────────────────────────────────────────────────


def _stored(request, backup_id) -> VolumeBackup | None:
    backup = VolumeBackup.objects.select_related(
        "policy__host", "policy__stack", "policy__store").filter(
        pk=backup_id, state=VolumeBackup.State.SUCCESS).first()
    return backup if backup and scoping.host_in_scope(request.user, backup.policy.host) else None


@extend_schema(request=StacksBackupRestoreAskSerializer,
               responses={201: StacksBackupRestoreRowSerializer, 400: StacksErrorSerializer,
                          401: StacksErrorSerializer, 404: StacksErrorSerializer})
@api_view(["POST"])
@permission_classes([IsAuthenticated, IsAdmin])
def backup_restore(request, backup_id):
    """Restore a backup. A volume goes to a new one, or ``in_place`` over the stack's own,
    which also takes the stack's name in ``confirm_name``. A folder goes to a new folder:
    ``target``, or one beside the old."""
    backup = _stored(request, backup_id)
    if not backup:
        return _missing()
    policy, in_place = backup.policy, request.data.get("in_place") is True
    stack, target = policy.stack, str(request.data.get("target") or "").strip()
    try:
        target = checked_folders([target], os_family(policy.host.os))[0] if target and not stack else ""
    except ValueError as exc:
        return _wrong(exc)
    # Before the code is asked for, which is good for one use only.
    if in_place and stack and request.data.get("confirm_name") != stack.name:
        return _wrong("Type the stack's name to replace what is in its volume")
    if refused := _may(request, policy.host):
        return refused
    try:
        restore = backups.start_restore(backup, request.user, in_place, target)
    except backups.BackupError as exc:
        return _wrong(exc)
    hooks.emit("volume_restore_started", restore=restore, user=request.user, task=restore.task)
    return Response(_restore(restore), status=status.HTTP_201_CREATED)


@extend_schema(methods=["POST"], request=StacksTotpSerializer,
               responses={200: StacksBackupDownloadSerializer, 401: StacksErrorSerializer,
                          404: StacksErrorSerializer})
@extend_schema(methods=["GET"],
               parameters=[OpenApiParameter("ticket", str, required=True)],
               responses={200: OpenApiTypes.BINARY, 400: StacksErrorSerializer,
                          403: StacksErrorSerializer, 404: StacksErrorSerializer})
@api_view(["GET", "POST"])
@permission_classes([IsAuthenticated, IsAdmin])
@throttle_classes([_DownloadThrottle])
def backup_download(request, backup_id):
    """POST confirms and answers with an address that is good for two minutes, for this
    person alone. GET there streams the decrypted ``.tar.gz``."""
    backup = _stored(request, backup_id)
    if not backup:
        return _missing()
    allowed = [str(backup.pk), request.user.pk]
    if request.method == "POST":
        if refused := _may(request, backup.policy.host):
            return refused
        path = reverse("backup-download", args=[backup_id])
        return Response({"url": f"{path}?ticket={signing.dumps(allowed, salt=_DOWNLOAD_SALT)}"})
    try:
        if signing.loads(request.query_params.get("ticket", ""), salt=_DOWNLOAD_SALT,
                         max_age=_DOWNLOAD_SECONDS) != allowed:
            raise signing.BadSignature
    except signing.BadSignature:
        return Response({"detail": "This download link is not valid any more"},
                        status=status.HTTP_403_FORBIDDEN)
    try:
        source = backups.bucket_of(backup).open(backup.object_key)
    except (backups.BackupError, OffsiteError) as exc:
        return _wrong(exc)
    except RequestException:
        return _wrong("The storage cannot be reached")
    hooks.emit("volume_backup_downloaded", backup=backup, user=request.user)
    key = base64.b64decode(decrypt_secret(bytes(backup.key_encrypted)))
    name = re.sub(r"[^A-Za-z0-9_.-]", "_", f"{backup.policy.label}-{backup.volume}")
    return StreamingHttpResponse(_decrypted(source, key), content_type="application/gzip", headers={
        "Content-Disposition":
            f'attachment; filename="{name}-{backup.created_at:%Y%m%d-%H%M}.tar.gz"',
        "Cache-Control": "no-store"})


def _decrypted(source, key: bytes):
    """A piece that is not right ends the connection, so the download shows as broken."""
    try:
        yield from sealing.open_volume(source.raw.read, key)
    finally:
        source.close()


# ── The agent ────────────────────────────────────────────────────────────────


def _own(request, model, item_id, path):
    """This host's own row, or the answer that refuses it."""
    host, error = authenticate_agent(request)
    if error:
        return None, error
    row = model.objects.filter(pk=item_id, **{path: host}).first()
    return row, None if row else _missing()


def _over(row) -> Response | None:
    if row.state in row.OPEN:
        return None
    return Response({"detail": "This is over"}, status=status.HTTP_409_CONFLICT)


def _report(data) -> dict:
    """What a ``finish`` says, checked. Raises ValueError."""
    data = data if isinstance(data, dict) else {}
    out = {name: str(data.get(name) or "")[:2000] for name in ("error", "warning")}
    out["volume"] = str(data.get("volume") or "")[:255]
    if not out["error"] and "etags" in data:
        size, sha256, etags = data.get("size"), data.get("sha256"), data["etags"]
        if type(size) is not int or size < 1 or not isinstance(sha256, str) \
                or not re.fullmatch(r"[0-9a-f]{64}", sha256):
            raise ValueError("size and sha256 are required")
        if not isinstance(etags, list) or not 1 <= len(etags) <= backups.MAX_PARTS or not all(
                isinstance(etag, str) and 0 < len(etag) <= 200 for etag in etags):
            raise ValueError("etags must name every part")
        out.update(size=size, sha256=sha256, etags=etags)
    return out


@extend_schema(request=StacksBackupPartsAskSerializer,
               responses={200: StacksBackupPartsSerializer, 400: StacksErrorSerializer,
                          404: StacksErrorSerializer, 409: StacksErrorSerializer,
                          503: StacksErrorSerializer})
@scoping.system_view(
    reason="agent API: the caller is a host, authenticated by its agent token")
@api_view(["POST"])
@permission_classes([AllowAny])
def agent_volume_backup_parts(request, backup_id):
    """Addresses to send the next parts of a backup to."""
    row, refused = _own(request, VolumeBackup, backup_id, "policy__host")
    if refused or (refused := _over(row)):
        return refused
    try:
        parts = backups.upload_addresses(row, int(request.data.get("from_part", 1)),
                                         int(request.data.get("count", 1)))
    except (TypeError, ValueError):
        return _wrong("from_part and count must be numbers of parts")
    except (backups.BackupError, OffsiteError, RequestException) as exc:
        return _storage_trouble(row, exc)
    return Response({"parts": parts})


def _storage_trouble(row, exc) -> Response:
    """Ask the agent to try again when that may help; otherwise the backup failed."""
    if isinstance(exc, RequestException) or getattr(exc, "status", 0) >= 500:
        return Response({"detail": "The storage did not answer"},
                        status=status.HTTP_503_SERVICE_UNAVAILABLE)
    backups.failed(row, str(exc))
    return Response({"detail": "The storage refused it"}, status=status.HTTP_409_CONFLICT)


@extend_schema(request=StacksBackupReportSerializer,
               responses={200: StacksOkSerializer, 400: StacksErrorSerializer,
                          404: StacksErrorSerializer, 409: StacksErrorSerializer,
                          503: StacksErrorSerializer})
@scoping.system_view(
    reason="agent API: the caller is a host, authenticated by its agent token")
@api_view(["POST"])
@permission_classes([AllowAny])
def agent_volume_backup_finish(request, backup_id):
    """How a backup ended. Saying it again is fine: the first answer may have got lost."""
    row, refused = _own(request, VolumeBackup, backup_id, "policy__host")
    if refused:
        return refused
    if row.state not in row.OPEN:
        return Response({"ok": True})
    try:
        said = _report(request.data)
    except ValueError as exc:
        return _wrong(exc)
    if said["error"] or "etags" not in said or not row.upload_id:
        backups.failed(row, said["error"] or "the agent sent nothing", said["warning"])
        return Response({"ok": True})
    try:
        backups.backup_stored(row, said["size"], said["sha256"], said["etags"], said["warning"])
    except (backups.BackupError, OffsiteError, RequestException) as exc:
        return _storage_trouble(row, exc)
    return Response({"ok": True})


@extend_schema(request=None,
               responses={200: StacksBackupSourceSerializer, 404: StacksErrorSerializer,
                          409: StacksErrorSerializer})
@scoping.system_view(
    reason="agent API: the caller is a host, authenticated by its agent token")
@api_view(["POST"])
@permission_classes([AllowAny])
def agent_volume_restore_source(request, restore_id):
    """The address to read the backup from."""
    row, refused = _own(request, VolumeRestore, restore_id, "backup__policy__host")
    if refused or (refused := _over(row)):
        return refused
    try:
        return Response({"url": backups.download_address(row)})
    except (backups.BackupError, OffsiteError) as exc:
        backups.failed(row, str(exc))
        return Response({"detail": "The storage cannot be used"}, status=status.HTTP_409_CONFLICT)


@extend_schema(request=StacksBackupReportSerializer,
               responses={200: StacksOkSerializer, 400: StacksErrorSerializer,
                          404: StacksErrorSerializer})
@scoping.system_view(
    reason="agent API: the caller is a host, authenticated by its agent token")
@api_view(["POST"])
@permission_classes([AllowAny])
def agent_volume_restore_finish(request, restore_id):
    """How a restore ended."""
    row, refused = _own(request, VolumeRestore, restore_id, "backup__policy__host")
    if refused:
        return refused
    said = _report({name: value for name, value in dict(request.data).items() if name != "etags"})
    if said["error"] or not said["volume"]:
        backups.failed(row, said["error"] or "the agent named no volume", said["warning"])
    else:
        backups.restore_done(row, said["volume"], said["warning"])
    return Response({"ok": True})
