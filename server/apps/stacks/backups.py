"""Backups of folders and stack volumes: planning them, the storage, and what the
agent reports.

The agent encrypts each of them and sends it to S3 itself, part by part, to addresses
signed here one at a time; the storage login never leaves the server. The key of each
file is made here, kept sealed on its row, and sent encrypted to the agent's own key,
because relays can read a task.

The task only starts the work. The agent then reports each backup and restore through
its own endpoints (``backup_agent_views``), and ``sweep`` gives up on the silent ones.
"""

import base64
import json
import logging
import re
import secrets
from datetime import timedelta
from urllib.parse import urlsplit

import yaml
from django.db import transaction
from django.db.models import Max
from django.utils.timezone import now

from apps.alerts.models import Alert, AlertRule
from apps.hosts.agent_keys import seal_for
from apps.hosts.crypto import decrypt_secret, encrypt_secret
from apps.instance.config import server_zone
from apps.instance.config import setting as instance_setting
from apps.instance.offsite import Bucket, OffsiteError
from apps.tasks.models import Task

from .gitsource import GitSourceError, _check_host_address
from .models import VolumeBackup, VolumeBackupPolicy, VolumeRestore

logger = logging.getLogger("vigil.stacks")

HELPER_IMAGE_KEY = "VIGIL_VOLUME_BACKUP_HELPER_IMAGE"
_PINNED_IMAGE = re.compile(r"[a-z0-9][a-z0-9._\-/:]{0,200}@sha256:[0-9a-f]{64}")
#: The agent sends parts of 32 MiB, and S3 takes no more than this many.
MAX_PARTS = 10000
_PARTS_AT_ONCE = 16
_TASK_TTL = 6 * 3600
#: When to stop waiting: for an agent that never started, for a backup that went
#: silent, and for a restore, which has nothing to say while it downloads.
_NOT_STARTED = timedelta(hours=24)
_SILENT = {VolumeBackup: timedelta(hours=6), VolumeRestore: timedelta(hours=24)}
TASK_ACTIONS = ("volume_backup", "volume_restore", "folder_backup", "folder_restore")
_OPEN_ALERTS = (Alert.State.FIRING, Alert.State.ACKNOWLEDGED)

State = VolumeBackup.State


class BackupError(Exception):
    """Why a run cannot start, in one sentence for the person who asked."""


class AlreadyRunning(BackupError):
    pass


# ── What a stack has ─────────────────────────────────────────────────────────


def _compose(stack) -> dict:
    try:
        doc = yaml.safe_load(stack.compose_yaml or "")
    except yaml.YAMLError:
        return {}
    return doc if isinstance(doc, dict) else {}


def services(stack) -> list[str]:
    found = _compose(stack).get("services")
    return list(found) if isinstance(found, dict) else []


def named_volumes(stack) -> list[str]:
    """The volumes the compose file declares. An external one is someone else's."""
    found = _compose(stack).get("volumes")
    if not isinstance(found, dict):
        return []
    return [str(name) for name, spec in found.items()
            if not (isinstance(spec, dict) and spec.get("external"))]


# ── Storage ──────────────────────────────────────────────────────────────────


def _checked_address(host: str, port: int) -> str:
    """The address of *host*. A storage place must not make the server talk to itself."""
    try:
        return _check_host_address(host, port)
    except GitSourceError as exc:
        raise BackupError(str(exc).replace("fetch from", "send backups to")) from None


def check_own_target(url: str) -> None:
    try:
        parts = urlsplit(url)
        _checked_address(parts.hostname or "", parts.port or 443)
    except ValueError as exc:
        raise BackupError(str(exc)) from None


def vigil_has_storage() -> bool:
    return bool(instance_setting("VIGIL_BACKUP_S3_URL")
                and instance_setting("VIGIL_BACKUP_S3_BUCKET"))


def _target(policy) -> dict:
    """The storage new backups of *policy* go to."""
    if policy.store is None:
        target = {"s3_url": instance_setting("VIGIL_BACKUP_S3_URL"),
                  "s3_bucket": instance_setting("VIGIL_BACKUP_S3_BUCKET"),
                  "s3_region": instance_setting("VIGIL_BACKUP_S3_REGION")}
    else:
        target = {"s3_url": policy.store.s3_url, "s3_bucket": policy.store.s3_bucket,
                  "s3_region": policy.store.s3_region}
    if not (target["s3_url"] and target["s3_bucket"]):
        raise BackupError("there is no storage to back up to: set up S3 in Settings, or pick "
                          "another storage place")
    return {name: str(value or "") for name, value in target.items()}


def bucket_of(place) -> Bucket:
    """The storage *place* (a backup) is in, with the login as it is today."""
    store = place.policy.store
    if store is None:
        login = (str(instance_setting("VIGIL_BACKUP_S3_ACCESS_KEY") or ""),
                 str(instance_setting("VIGIL_BACKUP_S3_SECRET_KEY") or ""))
        check = None
    else:
        login = (store.s3_access_key, decrypt_secret(bytes(store.s3_secret_encrypted))
                 if store.s3_secret_encrypted else "")
        check = _checked_address
    return Bucket(place.s3_url, place.s3_bucket, place.s3_region, *login, check=check)


# ── Starting ─────────────────────────────────────────────────────────────────


def _ready(host, feature: str) -> None:
    """Raises BackupError when this host cannot do the work."""
    if feature not in (host.agent_features or []):
        docker = "Docker, " if feature.startswith("volume") else ""
        raise BackupError(f"{host.hostname} does not allow this: it needs {docker}agent 2027.1 "
                          f"and allow_{feature}: true in its agent.yml")
    if not host.agent_pubkey:
        raise BackupError(f"{host.hostname}'s agent has no key of its own yet, which the "
                          "backup's key is encrypted to")


def _helper_image() -> str:
    """The image volumes are read with. Folders need none."""
    image = str(instance_setting(HELPER_IMAGE_KEY) or "")
    if not _PINNED_IMAGE.fullmatch(image):
        raise BackupError("set the helper image for volume backups in Settings, pinned as "
                          "image@sha256:…")
    return image


def _task(host, action: str, label: str, params: dict, user) -> Task:
    return Task.objects.create(
        host=host, requested_by=user, step_label=label[:120], action=action, params=params,
        risk_level=Task.RiskLevel.HIGH, state=Task.State.PENDING, ttl_seconds=_TASK_TTL,
        nonce=secrets.token_hex(32))


@transaction.atomic
def start_backup(policy, user=None) -> Task:
    policy = VolumeBackupPolicy.objects.select_for_update().get(pk=policy.pk)
    stack, host = policy.stack, policy.host
    if policy.backups.filter(state__in=VolumeBackup.OPEN).exists():
        raise AlreadyRunning("a backup of this policy is still running")
    kind = "volume" if stack else "folder"
    _ready(host, f"{kind}_backup")
    target = _target(policy)
    if policy.store:
        check_own_target(policy.store.s3_url)
    sources = (policy.volumes or named_volumes(stack)) if stack else policy.folders
    if not sources:
        raise BackupError("the stack's compose file declares no volumes of its own" if stack
                          else "it names no folder")
    params = {"project": stack.name, "helper_image": _helper_image(),
              "stop_services": policy.stop_services, "pre_hook": policy.pre_hook,
              "post_hook": policy.post_hook} if stack else {}

    stamp = now().strftime("%Y%m%dT%H%M%SZ")
    rows, wanted = [], []
    for source in sources:
        key = base64.b64encode(secrets.token_bytes(32)).decode()
        row = VolumeBackup(policy=policy, volume=source, key_encrypted=encrypt_secret(key),
                           **target)
        row.object_key = (
            f"volume-backups/{host.id}/{stack.name}/{source}/{stamp}-{row.id}.vol" if stack
            else f"folder-backups/{host.id}/{policy.id}/{stamp}-{row.id}.vol")
        rows.append(row)
        wanted.append({"id": str(row.id), "volume" if stack else "path": source,
                       "key": seal_for(host, key)})
    task = _task(host, f"{kind}_backup", f"back up {policy.label}",
                 {**params, "backups": wanted}, user)
    for row in rows:
        row.task = task
    VolumeBackup.objects.bulk_create(rows)
    return task


@transaction.atomic
def start_restore(backup, user, in_place: bool = False, target: str = "") -> VolumeRestore:
    """Write *backup* back: a volume to a new one or ``in_place``, a folder always to a
    new one, at *target* or beside the old one."""
    policy = VolumeBackupPolicy.objects.select_for_update().get(pk=backup.policy_id)
    stack, host = policy.stack, policy.host
    _ready(host, "volume_restore" if stack else "folder_restore")
    if in_place and not stack:
        raise BackupError("a folder is never restored over the one in use")
    if backup.state != State.SUCCESS:
        raise BackupError("only a finished backup can be restored")
    same = {"backup__policy__stack": stack} if stack else {"backup__policy": policy}
    if VolumeRestore.objects.filter(**same, backup__volume=backup.volume,
                                    state__in=VolumeRestore.OPEN).exists():
        raise AlreadyRunning(f"a restore of this {'volume' if stack else 'folder'} is still "
                             "running")
    restore = VolumeRestore(backup=backup, requested_by=user, in_place=in_place)
    # In place it is the volume the backup is checked in first, removed afterwards.
    beside = f"-restore-{now():%Y%m%d}-{str(restore.id)[:8]}"
    params = {"id": str(restore.id), "sha256": backup.sha256,
              "key": seal_for(host, decrypt_secret(bytes(backup.key_encrypted)))}
    if stack:
        restore.target = f"{stack.name}_{backup.volume}"[:200] + beside
        params.update(project=stack.name, volume=backup.volume, target=restore.target,
                      in_place=in_place, helper_image=_helper_image())
    else:
        restore.target = target or backup.volume[:200] + beside
        params.update(path=backup.volume, target=restore.target)
    restore.task = _task(host, "volume_restore" if stack else "folder_restore",
                         f"restore {backup.volume}", params, user)
    if in_place:
        restore.target = ""
    restore.save()
    return restore


# ── What the agent asks and reports ──────────────────────────────────────────


def _heard(row) -> None:
    """The agent is at work on *row*."""
    moment = now()
    type(row).objects.filter(pk=row.pk, state__in=row.OPEN).update(
        state=State.RUNNING, active_at=moment, started_at=row.started_at or moment)


def upload_addresses(backup, first: int, count: int) -> list[dict]:
    """Signed addresses for parts *first* onwards. The upload is opened with the
    first of them, so one that never starts leaves nothing behind."""
    if not 1 <= first <= MAX_PARTS or count < 1:
        raise ValueError("no such part")
    bucket = bucket_of(backup)
    if not backup.upload_id:
        upload_id = bucket.create_multipart(backup.object_key)
        if not VolumeBackup.objects.filter(pk=backup.pk, upload_id="").update(
                upload_id=upload_id):
            bucket.abort_multipart(backup.object_key, upload_id)
            backup.refresh_from_db()
        else:
            backup.upload_id = upload_id
    _heard(backup)
    last = min(first + min(count, _PARTS_AT_ONCE) - 1, MAX_PARTS)
    return [{"part": n, "url": bucket.presign_part(backup.object_key, backup.upload_id, n)}
            for n in range(first, last + 1)]


def download_address(restore) -> str:
    _heard(restore)
    return bucket_of(restore.backup).presign_get(restore.backup.object_key)


def backup_stored(backup, size: int, sha256: str, etags: list[str], warning: str) -> None:
    """Close the upload and check that the storage has all of it. Raises OffsiteError
    when it does not, also when the storage cannot be asked."""
    bucket = bucket_of(backup)
    try:
        bucket.complete_multipart(backup.object_key, backup.upload_id,
                                  list(enumerate(etags, 1)))
    except OffsiteError:
        # An earlier try may have closed it and its answer got lost on the way.
        if bucket.size(backup.object_key) != size:
            raise
    stored = bucket.size(backup.object_key)
    if stored != size:
        raise OffsiteError(f"the storage has {stored} bytes of {size}")
    # FAILED too: two reports of one backup can cross, and the file is there.
    VolumeBackup.objects.filter(pk=backup.pk, state__in=[State.RUNNING, State.FAILED]).update(
        state=State.SUCCESS, size=size, sha256=sha256, warning=warning, error="",
        finished_at=now())
    prune(backup.policy)
    _announce(backup)


def restore_done(restore, target: str, warning: str) -> None:
    VolumeRestore.objects.filter(pk=restore.pk, state__in=VolumeRestore.OPEN).update(
        state=State.SUCCESS, target=target, warning=warning, finished_at=now())


def failed(row, error: str, warning: str = "") -> None:
    if not type(row).objects.filter(pk=row.pk, state__in=row.OPEN).update(
            state=State.FAILED, error=error[:2000], warning=warning, finished_at=now()):
        return
    if isinstance(row, VolumeBackup):
        if row.upload_id:
            try:
                bucket_of(row).abort_multipart(row.object_key, row.upload_id)
            except (BackupError, OffsiteError, OSError) as exc:
                logger.warning("volume backup %s: the unfinished upload stays in the storage: %s",
                               row.pk, exc)
        _announce(row)


def task_ended(task) -> None:
    """The agent refused or failed the task, so nothing was started. A completed one
    only means that it was."""
    if task.action not in TASK_ACTIONS \
            or task.state == Task.State.COMPLETED:
        return
    for model in _SILENT:
        for row in model.objects.filter(task=task, state__in=model.OPEN):
            failed(row, (task.result_output or "").strip()[-500:] or "the agent did not start it")


# ── Telling people ───────────────────────────────────────────────────────────


def _alert_key(policy) -> str:
    return f"volume-backup:{policy.id}"


def raise_alert(policy, reason: str) -> None:
    from apps.alerts.notifications import dispatch_alert_notification

    message = f"Backup of {policy.label} failed: {reason}"[:1000]
    host, key = policy.host, _alert_key(policy)
    if Alert.objects.filter(host=host, source_key=key, state__in=_OPEN_ALERTS).update(
            message=message):
        return
    alert = Alert.objects.create(host=host, rule=None, severity=AlertRule.Severity.WARNING,
                                 message=message, source_key=key)
    dispatch_alert_notification(alert, "firing")


def resolve_alert(policy) -> None:
    from apps.alerts.notifications import dispatch_alert_notification

    for alert in Alert.objects.filter(host=policy.host, source_key=_alert_key(policy),
                                      state__in=_OPEN_ALERTS):
        alert.state, alert.resolved_at = Alert.State.RESOLVED, now()
        alert.save(update_fields=["state", "resolved_at"])
        dispatch_alert_notification(alert, "resolved")


def _announce(backup) -> None:
    """One volume that failed is an alert. All of the run's volumes being good ends it."""
    run = list(VolumeBackup.objects.filter(task_id=backup.task_id, policy=backup.policy)
               if backup.task_id else VolumeBackup.objects.filter(pk=backup.pk))
    troubles = [f"{row.volume}: {row.error or row.warning}" for row in run
                if row.state == State.FAILED or row.warning]
    if troubles:
        raise_alert(backup.policy, "; ".join(troubles))
    elif all(row.state in (State.SUCCESS, State.PRUNED) for row in run):
        resolve_alert(backup.policy)


# ── Cleaning up ──────────────────────────────────────────────────────────────


def prune(policy) -> None:
    """Delete the files of all but the newest ``retention`` good backups per volume."""
    seen: dict[str, int] = {}
    in_use = set(VolumeRestore.objects.filter(
        backup__policy=policy, state__in=VolumeRestore.OPEN).values_list("backup_id", flat=True))
    for row in policy.backups.filter(state=State.SUCCESS).order_by("-created_at", "-id"):
        seen[row.volume] = seen.get(row.volume, 0) + 1
        if seen[row.volume] <= policy.retention or row.pk in in_use:
            continue
        try:
            delete_file(row)
        except (BackupError, OffsiteError, OSError) as exc:
            logger.warning("volume backup %s could not be pruned: %s", row.pk, exc)


def delete_file(backup) -> None:
    bucket_of(backup).delete(backup.object_key)
    # The key goes too: it opens nothing any more.
    VolumeBackup.objects.filter(pk=backup.pk).update(state=State.PRUNED, key_encrypted=b"")


def delete_policy(policy, keep_files: bool) -> None:
    """Remove a policy with its backups. Raises before anything is forgotten that is
    still in the storage, unless *keep_files* says to leave it there."""
    if policy.backups.filter(state__in=VolumeBackup.OPEN).exists() or VolumeRestore.objects.filter(
            backup__policy=policy, state__in=VolumeRestore.OPEN).exists():
        raise AlreadyRunning("wait until its backup or restore is finished")
    if not keep_files:
        for row in policy.backups.filter(state=State.SUCCESS):
            delete_file(row)
    delete_schedule(policy)
    resolve_alert(policy)
    policy.delete()


def kept_backups(**where) -> int:
    """How many files would be lost with the stack or host that *where* names: their
    keys are only here."""
    return VolumeBackup.objects.filter(state=State.SUCCESS, **where).count()


def sweep() -> int:
    """Give up on work that no agent will report any more."""
    ended = (Task.State.FAILED, Task.State.REJECTED, Task.State.EXPIRED, Task.State.SKIPPED,
             Task.State.NOT_APPLICABLE)
    given_up = 0
    for model, silent in _SILENT.items():
        for row in model.objects.filter(state__in=model.OPEN).select_related("task"):
            if row.state == State.PENDING:
                if row.task and row.task.state not in ended \
                        and row.created_at > now() - _NOT_STARTED:
                    continue
                reason = "the agent did not start it"
            else:
                # The volumes of one run take turns, so any of them counts.
                heard = model.objects.filter(task_id=row.task_id).aggregate(
                    last=Max("active_at"))["last"] if row.task_id else row.active_at
                if heard and heard > now() - silent:
                    continue
                reason = "the agent stopped reporting"
            failed(row, reason)
            given_up += 1
    return given_up


# ── The schedule ─────────────────────────────────────────────────────────────


def _schedule_name(policy) -> str:
    return f"volume-backup:{policy.id}"


def parse_cron(text: str):
    """Five fields the scheduler itself can read. Raises ValueError."""
    from celery.schedules import ParseException, crontab

    fields = text.split()
    try:
        if not re.fullmatch(r"[A-Za-z0-9*/, -]+", text):     # it skips over what it cannot read
            raise ValueError
        minute, hour, day_of_month, month_of_year, day_of_week = fields
        crontab(minute=minute, hour=hour, day_of_month=day_of_month,
                month_of_year=month_of_year, day_of_week=day_of_week)
    except (ParseException, ValueError):
        raise ValueError("'cron' must be five fields, e.g. '0 3 * * *'") from None
    return dict(minute=minute, hour=hour, day_of_month=day_of_month,
                month_of_year=month_of_year, day_of_week=day_of_week)


def sync_schedule(policy) -> None:
    from django_celery_beat.models import CrontabSchedule, PeriodicTask

    if not policy.enabled:
        delete_schedule(policy)
        return
    # Not get_or_create: other features may have made the same schedule twice.
    fields = dict(parse_cron(policy.cron), timezone=server_zone())
    schedule = (CrontabSchedule.objects.filter(**fields).first()
                or CrontabSchedule.objects.create(**fields))
    PeriodicTask.objects.update_or_create(name=_schedule_name(policy), defaults={
        "crontab": schedule, "interval": None, "task": "stacks.run_volume_backup_policy",
        "args": json.dumps([str(policy.id)]), "enabled": True})


def delete_schedule(policy) -> None:
    from django_celery_beat.models import PeriodicTask

    PeriodicTask.objects.filter(name=_schedule_name(policy)).delete()


def run_scheduled(policy_id) -> str:
    policy = VolumeBackupPolicy.objects.filter(pk=policy_id, enabled=True).first()
    if policy is None:
        # Its stack or host was deleted, which leaves the schedule behind.
        delete_schedule(VolumeBackupPolicy(pk=policy_id))
        return "skipped"
    try:
        return f"started: {start_backup(policy, policy.created_by).pk}"
    except AlreadyRunning:
        return "still running"
    except BackupError as exc:
        # Nobody is looking when the schedule runs: a backup that is not made is news.
        raise_alert(policy, str(exc))
        return f"refused: {exc}"
