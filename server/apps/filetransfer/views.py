"""The endpoints of a transfer (issue #98).

A push: ``POST /api/v1/files/staged/`` streams an upload into a
``StagedFile`` while hashing it — the cap is checked against the stream, not
a header, so a client cannot lie about its size. ``POST /api/v1/files/push/``
takes TOTP confirmation before it creates anything and then leaves one
ticket and one ``fetch_file`` task per host, in one transaction. ``GET
/api/v1/agent/file-ticket/<id>/`` is the agent's side: a Range request over
its own token, capped at the chunk size the task names, answered from the
blob, completed only by the piece that carries the last byte.

A pull (phase 2) is the same walk in the other direction: ``POST
/api/v1/files/pull/`` confirms with TOTP and queues one ``upload_file``
task; ``POST /api/v1/agent/file-upload/<id>/`` appends each Content-Range
piece to a part file and only the piece bearing the whole file's sha256
turns it into a ``FileUpload``; ``GET /api/v1/files/uploads/<id>/download/``
hands those bytes back to an admin. Every chunk redeemed — either
direction — slides the ticket's expiry a little, so a slow link can
outlive the initial window without outliving the day.
"""

import hashlib
import io
import os
import re
import secrets
import tempfile
import uuid as uuid_mod
from datetime import timedelta

from django.conf import settings
from django.core.files import File
from django.core.files.storage import default_storage
from django.db import transaction
from django.http import FileResponse, HttpResponse
from django.utils.timezone import now
from drf_spectacular.types import OpenApiTypes
from drf_spectacular.utils import extend_schema
from rest_framework import status
from rest_framework.decorators import api_view, parser_classes, permission_classes
from rest_framework.parsers import MultiPartParser
from rest_framework.permissions import AllowAny, IsAuthenticated
from rest_framework.response import Response

from apps.accounts.permissions import IsAdmin, is_admin_of, not_admin_of
from vigil import scoping

from .api_schema import (
    FiletransferErrorSerializer,
    FiletransferOverviewSerializer,
    FiletransferPullResponseSerializer,
    FiletransferPullSerializer,
    FiletransferPushResponseSerializer,
    FiletransferPushSerializer,
    FiletransferStagedSerializer,
    FiletransferStageSerializer,
    FiletransferUploadAckSerializer,
    FiletransferUploadDoneSerializer,
)
from .models import FileTicket, FileUpload, StagedFile, upload_part_path

#: A push names its hosts one request at a time; a fleet-wide roll is a
#: rollout's job (a later phase), and 200 is where one of these POSTs stops
#: being a small synchronous write.
MAX_PUSH_HOSTS = 200

#: The ceiling on one Range redemption — the agent's piece size. A wider
#: request is a bug or an attempt to turn the endpoint into a bulk copy.
CHUNK_BYTES = 8 * 1024 * 1024

#: The ceiling on one pulled file, whichever end asks. A pull is a log or a
#: config, not a disk image; the instance cap can only pull this down.
#: Mirrors the agent's SIZE_LIMIT_MAX.
PULL_MAX_BYTES = 25 * 1024 * 1024

#: The agent's own window into the day: a transfer redeemed in pieces slides
#: its expiry, but never past this from creation.
TICKET_MAX_AGE = timedelta(hours=24)

#: Bounded to twenty ASCII digits: the int() of a header must not be able
#: to trip the interpreter's integer-conversion limit, and a number this
#: long is no file size.
_RANGE = re.compile(r"bytes=([0-9]{1,20})-([0-9]{1,20})")
_CONTENT_RANGE = re.compile(r"bytes ([0-9]{1,20})-([0-9]{1,20})/([0-9]{1,20})")
_SHA256 = re.compile(r"^[0-9a-f]{64}$")
_MODE = re.compile(r"^0?[0-7]{3,4}$")
_NAME_SAFE = re.compile(r"^[a-z_][a-z0-9_-]{0,31}$")

_PUSH_NAME = "Push staged file"
_PULL_NAME = "Pull file from host"


def _max_bytes() -> int:
    from apps.instance.config import setting

    try:
        return max(0, int(setting("VIGIL_FILE_TRANSFER_MAX_BYTES") or 0))
    except (TypeError, ValueError):
        return 0


def _is_uuid(value) -> bool:
    try:
        uuid_mod.UUID(str(value))
        return True
    except (ValueError, TypeError, AttributeError):
        return False


def _audit(request, action: str, target: str) -> None:
    """Business keeps the audit log; Community has none to write to."""
    try:
        from apps_business.audits.models import record
    except ImportError:
        return
    record(action, user=request.user, target=target)


def _pull_cap() -> int:
    """The largest file a pull may carry: the product ceiling, pulled down
    further by the instance cap when there is one."""
    configured = _max_bytes()
    return min(PULL_MAX_BYTES, configured) if configured else PULL_MAX_BYTES


def _slide_ticket_expiry(ticket: FileTicket) -> None:
    """A transfer still moving should not expire mid-file (carry-over from
    the 98.1 review): every redeemed chunk pushes the deadline out by the
    full TTL, but a ticket never outlives a day from its creation — an
    abandoned transfer still ends, and the prune sweeps what is left."""
    ceiling = ticket.created_at + TICKET_MAX_AGE
    target = min(now() + timedelta(minutes=FileTicket.TTL_MINUTES), ceiling)
    if ticket.expires_at < target:
        ticket.expires_at = target
        ticket.save(update_fields=["expires_at"])


@extend_schema(
    request=FiletransferStageSerializer,
    responses={201: FiletransferStagedSerializer, 400: FiletransferErrorSerializer,
               413: FiletransferErrorSerializer},
)
@api_view(["POST"])
@parser_classes([MultiPartParser])
@permission_classes([IsAuthenticated, IsAdmin])
def stage_file(request):
    """Stage one upload: it lands in MEDIA storage with its digest, ready
    for a push. Nothing is sent to a host from here."""
    uploaded = request.data.get("file")
    if uploaded is None or not hasattr(uploaded, "chunks"):
        return Response({"detail": "a `file` part is required"},
                        status=status.HTTP_400_BAD_REQUEST)

    max_bytes = _max_bytes()
    if max_bytes and (uploaded.size or 0) > max_bytes:
        return Response(
            {"detail": f"file is {uploaded.size} bytes; the staging cap is {max_bytes}"},
            status=status.HTTP_413_REQUEST_ENTITY_TOO_LARGE)

    # Stream through the hash before anything is written to permanent
    # storage; the cap is enforced on bytes actually seen, so a lying
    # Content-Length does not buy a bigger upload.
    digest = hashlib.sha256()
    total = 0
    fd, tmp_path = tempfile.mkstemp(prefix="vigil-stage-")
    try:
        with os.fdopen(fd, "wb") as tmp:
            for chunk in uploaded.chunks():
                total += len(chunk)
                if max_bytes and total > max_bytes:
                    return Response(
                        {"detail": f"file is over the staging cap of {max_bytes} bytes"},
                        status=status.HTTP_413_REQUEST_ENTITY_TOO_LARGE)
                digest.update(chunk)
                tmp.write(chunk)
        name = os.path.basename(str(uploaded.name or "").replace("\\", "/"))[:255] or "upload"
        staged = StagedFile(name=name, size=total, sha256=digest.hexdigest(),
                            uploaded_by=request.user if request.user.is_authenticated else None,
                            expires_at=now() + timedelta(hours=StagedFile.TTL_HOURS))
        try:
            with open(tmp_path, "rb") as fh:
                staged.blob.save(name, File(fh), save=True)
        except OSError:
            return Response({"detail": "staged storage is not writable"},
                            status=status.HTTP_500_INTERNAL_SERVER_ERROR)
    finally:
        try:
            os.unlink(tmp_path)
        except OSError:
            pass

    return Response({"id": str(staged.id), "name": staged.name,
                     "size": staged.size, "sha256": staged.sha256},
                    status=status.HTTP_201_CREATED)


#: Transfers the page lists.
RECENT = 50


@extend_schema(responses={200: FiletransferOverviewSerializer})
@api_view(["GET"])
@permission_classes([IsAuthenticated, IsAdmin])
def files_overview(request):
    """The hosts the caller may move files to and from, and the latest transfers."""
    from apps.hosts.models import Host

    hosts = scoping.prime_site_ids(
        Host.objects.filter(status__in=[Host.Status.ONLINE, Host.Status.OFFLINE]).order_by("hostname"))
    mine = [host for host in hosts if is_admin_of(request.user, host)]
    tickets = (FileTicket.objects.filter(host__in=mine).select_related("staged", "host")
               .prefetch_related("uploads")[:RECENT])
    failed = _failed_tasks(tickets)
    return Response({
        "hosts": [_host_row(host) for host in mine],
        "transfers": [_transfer_row(ticket, failed.get(str(ticket.pk))) for ticket in tickets],
        "max_fetch_bytes": _pull_cap(),
    })


def _host_row(host) -> dict:
    from apps.hosts.models import Host
    from apps.remote.models import os_family

    # Paths have to start with "/", which no Windows path does.
    posix = os_family(host.os) != "windows" and host.mode != Host.Mode.MONITOR
    can = {f for f in (host.agent_features or []) if posix}
    if os_family(host.os) == "windows":
        why = "Windows hosts are not supported yet"
    elif host.mode == Host.Mode.MONITOR:
        why = "its agent only monitors"
    elif "file_browse" not in can:
        why = "needs agent 2027.1"
    elif not host.agent_allow_remote_shell:
        why = "turn on allow_remote_shell in its agent.yml"
    elif host.status != Host.Status.ONLINE:
        why = "offline"
    else:
        why = ""
    return {"id": str(host.pk), "hostname": host.hostname, "online": host.status == Host.Status.ONLINE,
            "browse": not why, "send": "file_transfer" in can, "fetch": "file_pull" in can, "why": why}


def _failed_tasks(tickets) -> dict:
    """Ticket id -> what its task said, for the transfers that failed. A fetch
    from the live browser has no task: it is done or it expires."""
    from apps.tasks.models import Task

    ids = [str(ticket.pk) for ticket in tickets if ticket.completed_at is None]
    rows = Task.objects.filter(action__in=("fetch_file", "upload_file"), params__ticket_id__in=ids,
                               state__in=(Task.State.FAILED, Task.State.REJECTED, Task.State.EXPIRED))
    return {task.params["ticket_id"]: task.result_output or task.state for task in rows}


def _transfer_row(ticket, failure) -> dict:
    upload = next((u for u in ticket.uploads.all() if u.expires_at > now()), None)
    if ticket.completed_at:
        state = "done"
    elif failure is not None:
        state = "failed"
    else:
        state = "waiting" if ticket.expires_at > now() else "expired"
    known = ticket.staged or upload
    return {
        "id": str(ticket.pk), "direction": ticket.direction, "host": ticket.host.hostname,
        "name": known.name if known else os.path.basename(ticket.dest), "path": ticket.dest,
        "size": known.size if known else None, "state": state, "detail": (failure or "")[:300],
        "created_at": ticket.created_at, "upload_id": str(upload.pk) if upload else None,
    }


def _bad(detail: str) -> Response:
    return Response({"detail": detail}, status=status.HTTP_400_BAD_REQUEST)


@extend_schema(
    request=FiletransferPushSerializer,
    responses={201: FiletransferPushResponseSerializer, 400: FiletransferErrorSerializer,
               401: FiletransferErrorSerializer, 403: FiletransferErrorSerializer,
               404: FiletransferErrorSerializer},
)
@api_view(["POST"])
@permission_classes([IsAuthenticated, IsAdmin])
def push_files(request):
    """One staged file to N hosts: a ticket and a ``fetch_file`` task each.

    Everything that can be refused is refused before the first row is
    written — a failed push leaves no half-queue of tasks behind.
    """
    from apps.hosts.models import Host
    from apps.tasks.authz import run_denied
    from apps.tasks.models import Task, TaskRun

    body = request.data if isinstance(request.data, dict) else {}
    staged_id = str(body.get("staged_id") or "")
    host_ids = body.get("host_ids")
    dest = str(body.get("dest_path") or "")
    mode = str(body.get("mode") or "")
    owner = str(body.get("owner") or "")
    group = str(body.get("group") or "")

    if not _is_uuid(staged_id) or not isinstance(host_ids, list) or not host_ids:
        return _bad("staged_id and a non-empty host_ids list are required")
    if len(host_ids) > MAX_PUSH_HOSTS:
        return _bad(f"a push names at most {MAX_PUSH_HOSTS} hosts")
    if not all(_is_uuid(h) for h in host_ids):
        return _bad("host_ids must be host ids")
    ids = [str(h) for h in host_ids]
    if len(set(ids)) != len(ids):
        return _bad("host_ids contains duplicates")
    if not dest.startswith("/"):
        return _bad("dest_path must be absolute")
    if mode and not _MODE.match(mode):
        return _bad(f"invalid mode: {mode!r}")
    if owner and not _NAME_SAFE.match(owner):
        return _bad(f"invalid owner: {owner!r}")
    if group and not _NAME_SAFE.match(group):
        return _bad(f"invalid group: {group!r}")

    staged = StagedFile.objects.filter(pk=staged_id).first()
    if staged is None:
        return Response({"detail": "staged file not found"},
                        status=status.HTTP_404_NOT_FOUND)
    if staged.expires_at <= now():
        return _bad("that staged file has expired; upload it again")

    hosts = list(Host.objects.filter(pk__in=ids))
    if len(hosts) != len(ids):
        return Response({"error": "One or more hosts were not found"},
                        status=status.HTTP_404_NOT_FOUND)
    if denied := run_denied(request.user, hosts) or not_admin_of(request.user, hosts):
        return denied

    # Only a host whose agent has actually spoken refuses outright: an
    # agent that predates feature reporting is refused by the check-in
    # gate, which is also where it is upgraded between pushes.
    refused = [h.hostname for h in hosts
               if h.agent_features and "file_transfer" not in set(h.agent_features)]
    if refused:
        return _bad("these hosts do not report the file_transfer feature: "
                    + ", ".join(sorted(refused)))

    # The gate releases bytes to N machines — confirm before writing rows.
    from apps.accounts.totp import require_totp_confirmation

    if error := require_totp_confirmation(request.user, body):
        return Response({"detail": f"This needs confirmation: {error}", "needs_totp": True},
                        status=status.HTTP_401_UNAUTHORIZED)

    refs = []
    with transaction.atomic():
        run = TaskRun.objects.create(name_snapshot=_PUSH_NAME[:120],
                                     requested_by=request.user,
                                     host_count=len(hosts), step_count=1)
        for host in hosts:
            ticket = FileTicket.objects.create(
                staged=staged, host=host, direction=FileTicket.Direction.PUSH, dest=dest,
                expires_at=now() + timedelta(minutes=FileTicket.TTL_MINUTES))
            params = {"ticket_id": str(ticket.id), "sha256": staged.sha256,
                      "size": staged.size, "chunk_bytes": CHUNK_BYTES, "dest": dest}
            if mode:
                params["mode"] = mode
            if owner:
                params["owner"] = owner
            if group:
                params["group"] = group
            Task.objects.create(host=host, run=run, requested_by=request.user,
                                step_label=_PUSH_NAME[:120], action="fetch_file",
                                params=params, risk_level=Task.RiskLevel.HIGH,
                                state=Task.State.PENDING,
                                expires_at=now() + timedelta(minutes=FileTicket.TTL_MINUTES),
                                nonce=secrets.token_hex(32))
            refs.append({"host_id": str(host.id), "ticket_id": str(ticket.id)})

    return Response({"run": str(run.id), "tickets": refs}, status=status.HTTP_201_CREATED)


@scoping.system_view(reason="agent API: the caller is a host, authenticated by its agent token")
@extend_schema(responses={(206, "application/octet-stream"): OpenApiTypes.BINARY})
@api_view(["GET"])
@permission_classes([AllowAny])
def agent_file_ticket(request, ticket_id):
    """The agent redeems a push ticket — its own host only, in pieces no
    wider than a chunk, and only the request that ends at the last byte
    marks it completed."""
    from apps.hosts.authentication import authenticate_agent

    host, err = authenticate_agent(request)
    if err:
        return err

    match = _RANGE.fullmatch(request.headers.get("Range", "") or "")
    if not match:
        return Response({"detail": "a single `bytes=START-END` Range is required"},
                        status=status.HTTP_404_NOT_FOUND)
    start, end = int(match.group(1)), int(match.group(2))
    if start > end or end - start + 1 > CHUNK_BYTES:
        return Response({"detail": "range is empty or wider than a chunk"},
                        status=status.HTTP_404_NOT_FOUND)

    with transaction.atomic():
        # Only the ticket row: Postgres cannot lock the optional `staged` side.
        ticket = (FileTicket.objects.select_for_update(of=("self",)).select_related("staged")
                  .filter(pk=ticket_id, host=host).first())
        if (ticket is None or ticket.completed_at is not None
                or ticket.expires_at <= now()
                or ticket.direction != FileTicket.Direction.PUSH
                or ticket.staged_id is None):
            return Response({"detail": "ticket unknown, used or expired"},
                            status=status.HTTP_404_NOT_FOUND)
        total = ticket.staged.size
        if start >= total or end >= total:
            return Response({"detail": "range is past the end of the file"},
                            status=status.HTTP_404_NOT_FOUND)
        try:
            with ticket.staged.blob.open("rb") as blob:
                blob.seek(start)
                data = blob.read(end - start + 1)
        except OSError:
            return Response({"detail": "the staged bytes are gone"},
                            status=status.HTTP_404_NOT_FOUND)
        if len(data) != end - start + 1:
            return Response({"detail": "range is past the end of the file"},
                            status=status.HTTP_404_NOT_FOUND)
        if end == total - 1:
            ticket.completed_at = now()
            ticket.save(update_fields=["completed_at"])
        else:
            _slide_ticket_expiry(ticket)

    response = HttpResponse(data, content_type="application/octet-stream",
                            status=status.HTTP_206_PARTIAL_CONTENT)
    response["Content-Range"] = f"bytes {start}-{end}/{total}"
    response["Content-Length"] = str(len(data))
    response["X-Vigil-Total-Size"] = str(total)
    response["Cache-Control"] = "no-store"
    return response


@extend_schema(
    request=FiletransferPullSerializer,
    responses={201: FiletransferPullResponseSerializer, 400: FiletransferErrorSerializer,
               401: FiletransferErrorSerializer, 403: FiletransferErrorSerializer,
               404: FiletransferErrorSerializer},
)
@api_view(["POST"])
@permission_classes([IsAuthenticated, IsAdmin])
def pull_file(request):
    """One named file, back from one host: a pull ticket and one
    ``upload_file`` task, in one transaction.

    The whole point is reading a stranger's disk on request, so it costs an
    admin plus a second factor, and the host's agent must have said it can
    do pulls — refused here, before any task exists to fail.
    """
    from apps.hosts.models import Host
    from apps.tasks.authz import run_denied
    from apps.tasks.models import Task, TaskRun

    body = request.data if isinstance(request.data, dict) else {}
    host_id = str(body.get("host_id") or "")
    path = str(body.get("path") or "")

    if not _is_uuid(host_id):
        return _bad("host_id must be a host id")
    if not path.startswith("/") or len(path) > 4096:
        return _bad("path must be absolute")

    hosts = list(Host.objects.filter(pk__in=[host_id]))
    if len(hosts) != 1:
        return Response({"error": "One or more hosts were not found"},
                        status=status.HTTP_404_NOT_FOUND)
    host = hosts[0]
    if denied := run_denied(request.user, hosts) or not_admin_of(request.user, hosts):
        return denied

    # Same rule as the push: only an agent that has actually spoken refuses
    # outright; a silent one is refused by the check-in gate, where it is
    # also upgraded.
    if host.agent_features and "file_pull" not in set(host.agent_features):
        return _bad(f"{host.hostname} does not report the file_pull feature")

    from apps.accounts.totp import require_totp_confirmation

    if error := require_totp_confirmation(request.user, {"totp": str(body.get("totp_code") or "")}):
        return Response({"detail": f"This needs confirmation: {error}", "needs_totp": True},
                        status=status.HTTP_401_UNAUTHORIZED)

    with transaction.atomic():
        run = TaskRun.objects.create(name_snapshot=_PULL_NAME[:120],
                                     requested_by=request.user,
                                     host_count=1, step_count=1)
        ticket = FileTicket.objects.create(
            staged=None, host=host, direction=FileTicket.Direction.PULL, dest=path,
            expires_at=now() + timedelta(minutes=FileTicket.TTL_MINUTES))
        Task.objects.create(host=host, run=run, requested_by=request.user,
                            step_label=_PULL_NAME[:120], action="upload_file",
                            params={"ticket_id": str(ticket.id), "path": path,
                                    "size_limit": _pull_cap(),
                                    # Never more than this server accepts in one body.
                                    "chunk_bytes": min(CHUNK_BYTES, settings.DATA_UPLOAD_MAX_MEMORY_SIZE
                                                       or CHUNK_BYTES)},
                            risk_level=Task.RiskLevel.STANDARD,
                            state=Task.State.PENDING,
                            expires_at=now() + timedelta(minutes=FileTicket.TTL_MINUTES),
                            nonce=secrets.token_hex(32))

    _audit(request, "file.pulled", f"{host.hostname}:{path}")
    return Response({"run": str(run.id), "ticket_id": str(ticket.id)},
                    status=status.HTTP_201_CREATED)


@scoping.system_view(reason="agent API: the caller is a host, authenticated by its agent token")
@extend_schema(
    request=OpenApiTypes.BINARY,
    responses={(202, "application/json"): FiletransferUploadAckSerializer,
               (201, "application/json"): FiletransferUploadDoneSerializer,
               400: FiletransferErrorSerializer, 404: FiletransferErrorSerializer,
               409: FiletransferErrorSerializer, 413: FiletransferErrorSerializer,
               422: FiletransferErrorSerializer},
)
@api_view(["POST"])
@permission_classes([AllowAny])
def agent_file_upload(request, ticket_id):
    """The agent walks a pull ticket back to us, one Content-Range piece at
    a time. Pieces append in order — the one replayed or early is refused,
    the one ending at the last byte must carry the whole file's sha256, and
    only then does the part file become a ``FileUpload`` and the ticket a
    used ticket."""
    from apps.hosts.authentication import authenticate_agent

    host, err = authenticate_agent(request)
    if err:
        return err

    match = _CONTENT_RANGE.fullmatch(request.headers.get("Content-Range", "") or "")
    if not match:
        return _bad("a `bytes START-END/TOTAL` Content-Range is required")
    start, end, total = int(match.group(1)), int(match.group(2)), int(match.group(3))
    if start > end or total <= 0 or end >= total:
        return _bad("malformed Content-Range")
    width = end - start + 1
    if width > CHUNK_BYTES or total > _pull_cap():
        return Response(
            {"detail": f"chunk is wider than {CHUNK_BYTES} bytes, or the file "
                       f"is over the pull cap of {_pull_cap()} bytes"},
            status=status.HTTP_413_REQUEST_ENTITY_TOO_LARGE)

    sha256 = (request.headers.get("Vigil-File-Sha256") or "").strip().lower()
    if sha256 and not _SHA256.match(sha256):
        return _bad("Vigil-File-Sha256 must be 64 hex characters")

    # The header arithmetic above ran without touching the body; only now
    # does a request earn its read into memory (width ≤ one chunk, and the
    # wire cap in settings covers exactly that).
    data = request.body  # nosemgrep: request-data-write -- bounded, see the write below
    if len(data) != width:
        return _bad(f"body is {len(data)} bytes; the range says {width}")

    part = upload_part_path(ticket_id)
    final = end == total - 1
    with transaction.atomic():
        ticket = (FileTicket.objects.select_for_update()
                  .filter(pk=ticket_id, host=host).first())
        if (ticket is None or ticket.completed_at is not None
                or ticket.expires_at <= now()
                or ticket.direction != FileTicket.Direction.PULL):
            return Response({"detail": "ticket unknown, used or expired"},
                            status=status.HTTP_404_NOT_FOUND)

        have = default_storage.size(part) if default_storage.exists(part) else 0
        # A byte zero may restart only a part already holding the whole
        # file — the retry after a refused last chunk. Any other replay is
        # a lost response, not a resume: two writers cannot both be right.
        if start != have and not (start == 0 and have >= total):
            return Response(
                {"detail": f"out of order: expected offset {have}, got {start}"},
                status=status.HTTP_409_CONFLICT)

        if not default_storage.exists(part):
            default_storage.save(part, File(io.BytesIO(b""), name=str(ticket_id)))
        with default_storage.open(part, "r+b" if start else "w+b") as fh:
            fh.seek(start)
            # Bounded above: a signed agent, its own live ticket, one chunk at
            # most, the whole file under the pull cap, in order, at a path
            # the server chose.
            fh.write(data)
            fh.flush()

        if not final:
            _slide_ticket_expiry(ticket)
            return Response({"received": end + 1, "total": total},
                            status=status.HTTP_202_ACCEPTED)

        if not sha256:
            return _bad("the chunk carrying the last byte must name Vigil-File-Sha256")
        digest = hashlib.sha256()
        with default_storage.open(part, "rb") as fh:
            for piece in iter(lambda: fh.read(CHUNK_BYTES), b""):
                digest.update(piece)
        if digest.hexdigest() != sha256:
            # The part stays as it is: the agent can re-send from byte zero.
            return Response(
                {"detail": "the uploaded bytes do not match the sha256 of the last chunk",
                 "expected": sha256, "actual": digest.hexdigest()},
                status=422)

        upload = FileUpload.objects.create(
            ticket=ticket, host=host,
            name=os.path.basename(ticket.dest.replace("\\", "/"))[:255] or "upload",
            size=total, sha256=sha256,
            expires_at=now() + timedelta(days=FileUpload.TTL_DAYS))
        with default_storage.open(part, "rb") as fh:
            upload.blob.save(upload.name, File(fh), save=True)
        ticket.completed_at = now()
        ticket.save(update_fields=["completed_at"])

    default_storage.delete(part)
    return Response({"id": str(upload.id), "name": upload.name,
                     "size": upload.size, "sha256": upload.sha256},
                    status=status.HTTP_201_CREATED)


@extend_schema(
    responses={(200, "application/octet-stream"): OpenApiTypes.BINARY,
               403: FiletransferErrorSerializer, 404: FiletransferErrorSerializer},
)
@api_view(["GET"])
@permission_classes([IsAuthenticated, IsAdmin])
def download_upload(request, upload_id):
    """The pulled bytes, as a download. Admin only: these are files read
    off someone's host, which is the most sensitive category of thing this
    instance stores."""
    if not _is_uuid(upload_id):
        return Response({"detail": "upload not found"},
                        status=status.HTTP_404_NOT_FOUND)
    upload = FileUpload.objects.filter(pk=upload_id).first()
    if upload is None:
        return Response({"detail": "upload not found"},
                        status=status.HTTP_404_NOT_FOUND)
    if denied := not_admin_of(request.user, [upload.host]):
        return denied
    try:
        fh = upload.blob.open("rb")
    except (FileNotFoundError, OSError):
        return Response({"detail": "the stored bytes are gone"},
                        status=status.HTTP_404_NOT_FOUND)
    _audit(request, "file.downloaded", f"{upload.host.hostname}:{upload.name}")
    response = FileResponse(fh, as_attachment=True,
                            filename=upload.name or "upload.bin",
                            content_type="application/octet-stream")
    response["X-Vigil-Sha256"] = upload.sha256
    response["X-Vigil-Total-Size"] = str(upload.size)
    response["Cache-Control"] = "no-store"
    return response
