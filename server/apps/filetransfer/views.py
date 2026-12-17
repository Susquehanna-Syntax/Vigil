"""The three endpoints of a push (issue #98, phase 1).

``POST /api/v1/files/staged/`` streams an upload into a ``StagedFile`` while
hashing it — the cap is checked against the stream, not a header, so a
client cannot lie about its size. ``POST /api/v1/files/push/`` takes TOTP
confirmation before it creates anything and then leaves one ticket and one
``fetch_file`` task per host, in one transaction. ``GET
/api/v1/agent/file-ticket/<id>/`` is the agent's side: a Range request over
its own token, capped at the chunk size the task names, answered from the
blob, completed only by the piece that carries the last byte.
"""

import hashlib
import os
import re
import secrets
import tempfile
import uuid as uuid_mod
from datetime import timedelta

from django.core.files import File
from django.db import transaction
from django.http import HttpResponse
from django.utils.timezone import now
from drf_spectacular.types import OpenApiTypes
from drf_spectacular.utils import extend_schema
from rest_framework import status
from rest_framework.decorators import api_view, parser_classes, permission_classes
from rest_framework.parsers import MultiPartParser
from rest_framework.permissions import AllowAny, IsAuthenticated
from rest_framework.response import Response

from apps.accounts.permissions import IsAdmin
from vigil import scoping

from .api_schema import (
    FiletransferErrorSerializer,
    FiletransferPushResponseSerializer,
    FiletransferPushSerializer,
    FiletransferStagedSerializer,
    FiletransferStageSerializer,
)
from .models import FileTicket, StagedFile

#: A push names its hosts one request at a time; a fleet-wide roll is a
#: rollout's job (a later phase), and 200 is where one of these POSTs stops
#: being a small synchronous write.
MAX_PUSH_HOSTS = 200

#: The ceiling on one Range redemption — the agent's piece size. A wider
#: request is a bug or an attempt to turn the endpoint into a bulk copy.
CHUNK_BYTES = 8 * 1024 * 1024

_RANGE = re.compile(r"bytes=(\d+)-(\d+)")
_MODE = re.compile(r"^0?[0-7]{3,4}$")
_NAME_SAFE = re.compile(r"^[a-z_][a-z0-9_-]{0,31}$")

_PUSH_NAME = "Push staged file"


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
    if denied := run_denied(request.user, hosts):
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

    response = HttpResponse(data, content_type="application/octet-stream",
                            status=status.HTTP_206_PARTIAL_CONTENT)
    response["Content-Range"] = f"bytes {start}-{end}/{total}"
    response["Content-Length"] = str(len(data))
    response["X-Vigil-Total-Size"] = str(total)
    response["Cache-Control"] = "no-store"
    return response
