"""Authenticated reprovisioning API.

Objects outside the caller's sites answer 404, not 403 — the convention set
in 2026.5.0, so an id probe cannot confirm a resource exists.
"""
import hashlib
import logging
import secrets
import shutil
from datetime import timedelta

from django.conf import settings as django_settings
from django.db.models import ProtectedError
from django.shortcuts import get_object_or_404
from django.utils.timezone import now
from drf_spectacular.types import OpenApiTypes
from drf_spectacular.utils import extend_schema
from rest_framework.decorators import api_view, parser_classes, permission_classes
from rest_framework.parsers import MultiPartParser
from rest_framework.permissions import IsAuthenticated
from rest_framework.response import Response

from apps.accounts.permissions import IsAdmin, can, settings_allows
from vigil import hooks, scoping

from . import jobs
from .api_schema import (
    ReprovisionCatalogEntrySerializer,
    ReprovisionErrorSerializer,
    ReprovisionFieldErrorsSerializer,
    ReprovisionImagePullSerializer,
    ReprovisionImageSerializer,
    ReprovisionImageUploadSerializer,
    ReprovisionImageWriteSerializer,
    ReprovisionJobCreateSerializer,
    ReprovisionJobSerializer,
    ReprovisionPreflightRequestSerializer,
    ReprovisionPreflightSerializer,
    ReprovisionPreviewSerializer,
    ReprovisionProfileCreateSerializer,
    ReprovisionProfilePatchSerializer,
    ReprovisionProfilePreviewSerializer,
    ReprovisionProfileSerializer,
)
from .catalog import CATALOG, get_entry
from .ceremony import verify_rebuild_confirmation
from .fetch_guard import check_url
from .fetcher import fail_image, verify_and_import
from .images import image_root
from .models import InstallProfile, OSImage, RebuildJob
from .serializers import (InstallProfileSerializer, OSImageSerializer,
                          RebuildJobSerializer)
from .tasks import fetch_image

logger = logging.getLogger("vigil.reprovision")


def _may(user, host, verb: str) -> bool:
    """Capability check in the host's site, degrading to the unscoped role
    when the Business sites app is absent."""
    site = scoping.scope_of(host) if host is not None else None
    return can(user, site, "reprovision", verb)


def _first_serializer_error(errors) -> str:
    """Flatten a DRF error dict into one sentence.

    Every error response in this file is ``{"error": "<sentence>"}``, not
    DRF's default per-field shape — this keeps a serializer-validated
    endpoint speaking the same language as its hand-validated neighbours.
    """
    field, messages = next(iter(errors.items()))
    return f"{field}: {messages[0]}"


# ── Image catalog (admin only — see §4.4) ────────────────────────────────────

def _served_on_a_private_network(request) -> bool:
    """True when this Vigil is reached over a private address or a LAN name.

    The plain-HTTP refusal exists because the answer file carries an admin
    password hash, SSH keys and an enrolment token. Over the open internet that
    is worth blocking on. On the LAN address a self-hosted Vigil is normally
    reached at, with no certificate to be had, it blocked the feature outright
    rather than protecting anything — the installer it talks to is on the same
    wire. Set VIGIL_REQUIRE_HTTPS_FOR_REBUILD=1 to demand the acknowledgement
    everywhere regardless.
    """
    from vigil.netutils import is_private_hostname

    if getattr(django_settings, "VIGIL_REQUIRE_HTTPS_FOR_REBUILD", False):
        return False

    # REMOTE_ADDR — the socket peer — and deliberately NOT request.get_host().
    # get_host() returns the Host header, which the client chooses; it is only
    # checked against ALLOWED_HOSTS, and ALLOWED_HOSTS keeps its default
    # ["localhost", "127.0.0.1"] even after VIGIL_PUBLIC_URL appends to it. So
    # on an internet-facing Vigil configured exactly as documented, a request
    # carrying `Host: 127.0.0.1` read as private and skipped this gate, and the
    # answer file — admin password hash, SSH keys, enrolment token — went out
    # over plain HTTP with nothing recorded. The peer address is established by
    # the TCP handshake and cannot be chosen by the client.
    #
    # Behind a TLS-terminating proxy the peer is the proxy, which is normally a
    # private address — correct here, because the leg Vigil actually serves is
    # the private one, and the public leg is the proxy's HTTPS. That path also
    # reaches request.is_secure() first via SECURE_PROXY_SSL_HEADER, so this
    # gate is not what decides it.
    peer = (request.META.get("REMOTE_ADDR") or "").strip()
    if not peer:
        return False
    return is_private_hostname(peer)


@extend_schema(responses=ReprovisionCatalogEntrySerializer(many=True))
@api_view(["GET"])
@permission_classes([IsAuthenticated])
def catalog_list(request):
    """The distros Vigil knows how to fetch on its own. Static data, so
    there is nothing here an operator can break by reading it — same `view`
    gate as the image library itself."""
    if not can(request.user, None, "reprovision", "view"):
        return Response({"error": "Not found"}, status=404)
    return Response(CATALOG)


@extend_schema(request=ReprovisionImagePullSerializer, responses={
    202: ReprovisionImageSerializer, 400: ReprovisionErrorSerializer,
    403: ReprovisionErrorSerializer, 409: ReprovisionErrorSerializer})
@api_view(["POST"])
@permission_classes([IsAuthenticated])
def image_pull(request):
    """Register an image and queue its download.

    Either a `catalog_id` (URL and digest come from the catalog — never from
    the request body, so a caller-supplied sha256 alongside a catalog_id is
    ignored) or a custom `url` + `sha256` + `os_family` + `name`.

    `check_url` runs before any row is created: a refused destination must
    leave no `OSImage` behind, or the library fills with rows for fetches
    Vigil never attempted.

    Field validation — including the model's max_length constraints on
    `name`/`version`/`architecture` — runs through `OSImageSerializer`
    rather than a bare `.objects.create()`, the same shape `image_list`'s
    POST branch already uses (`serializer.save(**kwargs)` to layer in the
    fields the serializer marks read-only). Skipping it would let an
    oversized value reach the database uncaught: Postgres raises `DataError`
    there, surfacing as a 500 instead of the 4xx this file returns
    everywhere else.
    """
    if not IsAdmin().has_permission(request, None):
        return Response({"error": "Admin required"}, status=403)
    # S1 04h: a site admin reads this page and changes nothing (images).
    if not settings_allows(request.user, "images", request.method):
        return Response({"detail": "Only an administrator of the whole install can change this."}, status=403)

    catalog_id = request.data.get("catalog_id")
    if catalog_id:
        entry = get_entry(catalog_id)
        if entry is None:
            return Response(
                {"error": f"Unknown catalog id {catalog_id!r}"}, status=400)
        url = entry["url"]
        size_bytes = entry.get("size_bytes", 0)
        field_data = {
            "name": entry["name"], "os_family": entry["os_family"],
            "version": entry.get("version", ""),
            "architecture": entry.get("architecture", "x86_64"),
            "sha256": entry["sha256"],
        }
    else:
        url = (request.data.get("url") or "").strip()
        sha256 = (request.data.get("sha256") or "").strip()
        os_family = request.data.get("os_family") or ""
        name = (request.data.get("name") or "").strip()
        version = request.data.get("version", "")
        architecture = request.data.get("architecture") or "x86_64"
        size_bytes = 0

        if not url:
            return Response({"error": "url is required"}, status=400)
        if not sha256:
            return Response(
                {"error": "A custom URL requires a sha256 digest — Vigil "
                          "cannot verify what it downloads without one."},
                status=400)
        if os_family not in OSImage.Family.values:
            return Response(
                {"error": f"Unknown os_family {os_family!r}; must be one "
                          f"of {', '.join(OSImage.Family.values)}"},
                status=400)
        if not name:
            return Response({"error": "name is required"}, status=400)
        field_data = {
            "name": name, "os_family": os_family, "version": version,
            "architecture": architecture, "sha256": sha256,
        }

    if refusal := check_url(url):
        return Response({"error": refusal}, status=400)

    # One image per set of bytes. Without this the library filled with
    # duplicates: a pull that failed at import left its row behind, and the
    # obvious response — pull it again — created a second row rather than
    # retrying the first. A digest identifies the bytes exactly, which is
    # the whole reason it is required here.
    if existing := OSImage.objects.filter(
            sha256__iexact=field_data["sha256"]).order_by("-created_at").first():
        if existing.status != OSImage.Status.FAILED:
            return Response(
                {"error": f"{existing.name} is already in the library "
                          f"({existing.get_status_display().lower()}). Delete "
                          f"it first if you want to fetch it again.",
                 "image_id": str(existing.id)},
                status=409)
        # A failed pull is retried in place, so retrying cannot accumulate
        # corpses in the library.
        existing.status = OSImage.Status.DOWNLOADING
        existing.import_error = ""
        existing.bytes_downloaded = 0
        existing.source_url = url
        existing.size_bytes = size_bytes
        existing.job_started_at = now()
        existing.save(update_fields=["status", "import_error",
                                     "bytes_downloaded", "source_url",
                                     "size_bytes", "job_started_at"])
        fetch_image.delay(existing.id)
        return Response(OSImageSerializer(existing).data, status=202)

    serializer = OSImageSerializer(data=field_data)
    # `version` has no model default, so ModelSerializer marks it required —
    # right for the upload endpoint (image_list, where the caller always
    # knows the version), wrong for a pull, whose only required fields per
    # the brief are url/sha256/os_family/name. Relaxed on this instance
    # only; length and every other constraint still apply.
    serializer.fields["version"].required = False
    serializer.fields["version"].allow_blank = True
    if not serializer.is_valid():
        return Response(
            {"error": _first_serializer_error(serializer.errors)}, status=400)

    image = serializer.save(
        status=OSImage.Status.DOWNLOADING, source_url=url,
        size_bytes=size_bytes, created_by=request.user,
        job_started_at=now(),
    )
    fetch_image.delay(image.id)
    return Response(OSImageSerializer(image).data, status=202)


def _free_bytes_for_images():
    """Free space on the volume images are written to, or None if unknowable.

    None rather than an exception: a preflight check that cannot run must not
    become the reason a legitimate upload is refused.
    """
    import shutil

    root = getattr(django_settings, "VIGIL_IMAGE_ROOT", None)
    if not root:
        return None
    try:
        return shutil.disk_usage(str(root)).free
    except OSError:
        return None


@extend_schema(request=ReprovisionImageUploadSerializer,
               responses={201: ReprovisionImageSerializer,
                          400: ReprovisionErrorSerializer,
                          403: ReprovisionErrorSerializer,
                          409: ReprovisionErrorSerializer,
                          413: ReprovisionErrorSerializer,
                          507: ReprovisionErrorSerializer})
@api_view(["POST"])
@permission_classes([IsAuthenticated])
@parser_classes([MultiPartParser])
def image_upload(request):
    """Register an image from a file the caller POSTs directly, instead of
    a URL Vigil fetches on its own.

    Exists for RHEL/Windows: neither has an anonymous URL with a published
    digest (see catalog.py and the `image_pull` docstring), so an operator
    who already has the ISO on their laptop was previously told to go host
    it somewhere Vigil's server could reach and paste the URL — a bad ask
    for a multi-gigabyte file. This is that operator's actual path.

    Synchronous, unlike `image_pull`: there is no Celery task to hand a
    polling client, and the browser is already holding the upload
    connection open, so the response simply waits for the import to
    finish. That requires two things outside this file to be true in
    production or it degrades: `server/Dockerfile`'s gunicorn `--timeout`
    must be well past the multipart upload's duration (30s default kills
    it mid-stream — see the comment on that line), and any reverse proxy
    in front of Vigil (nginx, Cloudflare Tunnel, ...) must allow a request
    body of this size — limits Vigil's own settings cannot reach.

    The upload is streamed straight to a temp file under `VIGIL_IMAGE_ROOT`
    while hashed in one pass (`uploaded.chunks()`, never `.read()` — these
    are gigabytes), then handed to `fetcher.verify_and_import`, the same
    verify/import/cleanup tail `image_pull`'s download path uses. Every
    non-success exit — missing digest, bad os_family, a checksum that
    doesn't match, a failed import, a write error partway through — deletes
    the temp file; see fetcher.py's module docstring for why that matters.
    """
    if not IsAdmin().has_permission(request, None):
        return Response({"error": "Admin required"}, status=403)
    # S1 04h: a site admin reads this page and changes nothing (images).
    if not settings_allows(request.user, "images", request.method):
        return Response({"detail": "Only an administrator of the whole install can change this."}, status=403)

    # Cheap enough to check before a single byte of the (possibly
    # multi-gigabyte) file is streamed anywhere.
    sha256 = (request.data.get("sha256") or "").strip()
    if not sha256:
        return Response(
            {"error": "An upload requires a sha256 digest — Vigil cannot "
                      "verify what it imports without one."},
            status=400)

    os_family = request.data.get("os_family") or ""
    if os_family not in OSImage.Family.values:
        return Response(
            {"error": f"Unknown os_family {os_family!r}; must be one "
                      f"of {', '.join(OSImage.Family.values)}"},
            status=400)

    name = (request.data.get("name") or "").strip()
    if not name:
        return Response({"error": "name is required"}, status=400)

    uploaded = request.FILES.get("iso")
    if not uploaded:
        return Response({"error": "No iso file in request"}, status=400)

    # Refuse before streaming rather than fail partway through. The spool
    # directory shares a volume with the image store by design — it keeps a
    # large upload off the container's own filesystem — but it means an upload
    # that runs out of room fills the volume holding every registered image,
    # and the failure surfaces as an ENOSPC from whatever happened to write
    # next rather than as a rejected upload.
    declared = getattr(uploaded, "size", None)
    if declared is not None:
        max_bytes = int(getattr(django_settings, "VIGIL_MAX_IMAGE_BYTES", 0))
        if max_bytes and declared > max_bytes:
            return Response(
                {"error": f"That image is {declared / 1024 ** 3:.1f} GB, over "
                          f"the {max_bytes / 1024 ** 3:.0f} GB limit. Raise "
                          f"VIGIL_MAX_IMAGE_BYTES if this is expected."},
                status=413)

        free = _free_bytes_for_images()
        # Headroom, not just room: landing an image with nothing left over
        # means the next thing to write is what fails.
        needed = declared * 2 + (1024 ** 3)
        if free is not None and free < needed:
            return Response(
                {"error": f"Not enough space to import this image: "
                          f"{free / 1024 ** 3:.1f} GB free, about "
                          f"{needed / 1024 ** 3:.1f} GB needed (the upload is "
                          f"spooled and then extracted). Free some space or "
                          f"point VIGIL_IMAGE_ROOT at a larger volume."},
                status=507)

    field_data = {
        "name": name, "os_family": os_family,
        "version": request.data.get("version", ""),
        "architecture": request.data.get("architecture") or "x86_64",
        "sha256": sha256,
    }
    serializer = OSImageSerializer(data=field_data)
    # version has no model default, so ModelSerializer marks it required —
    # same relaxation image_pull's custom-URL branch applies, for the same
    # reason: an uploaded ISO's only required fields are these four plus
    # the file itself.
    serializer.fields["version"].required = False
    serializer.fields["version"].allow_blank = True
    if not serializer.is_valid():
        return Response(
            {"error": _first_serializer_error(serializer.errors)}, status=400)

    image = serializer.save(status=OSImage.Status.IMPORTING,
                            created_by=request.user)

    root = image_root()
    temp = root / f".upload-{image.id}.iso"

    # Mirrors fetcher.download_and_import's shape: everything from here on,
    # including the mkdir, is wrapped in one try/except so that anything
    # escaping it — the mkdir itself (disk full, permissions, a path
    # collision), the write loop, or verify_and_import (a disk error, or
    # import_iso raising instead of recording its own failure) — still
    # lands the row on FAILED and cleans up the temp file. Without the
    # mkdir in here, a failure there would strand the row at IMPORTING
    # forever: never FAILED, never cleaned up, indistinguishable in the
    # library from an import genuinely still running.
    try:
        root.mkdir(parents=True, exist_ok=True)

        digest = hashlib.sha256()
        written = 0
        with temp.open("wb") as fh:
            for chunk in uploaded.chunks():
                if not chunk:
                    continue
                fh.write(chunk)
                digest.update(chunk)
                written += len(chunk)

        verify_and_import(image, temp, digest.hexdigest(), written)
    except Exception as exc:  # noqa: BLE001 — a bad upload must not 500
        logger.exception("Image upload failed for %s", image.id)
        fail_image(image, str(exc), temp)
        return Response({"error": image.import_error}, status=400)

    if image.status == OSImage.Status.FAILED:
        return Response({"error": image.import_error}, status=400)
    return Response(OSImageSerializer(image).data, status=201)


@extend_schema(methods=["GET"], responses=ReprovisionImageSerializer(many=True))
@extend_schema(methods=["POST"], request=ReprovisionImageWriteSerializer,
               responses={201: ReprovisionImageSerializer,
                          400: ReprovisionFieldErrorsSerializer})
@api_view(["GET", "POST"])
@permission_classes([IsAuthenticated])
def image_list(request):
    if request.method == "GET":
        if not can(request.user, None, "reprovision", "view"):
            return Response({"error": "Not found"}, status=404)
        return Response(OSImageSerializer(
            OSImage.objects.all(), many=True).data)

    # Whoever can register an image chooses what runs as root on every
    # rebuilt machine. Admin-only, and never delegated through the operator
    # matrix — same reasoning as agent_dist.upload_agent.
    if not IsAdmin().has_permission(request, None):
        return Response({"error": "Admin required"}, status=403)
    # S1 04h: a site admin reads this page and changes nothing (images).
    if not settings_allows(request.user, "images", request.method):
        return Response({"detail": "Only an administrator of the whole install can change this."}, status=403)
    serializer = OSImageSerializer(data=request.data)
    serializer.is_valid(raise_exception=True)
    image = serializer.save(created_by=request.user)
    return Response(OSImageSerializer(image).data, status=201)


@extend_schema(methods=["GET"], responses=ReprovisionImageSerializer)
@extend_schema(methods=["DELETE"], responses={(204, "application/json"): None,
                                              409: ReprovisionErrorSerializer})
@api_view(["GET", "DELETE"])
@permission_classes([IsAuthenticated])
def image_detail(request, image_id):
    image = get_object_or_404(OSImage, pk=image_id)
    if request.method == "GET":
        if not can(request.user, None, "reprovision", "view"):
            return Response({"error": "Not found"}, status=404)
        return Response(OSImageSerializer(image).data)
    if not IsAdmin().has_permission(request, None):
        return Response({"error": "Admin required"}, status=403)
    # S1 04h: a site admin reads this page and changes nothing (images).
    if not settings_allows(request.user, "images", request.method):
        return Response({"detail": "Only an administrator of the whole install can change this."}, status=403)
    tree_dir = image_root() / str(image.id)
    try:
        image.delete()
    except ProtectedError as exc:
        job = next(iter(exc.protected_objects), None)
        if isinstance(job, RebuildJob):
            detail = f"rebuild job {job.id} for host {job.host.hostname}"
        else:
            detail = "a rebuild job"
        return Response({
            "error": f"Image is still referenced by {detail} and cannot "
                     f"be deleted.",
        }, status=409)
    shutil.rmtree(tree_dir, ignore_errors=True)
    return Response(status=204)


# ── Install profiles ─────────────────────────────────────────────────────────

@extend_schema(methods=["GET"], responses=ReprovisionProfileSerializer(many=True))
@extend_schema(methods=["POST"], request=ReprovisionProfileCreateSerializer,
               responses={201: ReprovisionProfileSerializer,
                          400: ReprovisionErrorSerializer,
                          403: ReprovisionErrorSerializer})
@api_view(["GET", "POST"])
@permission_classes([IsAuthenticated])
def profile_list(request):
    if request.method == "GET":
        if not can(request.user, None, "reprovision", "view"):
            return Response({"error": "Not found"}, status=404)
        return Response(InstallProfileSerializer(
            InstallProfile.objects.all(), many=True).data)

    if not IsAdmin().has_permission(request, None):
        return Response({"error": "Admin required"}, status=403)
    site_id, denied = scoping.site_for_write(request.user, request.data.get("site_id"))
    if denied:
        return denied
    serializer = InstallProfileSerializer(data=request.data)
    serializer.is_valid(raise_exception=True)
    if err := _agent_profile_site_error(serializer.validated_data.get("agent_profile"), site_id):
        return err
    profile = serializer.save(created_by=request.user, site_id=site_id)
    return Response(InstallProfileSerializer(profile).data, status=201)


def _agent_profile_site_error(agent_profile, site_id):
    """An install profile may use a global agent profile or one of its own
    site's, never another site's: that site's admins would then decide what
    this site's rebuilt machines run."""
    if agent_profile is None:
        return None
    theirs = scoping.owning_site_id(agent_profile)
    if theirs is not None and theirs != site_id:
        return Response({"error": "That agent profile belongs to another site"}, status=400)
    return None


@extend_schema(methods=["GET"], responses=ReprovisionProfileSerializer)
@extend_schema(methods=["PATCH"], request=ReprovisionProfilePatchSerializer,
               responses={200: ReprovisionProfileSerializer,
                          400: ReprovisionErrorSerializer,
                          403: ReprovisionErrorSerializer})
@extend_schema(methods=["DELETE"], responses={(204, "application/json"): None,
                                              403: ReprovisionErrorSerializer})
@api_view(["GET", "PATCH", "DELETE"])
@permission_classes([IsAuthenticated])
def profile_detail(request, profile_id):
    profile = get_object_or_404(InstallProfile, pk=profile_id)
    if request.method == "GET":
        if not can(request.user, None, "reprovision", "view"):
            return Response({"error": "Not found"}, status=404)
        return Response(InstallProfileSerializer(profile).data)
    if not IsAdmin().has_permission(request, None):
        return Response({"error": "Admin required"}, status=403)
    if denied := scoping.write_denied(request.user, profile):
        return denied
    if request.method == "DELETE":
        profile.delete()
        return Response(status=204)
    site_id = profile.site_id
    if "site_id" in request.data:
        site_id, denied = scoping.site_for_write(request.user, request.data["site_id"])
        if denied:
            return denied
    serializer = InstallProfileSerializer(profile, data=request.data,
                                          partial=True)
    serializer.is_valid(raise_exception=True)
    agent_profile = serializer.validated_data.get("agent_profile", profile.agent_profile)
    if err := _agent_profile_site_error(agent_profile, scoping.owning_site_id(
            InstallProfile(site_id=site_id))):
        return err
    return Response(InstallProfileSerializer(serializer.save(site_id=site_id)).data)


@extend_schema(request=ReprovisionProfilePreviewSerializer,
               responses={200: ReprovisionPreviewSerializer,
                          403: ReprovisionErrorSerializer,
                          404: ReprovisionErrorSerializer})
@api_view(["POST"])
@permission_classes([IsAuthenticated])
def profile_preview(request, profile_id):
    """Render the answer file for a host, with the enrolment token and the
    admin password hash redacted.

    Lets an operator see exactly what the installer will read before they
    commit to wiping anything. It is the rebuild ceremony's dry run, so it
    asks for the rebuild capability: the render also replays `raw_append`
    verbatim, and anyone able to edit the profile could otherwise read back
    whatever they wanted through a viewer's session.

    The enrolment token never exists yet — this is a preview, no job is
    created — so it is replaced with a placeholder at render time. The
    password hash does exist, stored encrypted on the profile, and comes back
    out of the renderer, so it is substituted afterwards.
    """
    from apps.hosts.models import Host

    from .renderers import get_renderer
    from .renderers.base import password_hash

    profile = get_object_or_404(InstallProfile, pk=profile_id)
    host = get_object_or_404(Host, pk=request.data.get("host"))
    if not _may(request.user, host, "view"):
        return Response({"error": "Not found"}, status=404)
    if not _may(request.user, host, "rebuild"):
        return Response(
            {"error": "Previewing an answer file needs rebuild permission"},
            status=403)

    preview_job = RebuildJob(host=host, image=profile.image, profile=profile,
                             deadline=now() + timedelta(minutes=60))
    rendered = get_renderer(profile.image.os_family).render(
        preview_job, request.build_absolute_uri("/").rstrip("/"),
        "<enrolment-token-redacted>")
    secret = password_hash(profile)
    if secret and secret != "*":
        rendered = {name: body.replace(secret, "<admin-password-hash-redacted>")
                    for name, body in rendered.items()}
    return Response({"files": rendered})


@extend_schema(request=ReprovisionPreflightRequestSerializer, responses={
    (200, "application/json"): OpenApiTypes.OBJECT,
    202: ReprovisionPreflightSerializer,
    403: ReprovisionErrorSerializer,
    404: ReprovisionErrorSerializer})
@api_view(["POST"])
@permission_classes([IsAuthenticated])
def preflight_check(request):
    """Dispatch a readiness probe, and return the most recent result.

    Read-only on the agent side, so it needs only the `view` capability. The
    probe is a normal signed task, which means the answer arrives on the
    agent's next check-in rather than in this response — the caller gets the
    previous result immediately and a fresh one shortly after.
    """
    import secrets

    from apps.hosts.models import Host
    from apps.tasks.models import Task

    host = get_object_or_404(Host, pk=request.data.get("host"))
    if not _may(request.user, host, "view"):
        return Response({"error": "Not found"}, status=404)

    params = {}
    if disk := request.data.get("disk_target"):
        params["disk_target"] = disk
    if family := request.data.get("os_family"):
        params["os_family"] = family

    Task.objects.create(
        host=host, requested_by=request.user,
        step_label="rebuild readiness check",
        action="reprovision_preflight", params=params,
        risk_level=Task.RiskLevel.LOW, state=Task.State.PENDING,
        nonce=secrets.token_hex(32),
    )

    last = Task.objects.filter(
        host=host, action="reprovision_preflight",
        state=Task.State.COMPLETED).order_by("-completed_at").first()
    if last and last.result_output:
        import json
        try:
            return Response(json.loads(last.result_output))
        except ValueError:
            logger.warning("host %s: unparseable preflight output", host.id)
    return Response({"dispatched": True}, status=202)


# ── Rebuild jobs ─────────────────────────────────────────────────────────────

@extend_schema(methods=["GET"], responses=ReprovisionJobSerializer(many=True))
@extend_schema(methods=["POST"], request=ReprovisionJobCreateSerializer,
               responses={201: ReprovisionJobSerializer,
                          400: ReprovisionErrorSerializer,
                          401: ReprovisionErrorSerializer})
@api_view(["GET", "POST"])
@permission_classes([IsAuthenticated])
@scoping.module_view("reprovision")
def job_list(request):
    if request.method == "GET":
        qs = scoping.filter_by_site(
            RebuildJob.objects.select_related("host", "image", "profile"),
            request.user, path="host__")
        return Response(RebuildJobSerializer(qs, many=True).data)
    return _create_job(request)


def _stash_config_token(request, job, profile) -> None:
    """Offer the install profile's agent settings to the installer (QA-62).

    The token outlives the deadline by an hour on purpose: a rebuild that
    reaches its deadline while the installer is mid-run must not have the
    config it is about to fetch expire under it.
    """
    from datetime import timedelta

    from apps.agentprofiles import render as profile_render
    from apps.agentprofiles.models import EnrollConfig
    from apps.agentprofiles.views import dashboard_url

    if profile.agent_profile is None:
        return
    clean, errors = profile_render.validate({
        "name": profile.agent_profile.name,
        "description": profile.agent_profile.description,
        **{field: getattr(profile.agent_profile, field)
           for field in profile_render.FIELDS
           if field not in ("name", "description")},
    })
    if errors:
        # A profile an admin cannot mint a token from is one the API should
        # have refused; a rebuild must not be the place that surfaces.
        logger.warning("rebuild %s: agent profile %s does not validate: %s",
                       job.id, profile.agent_profile.name, errors)
        return

    settings_out = profile_render.agent_settings(clean, dashboard_url(request))
    token = secrets.token_urlsafe(32)
    EnrollConfig.objects.create(
        token_hash=jobs.hash_token(token),
        profile=profile.agent_profile,
        settings=settings_out,
        created_by=request.user if getattr(request.user, "is_authenticated", False) else None,
        expires_at=job.deadline + timedelta(hours=1))
    jobs.stash_config_token(job, token)


def _create_job(request):
    from apps.hosts.models import Host

    host = get_object_or_404(Host, pk=request.data.get("host"))
    if not _may(request.user, host, "view"):
        return Response({"error": "Not found"}, status=404)
    if not _may(request.user, host, "rebuild"):
        return Response({"error": "Not permitted"}, status=403)

    image = get_object_or_404(OSImage, pk=request.data.get("image"))
    profile = get_object_or_404(InstallProfile, pk=request.data.get("profile"))
    # A site's install profile rebuilds that site's machines only.
    if (theirs := scoping.owning_site_id(profile)) is not None and scoping.site_id_of(host) != theirs:
        return Response({"error": "That install profile belongs to another site"}, status=400)

    if image.status != OSImage.Status.READY:
        return Response(
            {"error": f"Image is {image.status}, not ready to install"},
            status=400)
    if profile.image_id != image.id:
        return Response({"error": "Profile does not belong to that image"},
                        status=400)

    # A standing acknowledgement made once in Settings, by a named admin,
    # counts. The per-request flag stays accepted for API callers and for the
    # instance that has not made the standing one.
    from apps.hosts.models import TransportAck

    if (not request.is_secure()
            and not _served_on_a_private_network(request)
            and not request.data.get("acknowledge_plaintext_transport")
            and not TransportAck.load().acknowledged):
        return Response({
            "error": "Vigil is being served over plain HTTP. The answer file "
                     "carries the admin password hash, SSH keys, and the "
                     "enrolment token in clear text. Acknowledge plain-text "
                     "transport under Settings \u2192 Identity & Security, or "
                     "re-send with acknowledge_plaintext_transport.",
            "code": "plaintext_transport",
        }, status=400)

    if err := verify_rebuild_confirmation(request.user, request.data, host):
        return Response({"error": err}, status=401)

    # Neither a one-off tag nor a post-rebuild playbook is taken from the
    # request any more. The install profile already carries completion_tags,
    # and a playbook that should run on a rebuilt machine is what auto-enroll
    # is for — it fires when the machine checks back in carrying the profile's
    # tags, and it keeps working for a machine rebuilt by any other route. Two
    # ways to say the same thing meant the ceremony asked twice and the answers
    # could disagree. The columns stay so existing jobs still read back.
    job = RebuildJob.objects.create(
        host=host, image=image, profile=profile, requested_by=request.user,
        confirmed_ip=request.META.get("REMOTE_ADDR"),
        deadline=now() + timedelta(minutes=profile.deadline_minutes),
    )
    _answer, enroll = jobs.mint_tokens(job)
    jobs.stash_enroll_token(job, enroll)
    _stash_config_token(request, job, profile)
    hooks.emit("rebuild_requested", job=job, actor=request.user,
               ip=job.confirmed_ip)
    logger.info("rebuild %s requested for %s by %s", job.id, host.hostname,
                request.user)
    return Response(RebuildJobSerializer(job).data, status=201)


@extend_schema(responses={200: ReprovisionJobSerializer,
                          403: ReprovisionErrorSerializer,
                          404: ReprovisionErrorSerializer})
@api_view(["GET"])
@permission_classes([IsAuthenticated])
def job_detail(request, job_id):
    job = get_object_or_404(RebuildJob, pk=job_id)
    if not _may(request.user, job.host, "view"):
        return Response({"error": "Not found"}, status=404)
    return Response(RebuildJobSerializer(job).data)


@extend_schema(request=None, responses={200: ReprovisionJobSerializer,
                                        403: ReprovisionErrorSerializer,
                                        404: ReprovisionErrorSerializer,
                                        409: ReprovisionErrorSerializer})
@api_view(["POST"])
@permission_classes([IsAuthenticated])
def job_abort(request, job_id):
    job = get_object_or_404(RebuildJob, pk=job_id)
    if not _may(request.user, job.host, "view"):
        return Response({"error": "Not found"}, status=404)
    if not _may(request.user, job.host, "rebuild"):
        return Response({"error": "Not permitted"}, status=403)
    try:
        jobs.advance(job, RebuildJob.State.ABORTED,
                     reason=f"Aborted by {request.user}")
    except jobs.InvalidTransition:
        return Response(
            {"error": f"A job in state '{job.state}' can no longer be aborted"},
            status=409)
    return Response(RebuildJobSerializer(job).data)
