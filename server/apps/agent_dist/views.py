import hashlib
from vigil.signing import get_public_key_b64
from pathlib import Path

from django.conf import settings
from django.http import FileResponse, HttpResponse
from django.template.loader import render_to_string
from drf_spectacular.types import OpenApiTypes
from drf_spectacular.utils import extend_schema
from rest_framework.decorators import api_view, parser_classes, permission_classes
from rest_framework.parsers import MultiPartParser
from rest_framework.permissions import AllowAny, IsAuthenticated
from rest_framework.response import Response

from apps.accounts.permissions import IsAdmin, SettingsPage

from .api_schema import (
    AgentBinarySerializer,
    AgentErrorSerializer,
    AgentUploadResultSerializer,
    AgentUploadSerializer,
)
from .models import AgentBinary


def _dist_dir() -> Path:
    return Path(getattr(settings, "VIGIL_AGENT_DIST_DIR", settings.BASE_DIR / "agent_dist"))


def _bundled_path(platform: str) -> Path:
    """Path of the bundled artifact for *platform*.

    The Windows MSI and the macOS PKG are platforms of their own with one
    shape each, ``.msi`` and ``.pkg``: an MDM pushes exactly that file, and a
    bare binary next to it would be a second artifact with a second digest.
    The others have three, checked in this order:

    ``.zip``
        A PyInstaller ``--onedir`` build, zipped. Windows needs this: a
        ``--onefile`` executable cannot host a Windows service, because its
        bootloader extracts and re-executes, so the process the SCM is
        watching never calls StartServiceCtrlDispatcher and the start times
        out with error 1053. Preferred where present, since it is the only
        Windows artifact that can actually run as a service.
    exact name
        A ``--onefile`` build for Linux and macOS.
    ``.exe``
        A ``--onefile`` Windows build. Still served so existing deployments
        keep working, but it cannot be installed as a service.
    """
    d = _dist_dir()
    if platform == AgentBinary.Platform.WINDOWS_MSI:
        return d / f"vigil-agent-{platform}.msi"
    if platform == AgentBinary.Platform.DARWIN_PKG:
        return d / f"vigil-agent-{platform}.pkg"
    as_zip = d / f"vigil-agent-{platform}.zip"
    if as_zip.is_file():
        return as_zip
    exact = d / f"vigil-agent-{platform}"
    if exact.is_file():
        return exact
    with_exe = d / f"vigil-agent-{platform}.exe"
    if with_exe.is_file():
        return with_exe
    return exact


def _hash_file(open_file) -> str:
    digest = hashlib.sha256()
    for chunk in iter(lambda: open_file.read(65536), b""):
        digest.update(chunk)
    return digest.hexdigest()


def binary_sha256(platform: str) -> str:
    """SHA-256 of the agent binary ``download_agent`` would serve for *platform*.

    Hashes the filesystem bundle (Docker build artifact) when present, else the
    uploaded DB record. Returns "" when no binary exists for the platform.
    """
    bundled = _bundled_path(platform)
    if bundled.is_file():
        with open(bundled, "rb") as fh:
            return _hash_file(fh)
    try:
        record = AgentBinary.objects.get(platform=platform)
    except AgentBinary.DoesNotExist:
        return ""
    if record.sha256:
        return record.sha256.strip().lower()
    if record.binary:
        with record.binary.open("rb") as fh:
            return _hash_file(fh)
    return ""


def all_binary_sha256() -> dict[str, str]:
    """Map of platform -> SHA-256 for every platform that has a binary available.

    Used at deploy time to stamp verified digests into ``update_agent`` tasks
    so the agent can prove the binary it downloads is the one the server signed.
    """
    digests = {}
    for platform, _label in AgentBinary.Platform.choices:
        digest = binary_sha256(platform)
        if digest:
            digests[platform] = digest
    return digests


@extend_schema(methods=["GET"],
               responses={(200, "application/octet-stream"): OpenApiTypes.BINARY,
                          (404, "application/json"): AgentErrorSerializer})
@api_view(["GET"])
@permission_classes([AllowAny])
def download_agent(request, platform):
    """Serve the agent binary for the requested platform.

    Checks the filesystem bundle first (Docker build artifact), then falls
    back to a manually-uploaded DB record. Public — agents download before
    they have auth tokens.
    """
    bundled = _bundled_path(platform)
    if bundled.is_file():
        response = FileResponse(
            open(bundled, "rb"),
            content_type="application/octet-stream",
        )
        # bundled.name keeps the .exe suffix for Windows downloads
        response["Content-Disposition"] = f'attachment; filename="{bundled.name}"'
        response["X-Vigil-Version"] = getattr(settings, "VIGIL_AGENT_VERSION", "")
        # The installer verifies this before it makes the file executable
        # and refuses without it. Only the manually-uploaded DB record used to
        # carry a digest, so the path every default install actually takes —
        # the bundled build artifact — was the one that shipped unverifiable.
        # binary_sha256 is the same function that stamps digests into
        # update_agent tasks, so the installer and the self-updater check the
        # same number by construction rather than by coincidence.
        response["X-Vigil-SHA256"] = binary_sha256(platform)
        return response

    # Fall back to DB record (manually uploaded override)
    try:
        record = AgentBinary.objects.get(platform=platform)
    except AgentBinary.DoesNotExist:
        return Response({"error": f"No agent binary for platform '{platform}'"}, status=404)

    response = FileResponse(
        record.binary.open("rb"),
        content_type="application/octet-stream",
    )
    filename = f"vigil-agent-{platform}"
    if platform == AgentBinary.Platform.WINDOWS_MSI:
        filename += ".msi"
    elif platform == AgentBinary.Platform.DARWIN_PKG:
        filename += ".pkg"
    response["Content-Disposition"] = f'attachment; filename="{filename}"'
    if record.version:
        response["X-Vigil-Version"] = record.version
    if record.sha256:
        response["X-Vigil-SHA256"] = record.sha256
    return response


def _base_url(request) -> str:
    """The address an installer fetched through should tell the agent to use.

    Through a relay the request reaches Vigil over the link with the link's own
    Host header, so the request's host names the dashboard's inside, not the
    relay the machine can actually see. That relay's url is the right answer:
    it is where this script was downloaded from.
    """
    relay_id = getattr(request, "vigil_relay_id", None)
    if relay_id is not None:
        from apps.relays.models import Relay

        url = Relay.objects.filter(pk=relay_id).values_list("url", flat=True).first()
        if url:
            return url.rstrip("/")
    return f"{request.scheme}://{request.get_host()}"


def uninstall_script(request):
    """Return the bash uninstaller for Linux and macOS."""
    base_url = _base_url(request)
    content = render_to_string("agent_uninstall.sh", {"base_url": base_url})
    return HttpResponse(content, content_type="text/x-shellscript")


def uninstall_ps1(request):
    """Return the PowerShell uninstaller for Windows."""
    base_url = _base_url(request)
    content = render_to_string("agent_uninstall.ps1", {"base_url": base_url})
    return HttpResponse(content, content_type="text/plain")


def install_script(request):
    """Return the bash installer for Linux and macOS."""
    base_url = _base_url(request)
    content = render_to_string("agent_install.sh", {"base_url": base_url, "public_key": get_public_key_b64()})
    return HttpResponse(content, content_type="text/plain; charset=utf-8")


def install_ps1(request):
    """Return the PowerShell installer for Windows."""
    base_url = _base_url(request)
    content = render_to_string("agent_install.ps1", {"base_url": base_url, "public_key": get_public_key_b64()})
    return HttpResponse(content, content_type="text/plain; charset=utf-8")


@extend_schema(
    methods=["POST"], request=AgentUploadSerializer,
    # 200 as served: this view replaces one row per platform rather than
    # creating a resource, and DRF answers with the default status. Documenting
    # a 201 would promise a status the endpoint never returns.
    responses={200: AgentUploadResultSerializer,
               (400, "application/json"): AgentErrorSerializer,
               (401, "application/json"): AgentErrorSerializer})
@api_view(["POST"])
@permission_classes([IsAdmin, SettingsPage("distribution")])
@parser_classes([MultiPartParser])
def upload_agent(request, platform):
    """Upload a new agent binary for the given platform (manual override).

    Admin-only: whoever can replace the served binary controls code that
    runs as root on every enrolled host.
    """
    from apps.accounts.totp import require_totp_confirmation

    valid_platforms = dict(AgentBinary.Platform.choices)
    if platform not in valid_platforms:
        return Response({"error": f"Unknown platform '{platform}'"}, status=400)

    # 2FA, like host approval and task deploy. This action has a strictly
    # larger blast radius than either: the uploaded file becomes the binary
    # every enrolled host downloads and runs as root. A borrowed admin
    # session must not be enough to backdoor a fleet.
    error = require_totp_confirmation(request.user, request.data)
    if error:
        return Response({"error": error}, status=401)

    file_obj = request.FILES.get("binary")
    if not file_obj:
        return Response({"error": "No binary file in request"}, status=400)

    version = (request.data.get("version") or "").strip()

    sha256 = hashlib.sha256()
    for chunk in file_obj.chunks():
        sha256.update(chunk)
    file_obj.seek(0)
    digest = sha256.hexdigest()

    record, _ = AgentBinary.objects.get_or_create(platform=platform)
    if record.binary:
        try:
            record.binary.delete(save=False)
        except Exception:
            pass
    record.version = version
    record.sha256 = digest
    record.binary = file_obj
    record.save()

    return Response({"platform": platform, "version": version, "sha256": digest})


# One binary per served platform. sha256 is empty for a bundled artifact
# because the installer reads its digest off the download response's
# X-Vigil-SHA256 header instead, and an unreadable artifact gets no digest at
# all so the install is refused rather than trusted on a guess.
@extend_schema(methods=["GET"], responses={200: AgentBinarySerializer(many=True)})
@api_view(["GET"])
@permission_classes([IsAuthenticated])
def agent_info(request):
    """Return metadata for all available agent binaries.

    Prefers the bundled filesystem binary; falls back to DB records.
    """
    bundled_version = getattr(settings, "VIGIL_AGENT_VERSION", "")
    platforms = [c[0] for c in AgentBinary.Platform.choices]
    platform_labels = dict(AgentBinary.Platform.choices)
    results = []

    for platform in platforms:
        bundled = _bundled_path(platform)
        if bundled.is_file():
            results.append({
                "platform": platform,
                "platform_label": platform_labels[platform],
                "version": bundled_version,
                "sha256": "",
                "source": "bundled",
            })
        else:
            try:
                r = AgentBinary.objects.get(platform=platform)
                results.append({
                    "platform": r.platform,
                    "platform_label": r.get_platform_display(),
                    "version": r.version,
                    "sha256": r.sha256,
                    "source": "uploaded",
                })
            except AgentBinary.DoesNotExist:
                pass

    return Response(results)
