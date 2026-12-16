"""The admin API: profile CRUD, the action picker, and minting config tokens."""
import hashlib
import secrets
from datetime import timedelta

from django.conf import settings
from django.shortcuts import get_object_or_404
from django.utils.timezone import now
from drf_spectacular.utils import extend_schema
from rest_framework.decorators import api_view, permission_classes
from rest_framework.permissions import IsAuthenticated
from rest_framework.response import Response

from apps.accounts.permissions import IsAdmin
from apps.tasks.refusals import AGENT_ACTIONS
from apps.tasks.registry import ACTION_REGISTRY
from vigil import scoping

from . import render
from .api_schema import (
    AgentActionSerializer,
    AgentEnrollConfigCreatedSerializer,
    AgentEnrollConfigSerializer,
    AgentEnrollmentKeyCreatedSerializer,
    AgentEnrollmentKeySerializer,
    AgentEnrollmentKeyWriteSerializer,
    AgentProfileDetailSerializer,
    AgentProfileErrorSerializer,
    AgentProfileErrorsSerializer,
    AgentProfileSerializer,
    AgentProfileWriteSerializer,
)
from .models import AgentProfile, EnrollConfig, EnrollmentKey
from .render import NEVER_ALLOWLISTABLE

CONFIG_TOKEN_TTL = timedelta(hours=24)


def _audit(request, action: str, target: str) -> None:
    """Audit a mutation. Core must not hard-depend on apps_business."""
    try:
        from apps_business.audits.models import record
    except ImportError:
        return
    record(action, user=request.user, target=target)


def _fields(profile: AgentProfile) -> dict:
    return {
        "mode": profile.mode,
        "allowlist": list(profile.allowlist or []),
        "primary_relay": str(profile.primary_relay_id) if profile.primary_relay_id else None,
        "fallback_relays": list(profile.fallback_relays or []),
        "include_dashboard_fallback": profile.include_dashboard_fallback,
        "allow_remote_shell": profile.allow_remote_shell,
        "allow_remote_desktop": profile.allow_remote_desktop,
        "remote_shell_user": profile.remote_shell_user,
        "remote_desktop_port": profile.remote_desktop_port,
        "allow_reprovision": profile.allow_reprovision,
        "tags": list(profile.tags or []),
        "process_watch": list(profile.process_watch or []),
        "checkin_interval": profile.checkin_interval,
        "docker_check_interval": profile.docker_check_interval,
        "software_interval": profile.software_interval,
    }


def _row(profile: AgentProfile) -> dict:
    return {
        "id": str(profile.id),
        "name": profile.name,
        "description": profile.description,
        "builtin": profile.builtin,
        "site_id": str(profile.site_id) if profile.site_id else None,
        **_fields(profile),
        "install_profiles": [p.name for p in profile.install_profiles.all()],
        "created_at": profile.created_at.isoformat() if profile.created_at else None,
        "updated_at": profile.updated_at.isoformat() if profile.updated_at else None,
    }


def dashboard_url(request) -> str:
    """The address agents should dial to reach this dashboard."""
    public = (getattr(settings, "VIGIL_PUBLIC_URL", "") or "").strip().rstrip("/")
    return public or f"{request.scheme}://{request.get_host()}"


def _apply(profile: AgentProfile | None, data: dict) -> tuple[dict, dict]:
    """Profile fields overlaid with the request's, then validated."""
    base = _fields(profile) if profile else {}
    if profile:
        base["name"] = profile.name
        base["description"] = profile.description
    for key in list(data or {}):
        if key in render.FIELDS:
            base[key] = data[key]
    clean, errors = render.validate(base)
    if "name" not in errors:
        # Unique in the database across every site; a site admin cannot see
        # another site's names, so the clash is a 400 here, not a 500 there.
        clash = AgentProfile.objects.unscoped(
            reason="agent profile names are unique across the install"
        ).filter(name=clean["name"])
        if profile is not None:
            clash = clash.exclude(pk=profile.pk)
        if clash.exists():
            errors["name"] = "is already used by another profile"
    return clean, errors


@extend_schema(methods=["GET"], responses=AgentProfileSerializer(many=True))
@extend_schema(methods=["POST"], request=AgentProfileWriteSerializer,
               responses={201: AgentProfileSerializer,
                          400: AgentProfileErrorsSerializer,
                          403: AgentProfileDetailSerializer})
@api_view(["GET", "POST"])
@permission_classes([IsAuthenticated, IsAdmin])
def profile_index(request):
    if request.method == "GET":
        qs = AgentProfile.objects.prefetch_related("install_profiles")
        return Response([_row(p) for p in qs])

    site_id, denied = scoping.site_for_write(request.user, request.data.get("site_id"))
    if denied:
        return denied
    clean, errors = _apply(None, request.data)
    if errors:
        return Response({"errors": errors}, status=400)
    profile = AgentProfile(
        site_id=site_id,
        name=clean["name"], description=clean["description"],
        mode=clean["mode"], builtin=False,
        primary_relay_id=clean["primary_relay"],
        allowlist=clean["allowlist"],
        fallback_relays=clean["fallback_relays"],
        include_dashboard_fallback=clean["include_dashboard_fallback"],
        allow_remote_shell=clean["allow_remote_shell"],
        allow_remote_desktop=clean["allow_remote_desktop"],
        remote_shell_user=clean["remote_shell_user"],
        remote_desktop_port=clean["remote_desktop_port"],
        allow_reprovision=clean["allow_reprovision"],
        tags=clean["tags"], process_watch=clean["process_watch"],
        checkin_interval=clean["checkin_interval"],
        docker_check_interval=clean["docker_check_interval"],
        software_interval=clean["software_interval"])
    profile.save()
    _audit(request, "agentprofile.created", profile.name)
    return Response(_row(profile), status=201)


@extend_schema(methods=["GET"],
               responses={200: AgentProfileSerializer,
                          403: AgentProfileDetailSerializer})
@extend_schema(methods=["PATCH"], request=AgentProfileWriteSerializer,
               responses={200: AgentProfileSerializer, 400: AgentProfileErrorsSerializer})
@extend_schema(methods=["DELETE"], request=None,
               responses={(204, "application/json"): None,
                          400: AgentProfileErrorSerializer})
@api_view(["GET", "PATCH", "DELETE"])
@permission_classes([IsAuthenticated, IsAdmin])
def profile_detail(request, profile_id):
    profile = get_object_or_404(AgentProfile, pk=profile_id)

    if request.method == "GET":
        return Response(_row(profile))

    if denied := scoping.write_denied(request.user, profile):
        return denied
    if "site_id" in request.data:
        new_site, denied = scoping.site_for_write(request.user, request.data["site_id"])
        if denied:
            return denied
        profile.site_id = new_site

    if request.method == "DELETE":
        # Builtin profiles are the wizard's starting points. Edit them freely;
        # deleting one leaves a wizard with nothing to copy from.
        if profile.builtin:
            return Response({"error": "Built-in profiles cannot be deleted"},
                            status=400)
        name = profile.name
        profile.delete()
        _audit(request, "agentprofile.deleted", name)
        return Response(status=204)

    clean, errors = _apply(profile, request.data)
    if errors:
        return Response({"errors": errors}, status=400)
    profile.name = clean["name"]
    profile.description = clean["description"]
    profile.mode = clean["mode"]
    profile.allowlist = clean["allowlist"]
    profile.primary_relay_id = clean["primary_relay"]
    profile.fallback_relays = clean["fallback_relays"]
    profile.include_dashboard_fallback = clean["include_dashboard_fallback"]
    profile.allow_remote_shell = clean["allow_remote_shell"]
    profile.allow_remote_desktop = clean["allow_remote_desktop"]
    profile.remote_shell_user = clean["remote_shell_user"]
    profile.remote_desktop_port = clean["remote_desktop_port"]
    profile.allow_reprovision = clean["allow_reprovision"]
    profile.tags = clean["tags"]
    profile.process_watch = clean["process_watch"]
    profile.checkin_interval = clean["checkin_interval"]
    profile.docker_check_interval = clean["docker_check_interval"]
    profile.software_interval = clean["software_interval"]
    profile.save()
    _audit(request, "agentprofile.updated", profile.name)
    return Response(_row(profile))


@extend_schema(responses=AgentActionSerializer(many=True))
@api_view(["GET"])
@permission_classes([IsAuthenticated, IsAdmin])
def actions_list(request):
    """Every action the agent knows, grouped like the wiki.

    The wizard's allowlist picker reads this rather than hardcoding a list that
    drifts from the registry the moment an action is added.
    """
    from apps.tasks.management.commands.render_wiki_actions import GROUPS

    group_of: dict[str, str] = {}
    for key, _title, names in GROUPS:
        for name in names:
            group_of[name] = key

    out = []
    for name in sorted(AGENT_ACTIONS):
        entry = ACTION_REGISTRY.get(name, {})
        out.append({
            "name": name,
            "label": entry.get("label", name),
            "group": group_of.get(name, "Other"),
            "risk": entry.get("risk", "standard"),
            "allowlistable": name not in NEVER_ALLOWLISTABLE,
        })
    return Response(out)


@extend_schema(request=AgentEnrollConfigSerializer,
               responses={201: AgentEnrollConfigCreatedSerializer,
                          400: AgentProfileErrorsSerializer})
@api_view(["POST"])
@permission_classes([IsAuthenticated, IsAdmin])
def enroll_config(request):
    """Mint a one-time config token for a profile plus one-off overrides."""
    profile = None
    if request.data.get("profile"):
        if render._as_uuid(request.data["profile"]) is None:
            return Response({"errors": {"profile": "must be a profile id"}},
                            status=400)
        profile = get_object_or_404(AgentProfile, pk=request.data["profile"])

    overrides = request.data.get("overrides") or {}
    if not isinstance(overrides, dict):
        return Response({"errors": {"overrides": "must be an object"}},
                        status=400)

    # A one-off config has no profile to borrow a name from, and the name is
    # never written to agent.yml: give validate() one so it can't fail on it.
    if profile is None and not overrides.get("name"):
        overrides = {**overrides, "name": "custom"}
    clean, errors = _apply(profile, overrides)
    if errors:
        return Response({"errors": errors}, status=400)

    settings_out = render.agent_settings(clean, dashboard_url(request))
    token = secrets.token_urlsafe(32)
    config = EnrollConfig.objects.create(
        token_hash=hashlib.sha256(token.encode("utf-8")).hexdigest(),
        profile=profile,
        settings=settings_out,
        created_by=request.user if request.user.is_authenticated else None,
        expires_at=now() + CONFIG_TOKEN_TTL)

    _audit(request, "agentprofile.enroll_config_created",
           profile.name if profile else clean["name"] or "defaults")
    # The raw token exists in this response and nowhere else.
    return Response({
        "id": str(config.id),
        "token": token,
        "expires_at": config.expires_at.isoformat(),
        "server_url": settings_out["server_url"],
        "settings": settings_out,
        "notes": clean.get("_notes", []),
    }, status=201)


def _key_out(key: EnrollmentKey) -> dict:
    return {
        "id": str(key.id),
        "name": key.name,
        "site_id": str(key.site_id) if key.site_id else None,
        "auto_approve": key.auto_approve,
        "max_uses": key.max_uses,
        "uses": key.uses,
        "expires_at": key.expires_at.isoformat() if key.expires_at else None,
        "revoked_at": key.revoked_at.isoformat() if key.revoked_at else None,
        "created_at": key.created_at.isoformat() if key.created_at else None,
    }


def _write_errors(serializer) -> dict:
    return {field: (details[0] if isinstance(details, list) and details else str(details))
            for field, details in serializer.errors.items()}


@extend_schema(methods=["GET"], responses=AgentEnrollmentKeySerializer(many=True))
@extend_schema(methods=["POST"], request=AgentEnrollmentKeyWriteSerializer,
               responses={201: AgentEnrollmentKeyCreatedSerializer,
                          400: AgentProfileErrorsSerializer,
                          401: AgentProfileErrorSerializer,
                          403: AgentProfileDetailSerializer})
@api_view(["GET", "POST"])
@permission_classes([IsAuthenticated, IsAdmin])
def enrollment_keys(request):
    """List the reusable enrollment keys, or mint a new one (issue #99)."""
    if request.method == "GET":
        return Response([_key_out(key) for key in EnrollmentKey.objects.all()])

    serializer = AgentEnrollmentKeyWriteSerializer(data=request.data)
    if not serializer.is_valid():
        return Response({"errors": _write_errors(serializer)}, status=400)
    data = serializer.validated_data
    name = (data.get("name") or "").strip()
    if not name:
        return Response({"errors": {"name": "must not be blank"}}, status=400)

    # A key belongs to one site, or to the whole install when an install-wide
    # admin makes it. site_id only ever lands with the sites feature.
    from vigil.licensing import has_feature
    site_id, denied = scoping.site_for_write(
        request.user, data.get("site_id") if has_feature("sites") else None)
    if denied:
        return denied

    auto_approve = bool(data.get("auto_approve", False))
    if auto_approve:
        # Approving one host takes a code; this key approves every host that
        # presents it, so making one takes the same code.
        from apps.accounts.totp import require_totp_confirmation
        error = require_totp_confirmation(request.user, {"totp": data.get("totp")})
        if error:
            return Response({"error": error}, status=401)

    token = secrets.token_urlsafe(32)
    key = EnrollmentKey.objects.create(
        name=name,
        token_hash=hashlib.sha256(token.encode("utf-8")).hexdigest(),
        site_id=site_id,
        auto_approve=auto_approve,
        max_uses=data.get("max_uses"),
        expires_at=data.get("expires_at"),
        created_by=request.user if request.user.is_authenticated else None)
    _audit(request, "enrollment_key.created", key.name)
    # The raw key exists in this response and nowhere else.
    out = _key_out(key)
    out["token"] = token
    return Response(out, status=201)


@extend_schema(methods=["POST"], request=None, responses={200: AgentEnrollmentKeySerializer,
                                            403: AgentProfileDetailSerializer})
@api_view(["POST"])
@permission_classes([IsAuthenticated, IsAdmin])
def enrollment_key_revoke(request, key_id):
    """End a key: registration stops claiming it, hosts it made keep."""
    key = get_object_or_404(EnrollmentKey, pk=key_id)
    if denied := scoping.write_denied(request.user, key):
        return denied
    if key.revoked_at is None:
        key.revoked_at = now()
        key.save(update_fields=["revoked_at"])
        _audit(request, "enrollment_key.revoked", key.name)
    return Response(_key_out(key))
