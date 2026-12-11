"""Read and write the settings an operator may change without a restart.

Admin-only, both ways. These fields hold scanner credentials and an SMTP
password; being able to read back which of them are configured is already more
than a viewer should have, and being able to change where alert mail goes is a
way to redirect a security signal. The one exception is the backup history,
which is narrower still: instance admins only, because one archive holds every
site's data and the install's secrets.
"""

from __future__ import annotations

from django.conf import settings as django_settings
from drf_spectacular.utils import extend_schema
from rest_framework.decorators import api_view, permission_classes
from rest_framework.permissions import IsAuthenticated
from rest_framework.response import Response

from apps.accounts.permissions import (
    IsAdmin,
    IsInstanceAdmin,
    SettingsPage,
    settings_access,
)
from vigil import hooks

from . import config, registry, upgrade
from .api_schema import (
    BackupRunSerializer,
    InstanceDetailErrorsSerializer,
    InstanceDetailSerializer,
    InstanceSettingsChangedSerializer,
    InstanceSettingsPostSerializer,
    InstanceSettingsSerializer,
    InstanceUpgradeFixResultSerializer,
    InstanceUpgradeFixSerializer,
    InstanceUpgradeReportSerializer,
    IntegrationTestResultSerializer,
    IntegrationTestSerializer,
)


def _field(key: registry.Key) -> dict:
    locked = config.env_locked(key.name)
    out = {
        "name": key.name,
        "kind": key.kind,
        "label": key.label,
        "help": key.help,
        "placeholder": key.placeholder,
        "choices": list(key.choices),
        "env_locked": locked,
        "source": config.source(key.name),
        "is_set": config.is_set(key.name),
    }
    if key.kind == registry.SECRET:
        # Never leaves the server, not even to an admin. "Is one stored" is
        # everything the form needs to render honestly.
        out["value"] = ""
    else:
        value = config.setting(key.name)
        out["value"] = "" if value is None else value
        out["default"] = getattr(django_settings, key.name, "")
    return out


#: The settings page each group is drawn on, for the site-admin split (S1
#: 04h). Session limits sit on the Account pane but are install-wide, so a
#: site admin gets them the way Retention & Limits reads: greyed.
GROUP_PAGE = {
    "greenbone": "scanners",
    "nessus": "scanners",
    "jackil": "jackil",
    "email": "email",
    "retention": "retention",
    "backups": "retention",
    "locale": "display",
    "sessions": "retention",
}


def _group_access(user, gid):
    return settings_access(user, GROUP_PAGE[gid])


#: The whole settings page: one entry per group the caller may see, each
#: holding every field in it. A secret's value is never part of the shape —
#: ``is_set`` says whether one is stored, and ``value`` stays empty. A refused
#: POST carries DRF's own detail body, which the permission classes build.
@extend_schema(methods=["GET"], responses={200: InstanceSettingsSerializer})
@extend_schema(
    methods=["POST"],
    request=InstanceSettingsPostSerializer,
    responses={200: InstanceSettingsChangedSerializer,
               403: InstanceDetailSerializer,
               400: InstanceDetailErrorsSerializer})
@api_view(["GET", "POST"])
@permission_classes([IsAdmin])
def instance_settings(request):
    """GET the settable surface; POST a partial dict of changes.

    POST body is ``{"values": {NAME: value, ...}, "clear": [NAME, ...]}``.
    A secret sent as an empty string is left untouched — that is what the form
    sends back when the admin did not retype it — so clearing one is an
    explicit entry in ``clear``.
    """
    if request.method == "GET":
        groups = []
        for gid, label, blurb in registry.GROUPS:
            access = _group_access(request.user, gid)
            if access == "hidden":
                continue  # a site admin is not told what a secret-holding page holds
            groups.append({
                "id": gid,
                "label": label,
                "help": blurb,
                "read_only": access == "greyed",
                "fields": [_field(k) for k in registry.KEYS if k.group == gid],
            })
        return Response({"groups": groups})

    values = request.data.get("values") or {}
    to_clear = request.data.get("clear") or []
    if not isinstance(values, dict) or not isinstance(to_clear, list):
        return Response({"detail": "values must be an object and clear a list."},
                        status=400)

    unknown = [n for n in list(values) + list(to_clear) if n not in registry.BY_NAME]
    if unknown:
        return Response({"detail": f"unknown settings: {', '.join(sorted(unknown))}"},
                        status=400)
    # S1 04h: only an instance admin changes install-wide settings.
    if any(_group_access(request.user, registry.BY_NAME[n].group) != "full"
           for n in list(values) + list(to_clear)):
        return Response({"detail": "Only an administrator of the whole install can change this."},
                        status=403)

    errors = {}
    for name, raw in values.items():
        if config.env_locked(name):
            continue
        ok, message = config.validate(name, raw)
        if not ok:
            errors[name] = message
    if errors:
        return Response({"detail": "Some values were rejected.", "errors": errors},
                        status=400)

    changed = []
    for name, raw in values.items():
        if config.env_locked(name):
            continue
        before = config.setting(name)
        config.write(name, raw, user=request.user)
        if config.setting(name) != before:
            changed.append(name)
    for name in to_clear:
        if config.env_locked(name):
            continue
        config.clear(name)
        changed.append(name)

    if changed:
        # Names only. The audit trail records that the SMTP password changed,
        # never what it changed to.
        hooks.emit("instance_settings_changed", names=sorted(set(changed)),
                   changed_by=request.user)

    ignored = sorted(n for n in list(values) + list(to_clear)
                     if config.env_locked(n))
    return Response({"changed": sorted(set(changed)), "env_locked": ignored})


@extend_schema(methods=["POST"], request=IntegrationTestSerializer,
               responses={200: IntegrationTestResultSerializer,
                          403: InstanceDetailSerializer})
@api_view(["POST"])
@permission_classes([IsAdmin, SettingsPage("email")])
def test_integration(request):
    """Prove the saved credentials actually work, before a scan needs them.

    Each probe is the cheapest call that exercises authentication: a GMP
    ``<authenticate>``, a Nessus API-key request, an SMTP ``open()``. None of
    them create scans or send alert mail.
    """
    target = (request.data.get("target") or "").strip()
    if target == "greenbone":
        return Response(_test_greenbone())
    if target == "nessus":
        return Response(_test_nessus())
    if target == "email":
        return Response(_test_email(request))
    if target == "jackil":
        return Response(_test_jackil())
    return Response({"detail": "target must be greenbone, nessus, jackil or email."},
                    status=400)


def _test_greenbone() -> dict:
    from apps.vulns.scanners.greenbone import _GmpClient, _parse_gmp_url

    url = config.setting("GREENBONE_URL")
    username = config.setting("GREENBONE_USERNAME")
    password = config.setting("GREENBONE_PASSWORD")
    if not all([url, username, password]):
        return {"ok": False, "detail": "URL, username and password are all required."}
    try:
        host, port = _parse_gmp_url(url)
    except ValueError as exc:
        return {"ok": False, "detail": f"Bad URL: {exc}"}
    try:
        client = _GmpClient(host, port, config.setting("GREENBONE_VERIFY_SSL"))
    except Exception as exc:
        return {"ok": False, "detail": f"Could not connect to {host}:{port} — {exc}"}
    try:
        client.authenticate(username, password)
    except Exception as exc:
        return {"ok": False, "detail": str(exc)}
    finally:
        client.close()
    return {"ok": True, "detail": f"Authenticated to GMP at {host}:{port}."}


def _test_nessus() -> dict:
    import requests

    url = (config.setting("NESSUS_URL") or "").rstrip("/")
    access = config.setting("NESSUS_ACCESS_KEY")
    secret = config.setting("NESSUS_SECRET_KEY")
    if not all([url, access, secret]):
        return {"ok": False, "detail": "URL and both API keys are required."}
    try:
        resp = requests.get(
            f"{url}/scans",
            headers={"X-ApiKeys": f"accessKey={access};secretKey={secret}"},
            verify=config.setting("NESSUS_VERIFY_SSL"), timeout=20,
        )
    except Exception as exc:
        return {"ok": False, "detail": f"Could not reach {url} — {exc}"}
    if resp.status_code == 401:
        return {"ok": False, "detail": "Nessus rejected the API keys."}
    if resp.status_code >= 400:
        return {"ok": False, "detail": f"Nessus answered {resp.status_code}."}
    return {"ok": True, "detail": "API keys accepted."}


def _test_jackil() -> dict:
    """A one-row ticket listing. Deliberately not a create — a connection test
    must not leave a ticket behind in someone's queue."""
    from apps.jackil import client

    try:
        client.ping()
    except client.JackilError as exc:
        return {"ok": False, "detail": str(exc)}
    detail = f"Connected to {config.setting('JACKIL_URL')}."
    if not config.setting("JACKIL_ENABLED"):
        detail += " Tickets are still off — tick “Open tickets for alerts”."
    return {"ok": True, "detail": detail}


def _test_email(request) -> dict:
    connection = config.mail_connection()
    if "smtp" not in type(connection).__module__:
        # Opening the console backend always "succeeds" and proves nothing.
        # Saying so beats a green tick that means mail is still being printed
        # to the log rather than sent.
        return {"ok": False, "detail": (
            "Mail is not going over SMTP. Set an SMTP host here, or clear "
            "EMAIL_BACKEND from the environment if it is pinned there."
        )}
    try:
        connection.open()
        connection.close()
    except Exception as exc:
        return {"ok": False, "detail": str(exc)}
    return {"ok": True, "detail": f"Connected to {config.setting('EMAIL_HOST')}."}


# The twenty most recent runs, newest first: the Settings page's summary card,
# not a pager. A run still going has no finish time, an error text is capped at
# 2000 characters, and offsite is "" whenever no off-site copy is configured —
# so every key is always present and only two of them can be null.
@extend_schema(methods=["GET"], responses={200: BackupRunSerializer(many=True)})
@api_view(["GET"])
@permission_classes([IsAuthenticated, IsInstanceAdmin])
def backup_runs(request):
    """The last 20 backup runs. Instance admins only: a backup holds every
    site's data and the install's secrets."""
    from .models import BackupRun

    rows = BackupRun.objects.all()[:20]
    return Response([{
        "id": r.id,
        "started_at": r.started_at.isoformat(),
        "finished_at": r.finished_at.isoformat() if r.finished_at else None,
        "state": r.state,
        "name": r.name,
        "size_bytes": r.size_bytes,
        "error": r.error[:2000],
        "offsite": r.offsite,
        "offsite_error": r.offsite_error[:2000],
    } for r in rows])


# ── 2027.1 migration wizard (mig.1b) ─────────────────────────────────────────
#
# Both gated the way the images page is: an administrator of the whole install,
# and a site admin who may read the page (greyed) but not apply a fix. The
# report is read-only, so it costs nothing; applying an automatic fix rewrites
# configuration the operator owns, so it needs a fresh second factor like every
# other destructive settings call.


@extend_schema(methods=["GET"], responses={200: InstanceUpgradeReportSerializer})
@api_view(["GET"])
@permission_classes([IsAdmin, SettingsPage("images")])
def upgrade_report(request):
    """The 2027.1 upgrade checks, for the wizard to render."""
    checks = upgrade.run_checks()
    statuses = [c.status for c in checks]
    return Response({
        "target": upgrade.TARGET_VERSION,
        "checks": [c.to_json() for c in checks],
        "blockers": statuses.count(upgrade.BLOCKER),
        "actions": statuses.count(upgrade.ACTION),
    })


@extend_schema(
    methods=["POST"],
    request=InstanceUpgradeFixSerializer,
    responses={200: InstanceUpgradeFixResultSerializer,
               400: InstanceDetailSerializer,
               401: InstanceUpgradeFixResultSerializer,
               403: InstanceDetailSerializer})
@api_view(["POST"])
@permission_classes([IsAdmin, SettingsPage("images")])
def upgrade_fix(request):
    """Apply one automatic fix by id. Destructive: needs a second factor."""
    from apps.accounts.totp import require_totp_confirmation

    # Validate the id before spending a one-time code on it.
    fix_id = (request.data.get("fix_id") or "").strip()
    if not fix_id:
        return Response({"detail": "fix_id is required."}, status=400)
    if fix_id not in upgrade.FIXES:
        return Response({"detail": f"Unknown fix_id '{fix_id}'."}, status=400)

    if error := require_totp_confirmation(request.user, request.data):
        return Response({"detail": error, "needs_totp": True}, status=401)

    try:
        detail = upgrade.apply_fix(fix_id, request.user)
    except KeyError:
        return Response({"detail": f"Unknown fix_id '{fix_id}'."}, status=400)
    return Response({"ok": True, "detail": detail})
