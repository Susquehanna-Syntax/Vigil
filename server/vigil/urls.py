from django.conf import settings
from django.conf import settings as django_settings
from django.conf.urls.static import static
from django.contrib import admin
from django.contrib.auth.decorators import login_required
from django.db.models import Exists, F, OuterRef
from django.shortcuts import render
from django.urls import include, path
from django.views.i18n import JavaScriptCatalog
from drf_spectacular.utils import extend_schema
from drf_spectacular.views import SpectacularAPIView, SpectacularRedocView
from rest_framework.decorators import api_view, permission_classes
from rest_framework.permissions import AllowAny, IsAuthenticated
from rest_framework.response import Response

from apps.accounts import login_mfa
from apps.accounts.views import login_view, logout_view, setup_view
from apps.instance import first_run
from apps.instance.urls import first_run_urlpatterns as _instance_first_run_urls
from apps.alerts.models import Alert
from apps.hosts import search as hosts_search
from apps.hosts import views as hosts_views
from apps.hosts.enrollment import replacement_candidate
from apps.hosts.logtail import agent_log_lines
from apps.compliance.page_views import compliance_page
from apps.filetransfer.views import (
    files_overview,
    agent_file_ticket,
    agent_file_upload,
    download_upload,
    pull_file,
    push_files,
    stage_file,
)
from apps.hosts.models import Host, HostPin
from apps.hosts.views import checkin, register
from apps.instance.config import setting
from apps.playbooks.urls import legacy_urlpatterns as _legacy_playbook_urls
from apps.remote.rustdesk import agent_rustdesk_state
from apps.remote.views import agent_wake
from apps.reprovision.installer_views import enroll as reprovision_enroll
from apps.logs.views import agent_logs
from apps.stacks.backup_views import (
    agent_volume_backup_finish,
    agent_volume_backup_parts,
    agent_volume_restore_finish,
    agent_volume_restore_source,
)
from apps.stacks.git_views import agent_stack_source
from apps.stacks.registries import agent_registry_auth
from apps.stacks.views import agent_stack_adopt, agent_stack_env
from apps.stacks.views_edge import agent_edge_dns
from apps.statuspage.views import public_status as status_public_view
from apps.statuspage.views import public_status_data as status_public_data_view
from vigil import api_schema, health_view, metrics_endpoint, scoping, views_scope
from vigil.signing import get_public_key_b64
from vigil.ui_kit import ui_kit


@extend_schema(responses=api_schema.VigilHealthSerializer)
@api_view(["GET"])
@permission_classes([AllowAny])
def health_check(request):
    return Response({"status": "ok"})


@extend_schema(responses=api_schema.VigilAboutSerializer)
@api_view(["GET"])
@permission_classes([IsAuthenticated])
def about(request):
    """Server build + scanner status, surfaced by the About page.

    Session-gated: exact server/Python versions, the database vendor,
    and which scanners are configured are exactly what an attacker
    fingerprints a deployment with. Operators pasting build info into a
    support thread can log in first — the About page already lives
    behind the dashboard.
    """
    import sys

    from apps.vulns.scanners import SCANNER_REGISTRY

    db_vendor = (
        django_settings.DATABASES.get("default", {}).get("ENGINE", "").rsplit(".", 1)[-1]
    )

    scanners = []
    for name, cls in SCANNER_REGISTRY.items():
        try:
            configured = cls().configured()
        except Exception:
            configured = False
        scanners.append({"name": name, "configured": configured})

    from vigil import licensing
    from vigil.editions import active_edition, enabled_features

    # Who this copy is licensed to, on a page every user can open: a license
    # copied to someone else's install names the buyer, not them.
    state = licensing.current_state()
    licensed = state.claims if state.business_active else None

    return Response({
        "licensed_to": licensed.org if licensed else None,
        "license_id": licensed.lid if licensed else None,
        "vigil_version": getattr(django_settings, "VIGIL_VERSION", "unknown"),
        "expected_agent_version": getattr(django_settings, "VIGIL_AGENT_VERSION", ""),
        "python_version": "%d.%d.%d" % sys.version_info[:3],
        "database": db_vendor,
        "timezone": setting("VIGIL_TIMEZONE"),
        "scanners": scanners,
        "edition": active_edition(),
        "features": sorted(enabled_features()),
    })


@login_required(login_url="/login/")
def dashboard(request, open_pane=""):
    # The dashboard page itself is the widget grid; these feed the pages that
    # still render host lists server-side (the Monitor host dropdown and the
    # Settings "All Agents" table) plus the header sub-line counts.
    # ``open_pane`` exists so a real URL can name a Settings pane
    # (/settings/upgrade/, mig.3): the SPA itself routes nothing.
    hosts = (
        scoping.filter_by_site(Host.objects.exclude(status=Host.Status.REJECTED), request.user)
        .select_related("inventory")
        .order_by("hostname")
    )
    pending_hosts = list(hosts.filter(status=Host.Status.PENDING))
    for _h in pending_hosts:
        _h.replaces = replacement_candidate(_h)

    from apps.accounts.permissions import OWNER, Role, can, role_of
    from apps.relays.models import enroll_relay
    from apps.wizards.views import can_manage_wizards
    from vigil.editions import active_edition, business_routes, enabled_features

    first_run_context = first_run.card_context(request)
    # The Monitor empty state (GitHub #81) lists up to 8 of these same hosts —
    # never a wider scope — pinned for this user first, then most recently
    # seen. "Recently seen" is last_checkin desc: the newest contact Vigil
    # holds for the host, and a null-safe default for hosts that never called
    # home. A host still waiting for approval has no metrics to open.
    monitorable = hosts.exclude(status=Host.Status.PENDING)
    monitor_hosts = [
        {"id": h.id, "hostname": h.hostname, "status": h.status, "mode": h.mode,
         "mode_label": h.get_mode_display(),
         # Same OS display as the dropdown: the inventory name when the agent
         # reported one. getattr, because the reverse one-to-one raises.
         "os": (inv.os_name if (inv := getattr(h, "inventory", None)) else "") or h.os,
         "ip": h.ip_address or ""}
        for h in monitorable
        .annotate(monitor_pinned=Exists(
            HostPin.objects.filter(user=request.user, host_id=OuterRef("pk"))))
        .order_by("-monitor_pinned", F("last_checkin").desc(nulls_last=True))[:8]
    ]
    enroll_via = enroll_relay()

    return render(request, "dashboard.html", {
        "agent_public_key": get_public_key_b64(),
        "hosts": list(hosts),
        "host_count": hosts.count(),
        "monitor_hosts": monitor_hosts,
        "monitor_host_count": monitorable.count(),
        "online_count": hosts.filter(status=Host.Status.ONLINE).count(),
        "pending_count": len(pending_hosts),
        "alert_count": scoping.filter_by_site(
            Alert.objects.filter(state=Alert.State.FIRING), request.user, path="host__"
        ).count(),
        "pending_hosts": pending_hosts,
        "first_run": first_run_context,
        "vigil_timezone": setting("VIGIL_TIMEZONE"),
        "vigil_time_format": setting("VIGIL_TIME_FORMAT"),
        "vigil_username": request.user.username,
        "vigil_enroll_relay_url": enroll_via.url if enroll_via else "",
        "vigil_enroll_url": enroll_via.url if enroll_via else django_settings.VIGIL_PUBLIC_URL,
        # Issue #79: the same list the license endpoint reports, so scripts gate
        # their Business-only calls (branding, sites, api-keys) at render time
        # instead of discovering a 404 on every page load.
        "vigil_edition": active_edition(),
        "vigil_features": sorted(enabled_features()),
        # Which Business route groups this install mounts. A lapsed licence
        # drops features but keeps the routes, and their reads stay open
        # (branding still applies, sites still list, old keys stay revocable),
        # so reads gate on the route and only writes on the feature.
        "vigil_business_routes": business_routes(),
        "open_pane": open_pane,
        # The Logs page's Rules tab and its sidebar entry show only to whoever
        # may change what ships; the rules API refuses everyone else anyway.
        "logs_can_tail": can(request.user, None, "logs", "tail"),
        "logs_can_manage": can(request.user, None, "logs", "manage"),
        "logs_can_set_retention": scoping.is_instance_admin(request.user),
        # The Wizards page shows its list to whoever may view wizards, and its
        # builder only to whoever may change them; the API refuses the rest.
        "wizards_can_view": can(request.user, None, "wizards", "view"),
        "wizards_can_manage": can_manage_wizards(request.user),
        "is_admin": role_of(request.user) in (Role.ADMIN, OWNER),
        "remote_control": bool(setting("RUSTDESK_ENABLED")) and can(request.user, None, "hosts", "shell"),
        "is_instance_admin": scoping.is_instance_admin(request.user),
        # What the Compliance page offers; its API refuses the rest.
        "compliance_can_scan": can(request.user, None, "tasks", "run"),
        "compliance_can_except": can(request.user, None, "policies", "edit"),
        "wizards_can_run": can(request.user, None, "wizards", "run"),
    })


@login_required(login_url="/login/")
def upgrade_wizard(request):
    """``/settings/upgrade/`` — the dashboard opened onto the wizard pane.

    The report reads a site's config, but the wizard applies fixes and runs
    upgrade waves across the install, so this entry point is admin-only: a
    viewer gets the 403 rather than a page of greyed-out buttons. The panes'
    own settings-access grey-out still covers the dashboard's Settings tab.
    """
    from django.core.exceptions import PermissionDenied

    from apps.accounts.permissions import OWNER, Role, role_of

    if role_of(request.user) not in (Role.ADMIN, OWNER):
        raise PermissionDenied("The upgrade wizard is for install administrators.")
    return dashboard(request, open_pane="upgrade")


def _admin_login(request, extra_context=None):
    """The admin's own login form signs in with a password alone. Send it to
    Vigil's sign-in instead, so staff take the second factor like everyone."""
    from django.shortcuts import redirect
    from django.utils.http import urlencode

    target = request.GET.get("next") or "/admin/"
    return redirect("/login/?" + urlencode({"next": target}))


admin.site.login = _admin_login

urlpatterns = [
    path("", dashboard, name="dashboard"),
    # The one Settings pane with a URL of its own (mig.3): the banner and the
    # docs both point admins straight at the wizard.
    path("settings/upgrade/", upgrade_wizard, name="settings-upgrade"),
    # Translations for strings scripts build (t() / tn() in vigil-utils.js).
    # Only English ships, so the catalog is empty until a locale is added.
    path("jsi18n/", JavaScriptCatalog.as_view(), name="javascript-catalog"),
    path("ui-kit/", ui_kit, name="ui-kit"),
    path("setup/", setup_view, name="setup"),
    path("login/", login_view, name="login"),
    path("login/verify/", login_mfa.verify_view, name="login-verify"),
    path("login/verify/key/options/", login_mfa.key_options_view, name="login-verify-key-options"),
    path("login/verify/key/", login_mfa.key_view, name="login-verify-key"),
    path("login/passkey/options/", login_mfa.passkey_options_view, name="login-passkey-options"),
    path("login/passkey/", login_mfa.passkey_view, name="login-passkey"),
    path("logout/", logout_view, name="logout"),
    path("admin/", admin.site.urls),
    path("api/schema/", SpectacularAPIView.as_view(), name="api-schema"),
    path("api/docs/", SpectacularRedocView.as_view(url_name="api-schema"), name="api-docs"),
    path("api/v1/health/", health_check),
    path("metrics", metrics_endpoint.metrics),
    path("api/v1/about/", about, name="about-api"),
    path("api/v1/instance-health/", health_view.instance_health, name="instance-health"),
    path("api/v1/register", register, name="register"),
    path("api/v1/checkin", checkin, name="checkin"),
    path("api/v1/agent/log-tail/<uuid:session_id>/", agent_log_lines, name="agent-log-tail"),
    path("api/v1/agent/stack-env/<uuid:ticket_id>/", agent_stack_env, name="agent-stack-env"),
    path("api/v1/agent/volume-backups/<uuid:backup_id>/parts/", agent_volume_backup_parts,
         name="agent-volume-backup-parts"),
    path("api/v1/agent/volume-backups/<uuid:backup_id>/finish/", agent_volume_backup_finish,
         name="agent-volume-backup-finish"),
    path("api/v1/agent/volume-restores/<uuid:restore_id>/source/", agent_volume_restore_source,
         name="agent-volume-restore-source"),
    path("api/v1/agent/volume-restores/<uuid:restore_id>/finish/", agent_volume_restore_finish,
         name="agent-volume-restore-finish"),
    path("api/v1/agent/edge-dns/<uuid:ticket_id>/", agent_edge_dns, name="agent-edge-dns"),
    path("api/v1/agent/stack-source/<uuid:ticket_id>/", agent_stack_source, name="agent-stack-source"),
    path("api/v1/agent/stack-adopt/<uuid:ticket_id>/", agent_stack_adopt, name="agent-stack-adopt"),
    path("api/v1/agent/registry-auth/", agent_registry_auth, name="agent-registry-auth"),
    path("api/v1/agent/file-ticket/<uuid:ticket_id>/", agent_file_ticket, name="agent-file-ticket"),
    path("api/v1/agent/logs/", agent_logs, name="agent-logs"),
    path("api/v1/agent/file-upload/<uuid:ticket_id>/", agent_file_upload, name="agent-file-upload"),
    path("api/v1/agent/wake", agent_wake, name="agent-wake"),
    path("api/v1/agent/rustdesk/sessions/<uuid:session_id>/state/",
         agent_rustdesk_state, name="agent-rustdesk-state"),
    path("api/v1/hosts/", include("apps.hosts.urls")),
    path("api/v1/metrics/", include("apps.metrics.urls")),
    path("api/v1/alerts/", include("apps.alerts.urls")),
    path("api/v1/tasks/", include("apps.tasks.urls")),
    path("api/v1/", include("apps.tasks.rollout_urls")),
    path("api/v1/tags/", hosts_views.tag_collection, name="tag-collection"),
    path("api/v1/tags/<int:tag_id>/", hosts_views.tag_detail, name="tag-detail"),
    path("api/v1/vulns/", include("apps.vulns.urls")),
    path("api/v1/accounts/", include("apps.accounts.urls")),
    path("api/v1/instance-settings/", include("apps.instance.urls")),
    path("api/v1/instance/", include("apps.instance.upgrade_urls")),
    path("api/v1/instance/first-run/", include(_instance_first_run_urls)),
    path("api/v1/jackil/", include("apps.jackil.urls")),
    path("api/v1/license/", include("apps.licensing.urls")),
    path("api/v1/playbooks/", include("apps.playbooks.urls")),
    path("api/v1/software/", include("apps.software.urls")),
    path("api/v1/logs/", include("apps.logs.urls")),
    path("api/v1/policies/", include("apps.policies.urls")),
    path("api/v1/compliance/", include("apps.compliance.urls")),
    path("api/v1/services/", include("apps.services.urls")),
    path("api/v1/stacks/", include("apps.stacks.urls")),
    path("api/v1/search/", hosts_search.search, name="search"),
    path("api/v1/catalog/", include("apps.catalog.urls")),
    path("api/v1/dashboards/", include("apps.dashboards.urls")),
    # Not /baselines/: that is still the old address of playbooks, below.
    path("api/v1/config-baselines/", include("apps.baselines.urls")),
    # Playbooks were called baselines until 2026.11.0. Anything an operator
    # already scripted against the old path keeps working; nothing in Vigil
    # emits it any more.
    path("api/v1/baselines/", include(_legacy_playbook_urls)),
    path("api/v1/ai/", include("apps.aisuggest.urls")),
    path("api/v1/scope/writable-sites/", views_scope.writable_sites, name="writable-sites"),
    path("api/v1/scope/selection/", views_scope.site_selection, name="site-selection"),
    path("api/v1/status-pages/", include("apps.statuspage.urls")),
    path("api/v1/automations/", include("apps.automations.urls")),
    path("api/v1/reports/", include("apps.reports.urls")),
    path("api/v1/relays/", include("apps.relays.urls")),
    path("api/v1/sessions/", include("apps.remote.urls")),
    path("api/v1/remote/rustdesk/", include("apps.remote.rustdesk_urls")),
    path("api/v1/agent-profiles/", include("apps.agentprofiles.urls")),
    path("api/v1/enrollment-keys/", include("apps.agentprofiles.enrollment_urls")),
    path("api/v1/reprovision/", include("apps.reprovision.urls")),
    path("api/v1/escrow/", include("apps.escrow.urls")),
    path("api/v1/local-admin/", include("apps.localadmin.urls")),
    path("api/v1/ssh-keys/", include("apps.sshkeys.urls")),
    path("api/v1/builder/", include("apps.builder.urls")),
    path("api/v1/backups/", include("apps.backups.urls")),
    # Staged file transfer (issue #98 phase 1): upload once, push the same
    # bytes to many hosts through per-host tickets.
    path("api/v1/files/", files_overview, name="files-overview"),
    path("api/v1/files/staged/", stage_file, name="stage-file"),
    path("api/v1/files/push/", push_files, name="push-files"),
    path("api/v1/wizards/", include("apps.wizards.urls")),
    # Phase 2: pull a file back from one host and download what it handed us.
    path("api/v1/files/pull/", pull_file, name="pull-file"),
    path("api/v1/files/uploads/<uuid:upload_id>/download/", download_upload,
         name="file-upload-download"),
    # Unauthenticated by necessity — the installer and the freshly-installed
    # agent hold no credentials. Security is the unguessable one-time token;
    # see docs/reprovisioning.md §4.2 and §4.3.
    path("api/v1/reprovision/enroll", reprovision_enroll, name="reprovision-enroll"),
    path("reprovision/", include("apps.reprovision.installer_urls")),
    # The Compliance page: a URL of its own, not another dashboard section.
    path("compliance/", compliance_page, name="compliance-page"),
    path("", include("apps.civilsso.urls")),
    # The installer redeems a one-time config token here for its agent.yml.
    # Unauthenticated by necessity, and it must be mounted before /agent/ so
    # the agent_dist catch-all cannot claim the path first.
    path("agent/enroll-config/", include("apps.agentprofiles.agent_urls")),
    path("agent/", include("apps.agent_dist.urls")),
    path("status/<str:token>/", status_public_view, name="status-public"),
    path("status/<str:token>/data/", status_public_data_view, name="status-public-data"),
] + static(settings.MEDIA_URL, document_root=settings.MEDIA_ROOT)


# ---------------------------------------------------------------------------
# Edition extension URLs (Business)
# ---------------------------------------------------------------------------
# Each app named in VIGIL_EXTRA_APPS may expose a ``urls.py``; if present it is
# mounted under ``ext/<app-label>/`` (the app's final dotted segment). Apps
# without a urls module are skipped. Core never imports edition code directly —
# routes are discovered, not hard-wired. See docs/pro-extension-points.md.
def _edition_url_patterns():
    from importlib.util import find_spec

    patterns = []
    for app_path in getattr(settings, "VIGIL_EXTRA_APPS", []):
        urls_module = f"{app_path}.urls"
        try:
            if find_spec(urls_module) is None:
                continue
        except (ImportError, ModuleNotFoundError, ValueError):
            continue
        label = app_path.rsplit(".", 1)[-1]
        patterns.append(path(f"ext/{label}/", include(urls_module)))
    return patterns


urlpatterns += _edition_url_patterns()

# The Business apps' endpoints, where the vigil-business package is installed
# (official images). A source checkout serves the AGPL core alone.
if settings.BUSINESS_INSTALLED:
    urlpatterns += [
        path("api/v1/sites/", include("apps_business.sites.urls")),
        path("api/v1/branding/", include("apps_business.branding.urls")),
        path("api/v1/audits/", include("apps_business.audits.urls")),
        path("api/v1/compliance/", include("apps_business.compliance.urls")),
    ]
if settings.BUSINESS_API_KEYS:
    urlpatterns += [path("api/v1/api-keys/", include("apps_business.apikeys.urls"))]
if settings.BUSINESS_WEBHOOKS:
    urlpatterns += [path("api/v1/webhooks/", include("apps_business.webhooks.urls"))]
if settings.BUSINESS_CLIENT_REPORTS:
    urlpatterns += [path("api/v1/client-reports/", include("apps_business.clientreports.urls"))]
if settings.BUSINESS_CONFIG_BACKUP:
    urlpatterns += [path("api/v1/config-backups/", include("apps_business.configbackup.urls"))]
