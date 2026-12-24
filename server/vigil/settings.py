import logging
import os
from pathlib import Path

from django.core.exceptions import ImproperlyConfigured

from vigil import bootsecrets, tls

BASE_DIR = Path(__file__).resolve().parent.parent

SECRET_KEY = bootsecrets.value(
    "django_secret_key",
    "insecure-dev-key-change-me-in-production",
)

# DEBUG defaults to false so a forgotten env var doesn't ship verbose error
# pages (or — historically — silently disable 2FA) to production. Local dev
# should use ``settings_local.py`` or explicitly set DJANGO_DEBUG=true.
DEBUG = os.environ.get("DJANGO_DEBUG", "false").lower() in ("true", "1", "yes")

ALLOWED_HOSTS = os.environ.get("DJANGO_ALLOWED_HOSTS", "localhost,127.0.0.1").split(",")

# Origins trusted for unsafe (POST) requests. Required when Vigil is served
# behind a reverse proxy or under an external hostname, otherwise Django rejects
# POSTs with "Origin checking failed". Comma-separated, scheme included, e.g.
# DJANGO_CSRF_TRUSTED_ORIGINS=https://vigil.kingdom.local,https://vigil.acme.com
CSRF_TRUSTED_ORIGINS = [
    o.strip()
    for o in os.environ.get("DJANGO_CSRF_TRUSTED_ORIGINS", "").split(",")
    if o.strip()
]

# ---------------------------------------------------------------------------
# Remote access — reverse proxy / tunnel (Cloudflare Tunnel, Tailscale, nginx)
# ---------------------------------------------------------------------------
# Agents are outbound-only, so getting them (and the dashboard) to check in from
# outside the LAN is purely a question of exposing the server at a public or
# overlay address. See docs/REMOTE-ACCESS.md.
#
# VIGIL_PUBLIC_URL is the single knob: the URL Vigil is reached at from outside
# (e.g. https://vigil.example.com or the https://<host>.<tailnet>.ts.net name).
# Its host is appended to ALLOWED_HOSTS and its origin to CSRF_TRUSTED_ORIGINS so
# you don't have to set DJANGO_ALLOWED_HOSTS and DJANGO_CSRF_TRUSTED_ORIGINS by
# hand as well.
_public_url = os.environ.get("VIGIL_PUBLIC_URL", "").strip().rstrip("/")

#: Exported so the UI can hand out enrollment commands that point at the
#: external URL rather than whatever address the admin happens to be browsing
#: from — a LAN IP baked into an agent stops working the moment it leaves.
VIGIL_PUBLIC_URL = _public_url

if _public_url:
    from urllib.parse import urlsplit

    _pu = urlsplit(_public_url)
    if _pu.hostname and _pu.hostname not in ALLOWED_HOSTS:
        ALLOWED_HOSTS.append(_pu.hostname)
    if _pu.scheme and _pu.netloc:
        _origin = f"{_pu.scheme}://{_pu.netloc}"
        if _origin not in CSRF_TRUSTED_ORIGINS:
            CSRF_TRUSTED_ORIGINS.append(_origin)

#: VIGIL_TLS_MODE and the six variables it gives a default (vigil/tls.py). Unset,
#: the mode follows the scheme of VIGIL_PUBLIC_URL.
VIGIL_HTTPS = tls.read(os.environ, _public_url)
VIGIL_TLS_MODE = VIGIL_HTTPS.mode

# A proxy that ends TLS (Cloudflare Tunnel, Tailscale, nginx, Caddy) forwards plain
# HTTP with X-Forwarded-Proto/Host. Trusting them makes request.is_secure() and
# get_host() describe what the browser used.
#
# SECURITY: a client that can reach the published port directly can write these
# headers itself. It then only misdescribes its own request (get_host() still has to
# be in ALLOWED_HOSTS), but the proxy should be the only route in.
if VIGIL_HTTPS.trust_proxy:
    SECURE_PROXY_SSL_HEADER = ("HTTP_X_FORWARDED_PROTO", "https")
    USE_X_FORWARDED_HOST = True

# ---------------------------------------------------------------------------
# Apps
# ---------------------------------------------------------------------------
INSTALLED_APPS = [
    "django.contrib.admin",
    "django.contrib.auth",
    "django.contrib.contenttypes",
    "django.contrib.sessions",
    "django.contrib.messages",
    "django.contrib.staticfiles",
    # Third-party
    "rest_framework",
    "drf_spectacular",
    "drf_spectacular_sidecar",
    "django_celery_beat",
    # Vigil apps
    "apps.hosts",
    "apps.metrics",
    "apps.alerts",
    "apps.tasks",
    "apps.vulns",
    "apps.accounts",
    "apps.agent_dist",
    "apps.licensing",
    "apps.playbooks",
    "apps.baselines",
    "apps.dashboards",
    "apps.aisuggest",
    "apps.statuspage",
    "apps.automations",
    "apps.reprovision",
    "apps.civilsso",
    "apps.instance",
    "apps.jackil",
    "apps.software",
    "apps.catalog",
    "apps.policies",
    "apps.services",
    "apps.stacks",
    "apps.escrow",
    "apps.localadmin",
    "apps.sshkeys",
    "apps.builder",
    "apps.backups",
    "apps.reports",
    "apps.relays",
    "apps.remote",
    "apps.agentprofiles",
    "apps.compliance",
    "apps.filetransfer",
    "apps.logs",
    "apps.wizards",
]

# Business features: the vigil-business package (commercial license, its own
# private repo). Official images install it compiled and a license unlocks it;
# a source checkout of this repo runs without it, as the AGPL core.
from importlib.util import find_spec as _find_spec  # noqa: E402

BUSINESS_INSTALLED = _find_spec("apps_business") is not None
if BUSINESS_INSTALLED:
    INSTALLED_APPS += ["apps_business.sites", "apps_business.audits", "apps_business.branding"]
#: Added in 2026.16.0. Checked one by one so a Business package from before
#: then still loads against this core.
BUSINESS_API_KEYS = BUSINESS_INSTALLED and _find_spec("apps_business.apikeys") is not None
BUSINESS_WEBHOOKS = BUSINESS_INSTALLED and _find_spec("apps_business.webhooks") is not None
if BUSINESS_API_KEYS:
    INSTALLED_APPS += ["apps_business.apikeys"]
if BUSINESS_WEBHOOKS:
    INSTALLED_APPS += ["apps_business.webhooks"]
#: Added in 2027.1.0: scheduled client-facing health reports (issue #105).
BUSINESS_CLIENT_REPORTS = BUSINESS_INSTALLED and _find_spec("apps_business.clientreports") is not None
if BUSINESS_CLIENT_REPORTS:
    INSTALLED_APPS += ["apps_business.clientreports"]
#: Added in 2026.17.0 (S9 08): SSH config backup keeps what device_config_fetched hands it.
BUSINESS_CONFIG_BACKUP = BUSINESS_INSTALLED and _find_spec("apps_business.configbackup") is not None
if BUSINESS_CONFIG_BACKUP:
    INSTALLED_APPS += ["apps_business.configbackup"]

# ---------------------------------------------------------------------------
# Licensing (SQSY-LICENSING.md)
# ---------------------------------------------------------------------------
# The key licenses must be signed with. A release image trusts only the keys
# built into vigil/license_keys.py and ignores VIGIL_LICENSE_PUBLIC_KEY; a
# source checkout honours it, defaulting to the dev key when DEBUG.
from vigil.license_keys import trusted_public_key  # noqa: E402

VIGIL_LICENSE_PUBLIC_KEY = trusted_public_key(BASE_DIR, debug=DEBUG, environ=os.environ)
# Where Business installs refresh their license (Mercantil). Pointing it
# elsewhere gains nothing: whatever comes back must still verify against the
# key above. Off for air-gapped installs, which renew by pasting.
VIGIL_LICENSE_SERVER = os.environ.get(
    "VIGIL_LICENSE_SERVER", "https://license.susquehannasyntax.com").rstrip("/")
VIGIL_LICENSE_REFRESH = os.environ.get("VIGIL_LICENSE_REFRESH", "true").strip().lower() in (
    "1", "true", "yes", "on")

# ---------------------------------------------------------------------------
# Civil SSO (opt-in shared identity for the SQSY family). Unset = off.
# ---------------------------------------------------------------------------
CIVIL_URL = os.environ.get("CIVIL_URL", "")
CIVIL_APP_SLUG = os.environ.get("CIVIL_APP_SLUG", "vigil")
#: Turn on once Civil carries a state claim in its handoff tokens; then a token
#: without one is refused.
CIVIL_REQUIRE_TOKEN_STATE = os.environ.get(
    "CIVIL_REQUIRE_TOKEN_STATE", "false").lower() in ("1", "true", "yes")
#: Turn on once Civil publishes its post-quantum key (Civil pq.1); then a token
#: is refused while no ML-DSA key is cached. The signature itself is required as
#: soon as a PQ key IS cached, with or without this setting.
CIVIL_REQUIRE_PQ = os.environ.get("CIVIL_REQUIRE_PQ", "false").lower() in (
    "1", "true", "yes")

# AI suggestion call timeout — local BYO endpoints can be slow (cold loads).
VIGIL_AI_TIMEOUT_SECONDS = int(os.environ.get("VIGIL_AI_TIMEOUT_SECONDS", "300"))

# ---------------------------------------------------------------------------
# Extra apps (operator extensions)
# ---------------------------------------------------------------------------
# Community extensions are Django apps placed on the PYTHONPATH and named here
# via the VIGIL_EXTRA_APPS env var, comma-separated:
#
#     VIGIL_EXTRA_APPS=my_extension.dashboards
#
# Each extra app may register features (vigil.editions), subscribe to events
# (vigil.hooks), and expose a urls.py (auto-mounted in vigil/urls.py). Core
# never imports extension code. See docs/pro-extension-points.md for the
# contract. (Business features do not load this way — they are the
# vigil-business package, added above when installed, and unlocked by the license.)
VIGIL_EXTRA_APPS = [
    a.strip() for a in os.environ.get("VIGIL_EXTRA_APPS", "").split(",") if a.strip()
]
INSTALLED_APPS += VIGIL_EXTRA_APPS

MIDDLEWARE = [
    "vigil.requestid.RequestIdMiddleware",
    "vigil.https_redirect.HttpsRedirectMiddleware",   # is SecurityMiddleware
    "whitenoise.middleware.WhiteNoiseMiddleware",
    "django.contrib.sessions.middleware.SessionMiddleware",
    "apps.relays.middleware.RelayGateMiddleware",
    "django.middleware.common.CommonMiddleware",
    "django.middleware.csrf.CsrfViewMiddleware",
    "django.contrib.auth.middleware.AuthenticationMiddleware",
    "vigil.scoping.SiteScopeMiddleware",
    "apps.accounts.session_timeout.SessionTimeoutMiddleware",
    "django.contrib.messages.middleware.MessageMiddleware",
    "django.middleware.clickjacking.XFrameOptionsMiddleware",
    "apps.accounts.middleware.SetupRedirectMiddleware",
    "apps.accounts.csp.ContentSecurityPolicyMiddleware",
]

ROOT_URLCONF = "vigil.urls"

TEMPLATES = [
    {
        "BACKEND": "django.template.backends.django.DjangoTemplates",
        "DIRS": [BASE_DIR / "templates"],
        "APP_DIRS": True,
        "OPTIONS": {
            "context_processors": [
                "django.template.context_processors.debug",
                "django.template.context_processors.request",
                "django.contrib.auth.context_processors.auth",
                "django.contrib.messages.context_processors.messages",
                "apps.licensing.context_processors.license_banners",
                "vigil.context_processors.scope_banners",
                "vigil.context_processors.upgrade_banner",
                "apps.civilsso.context_processors.civil",
            ],
        },
    },
]

# Strict site scoping raises on a scoped query with no scope (the test runner
# turns it on); production returns nothing, logs and raises a banner.
VIGIL_SCOPE_STRICT = False
TEST_RUNNER = "vigil.testrunner.ScopedTestRunner"

WSGI_APPLICATION = "vigil.wsgi.application"

# ---------------------------------------------------------------------------
# Database — PostgreSQL + TimescaleDB (SQLite fallback for local dev)
# ---------------------------------------------------------------------------
_use_sqlite = os.environ.get("USE_SQLITE", "").lower() in ("true", "1", "yes")
if _use_sqlite:
    DATABASES = {
        "default": {
            "ENGINE": "django.db.backends.sqlite3",
            "NAME": BASE_DIR / "db.sqlite3",
            # Take the write lock when a transaction starts. SQLite refuses at
            # once, without waiting, when one that began with a read goes on to
            # write after another has written: a 500 that Postgres never gives.
            "OPTIONS": {"transaction_mode": "IMMEDIATE"},
        }
    }
else:
    # Reuse each connection for CONN_MAX_AGE seconds instead of opening and
    # closing one per Celery task (issue #73). The web server does not: vigil/asgi.py
    # sets it to 0 there and says why. 60 s is short enough that a
    # connection left open between requests is not tying up a Postgres backend
    # for long. CONN_HEALTH_CHECKS pings a connection before reuse, so one that
    # Postgres closed across a restart is silently replaced instead of
    # surfacing as a 500; there is deliberately no switch for it.
    #
    # VIGIL_DB_CONN_MAX_AGE overrides the lifetime. A non-integer value raises
    # here (plain int()) — a typo surfaces as a startup crash, not a silent
    # fall back to the default, which is the safer failure mode. Sizing against
    # gunicorn workers, Celery concurrency and Postgres max_connections is
    # documented in docs/REFERENCE.md ("Database connections").
    DATABASES = {
        "default": {
            "ENGINE": "django.db.backends.postgresql",
            "NAME": os.environ.get("POSTGRES_DB", "vigil"),
            "USER": os.environ.get("POSTGRES_USER", "vigil"),
            "PASSWORD": bootsecrets.value("postgres_password", "vigil"),
            "HOST": os.environ.get("POSTGRES_HOST", "localhost"),
            "PORT": os.environ.get("POSTGRES_PORT", "5432"),
            "CONN_MAX_AGE": int(os.environ.get("VIGIL_DB_CONN_MAX_AGE", "60")),
            "CONN_HEALTH_CHECKS": True,
        }
    }

# ---------------------------------------------------------------------------
# Auth
# ---------------------------------------------------------------------------
AUTH_PASSWORD_VALIDATORS = [
    {"NAME": "django.contrib.auth.password_validation.UserAttributeSimilarityValidator"},
    {"NAME": "django.contrib.auth.password_validation.MinimumLengthValidator"},
    {"NAME": "django.contrib.auth.password_validation.CommonPasswordValidator"},
    {"NAME": "django.contrib.auth.password_validation.NumericPasswordValidator"},
]

# ---------------------------------------------------------------------------
# i18n / tz
# ---------------------------------------------------------------------------
LANGUAGE_CODE = "en-us"
TIME_ZONE = "UTC"
USE_I18N = True
USE_TZ = True

# ---------------------------------------------------------------------------
# Static files
# ---------------------------------------------------------------------------
STATIC_URL = "static/"
STATIC_ROOT = BASE_DIR / "staticfiles"
STATICFILES_DIRS = [BASE_DIR / "static"]
#: The image sets VIGIL_HASHED_STATIC=1: collectstatic writes content-hashed
#: copies (vigil-stacks.3f2a….js) and pages link those. A plain
#: /static/js/x.js URL lets a cache in front of Vigil (Cloudflare's browser
#: TTL is 4 hours) serve last release's script with this release's page.
#: Off by default: tests and a source checkout have no collectstatic manifest.
if os.environ.get("VIGIL_HASHED_STATIC", "").lower() in ("1", "true", "yes"):
    STORAGES = {
        "default": {"BACKEND": "django.core.files.storage.FileSystemStorage"},
        "staticfiles": {"BACKEND": "vigil.storage.HashedStaticStorage"},
    }

# ---------------------------------------------------------------------------
# Media files — agent binaries and other uploaded files
# ---------------------------------------------------------------------------
MEDIA_URL = "/media/"
MEDIA_ROOT = BASE_DIR / "media"

# Extracted OS images for remote reprovisioning (docs/reprovisioning.md §6).
# Kept out of MEDIA_ROOT: these trees are gigabytes, are served to installers
# rather than browsers, and should sit on a volume an operator can size
# independently of the rest of the app's uploads.
VIGIL_IMAGE_ROOT = os.environ.get("VIGIL_IMAGE_ROOT", "/var/lib/vigil/images")
#: The image the managed edge proxy (dom.1) runs on each host. Set it to a
#: registry mirror or a different pin; keep it a real pull spec — the edge
#: stack's compose embeds it verbatim.
VIGIL_EDGE_CADDY_IMAGE = os.environ.get("VIGIL_EDGE_CADDY_IMAGE", "caddy:2@sha256:ba5419d52b77fc3e52d78418342ed27f009d9d36dbae790d12a5dfbbde1b4ab7")
#: DNS provider modules the configured edge image was built with. The stock
#: caddy:2 image has none, so this is empty unless VIGIL_EDGE_CADDY_IMAGE
#: points at a build from edge/Dockerfile (then list what it was built with,
#: e.g. "cloudflare,route53,digitalocean,hetzner"). A DNS-01 route on a
#: provider missing here shows "needs edge image with <provider>".
VIGIL_EDGE_CADDY_DNS_PROVIDERS = [p.strip() for p in
                                  os.environ.get("VIGIL_EDGE_CADDY_DNS_PROVIDERS", "").split(",")
                                  if p.strip()]
#: Address registered with the ACME CA for automatic certificates. Blank lets
#: Caddy ask for one on first issuance (and the mail stays on the host).
VIGIL_EDGE_ACME_EMAIL = os.environ.get("VIGIL_EDGE_ACME_EMAIL", "").strip()
#: Where the nightly backup writes its archives (apps/instance/backup.py): a
#: volume of its own, mounted only into the worker.
VIGIL_BACKUP_DIR = os.environ.get("VIGIL_BACKUP_DIR", "/var/lib/vigil/backups")

#: Largest ISO an operator may upload. 0 disables the ceiling. Generous by
#: default — a Windows Server ISO is comfortably over 5 GB — because the point
#: is to catch a mistake, not to police legitimate images.
VIGIL_MAX_IMAGE_BYTES = int(os.environ.get(
    "VIGIL_MAX_IMAGE_BYTES", str(16 * 1024 ** 3)))

#: Largest file an operator may stage for a push (issue #98). The staged
#: blob lives in MEDIA_ROOT, so this is a MEDIA_ROOT sizing question. 0
#: lifts the ceiling; the agent caps a single file at 2 GiB regardless.
VIGIL_FILE_TRANSFER_MAX_BYTES = int(os.environ.get(
    "VIGIL_FILE_TRANSFER_MAX_BYTES", str(2 * 1024 ** 3)))

# Where Django spools a multipart upload above FILE_UPLOAD_MAX_MEMORY_SIZE
# (ISO uploads for apps.reprovision.views.image_upload always are — the
# default threshold is 2.5 MB). Left unset, Django spools to the system
# temp dir *inside the container*, not the VIGIL_IMAGE_ROOT volume an
# operator sized for multi-gigabyte images — a single upload could fill the
# container's writable layer before the view ever gets to run. Pointing it
# under VIGIL_IMAGE_ROOT keeps the spool on the same volume as everything
# else this feature writes. Created here, not lazily by a view, because
# Django checks this directory exists the first time a large upload
# arrives, not before — an operator's first real ISO upload is a bad time
# to discover a typo in a bind-mount path. The mkdir is wrapped in a
# try/except because this module also loads in environments (local dev
# without the volume mounted, sandboxed test runners) that cannot write to
# VIGIL_IMAGE_ROOT's default path — settings import must never crash there;
# it just means uploads fail at request time instead, with a clear
# filesystem error, same as any other missing-volume misconfiguration.
FILE_UPLOAD_TEMP_DIR = os.environ.get(
    "VIGIL_UPLOAD_TEMP_DIR", str(Path(VIGIL_IMAGE_ROOT) / "tmp-uploads"))
try:
    Path(FILE_UPLOAD_TEMP_DIR).mkdir(parents=True, exist_ok=True)
except OSError as _upload_dir_exc:
    # VIGIL_IMAGE_ROOT isn't writable in this environment (local dev
    # without the volume mounted, a sandboxed test runner, a hardened
    # deployment running as a non-root user with a restrictively-permissioned
    # volume, ...). Django's own system check (files.E001) fails startup if
    # FILE_UPLOAD_TEMP_DIR is set but does not exist, so falling back to its
    # default of None (system temp dir) — the behaviour before this setting
    # existed — keeps the process starting at all. But that fallback is
    # exactly the failure mode this setting exists to prevent (multi-
    # gigabyte uploads spooling onto the container's writable layer instead
    # of the sized volume), so it must not happen silently: a warning here
    # is the only signal an operator gets, and without it the next person
    # debugs a full disk instead of the permissions error that caused it.
    logging.getLogger("vigil.reprovision").warning(
        "FILE_UPLOAD_TEMP_DIR %r is not writable (%s) — falling back to the "
        "system temp dir. Large ISO uploads will spool inside the "
        "container instead of onto the VIGIL_IMAGE_ROOT volume. Fix the "
        "permissions on %r or set VIGIL_UPLOAD_TEMP_DIR to a writable path.",
        FILE_UPLOAD_TEMP_DIR, _upload_dir_exc, FILE_UPLOAD_TEMP_DIR,
    )
    FILE_UPLOAD_TEMP_DIR = None

DEFAULT_AUTO_FIELD = "django.db.models.BigAutoField"

# ---------------------------------------------------------------------------
# Auth
# ---------------------------------------------------------------------------
LOGIN_URL = "/login/"

# ---------------------------------------------------------------------------
# Session / CSRF cookie hardening
# ---------------------------------------------------------------------------
# The console session lives exclusively in an HttpOnly cookie — page JS can
# never read it and nothing auth-related is ever placed in localStorage
# (localStorage holds only UI preferences: pinned hosts, table columns).
SESSION_COOKIE_HTTPONLY = True
SESSION_COOKIE_SAMESITE = "Lax"
CSRF_COOKIE_SAMESITE = "Lax"
# Plain HTTP on a trusted LAN is an ordinary Vigil install, and Secure cookies or an
# HTTPS redirect make that one unreachable: all of these come from VIGIL_TLS_MODE,
# or their own variable.
SESSION_COOKIE_SECURE = VIGIL_HTTPS.secure_cookies
CSRF_COOKIE_SECURE = VIGIL_HTTPS.secure_cookies

#: Which requests are redirected: vigil/https_redirect.py.
SECURE_SSL_REDIRECT = VIGIL_HTTPS.redirect

#: Seconds; 0 turns HSTS off. Raise it only once the certificate is known to renew: a
#: browser that saw a long one refuses plain HTTP to this host for that long.
SECURE_HSTS_SECONDS = VIGIL_HTTPS.hsts_seconds
SECURE_HSTS_INCLUDE_SUBDOMAINS = VIGIL_HTTPS.hsts_include_subdomains
SECURE_HSTS_PRELOAD = VIGIL_HTTPS.hsts_preload

# ---------------------------------------------------------------------------
# Task signing — Ed25519
# Generate with: python -c "import base64; from nacl.signing import SigningKey; print(base64.b64encode(bytes(SigningKey.generate())).decode())"
# ---------------------------------------------------------------------------
VIGIL_SIGNING_KEY_SEED = bootsecrets.value("signing_key_seed", "")
#: A second seed, set while rotating the signing key (sprint M3 phase 3):
#: agents learn its public key, signed by the active one, and
#: `manage.py signing_key rotate` switches to it once they all have.
#: Environment only, never generated: a seed made on boot would put every
#: install permanently mid-rotation.
VIGIL_SIGNING_KEY_NEXT_SEED = os.environ.get("VIGIL_SIGNING_KEY_NEXT_SEED", "")

# ---------------------------------------------------------------------------
# Request body size
# ---------------------------------------------------------------------------
# Django's default is 2.5 MB, and it is enforced in HttpRequest.body — before
# any view runs. A body over the limit raises RequestDataTooBig and the whole
# POST fails with a bare 400 that no Vigil code can annotate, leaving the task
# DISPATCHED forever with nothing anywhere to explain it.
#
# Task results are the large payload: a Trivy scan report. The agent
# deduplicates and gzips those before sending, so even a host with thousands of
# findings arrives well under a megabyte, and it caps task output at 2,000,000
# characters (vigil_agent.client._MAX_OUTPUT).
#
# This clears that cap several times over. It is deliberately not sized tight:
# exceeding it fails in HttpRequest.body, before any view runs, as a bare 400
# that no Vigil code can annotate — the task would sit DISPATCHED forever with
# nothing anywhere to explain it. Cheap headroom buys a failure mode we never
# have to diagnose.
DATA_UPLOAD_MAX_MEMORY_SIZE = int(
    os.environ.get("VIGIL_MAX_REQUEST_BODY_BYTES", 8 * 1024 * 1024))

# ---------------------------------------------------------------------------
# Django REST Framework
# ---------------------------------------------------------------------------
REST_FRAMEWORK = {
    # Session-cookie auth only. TokenAuthentication was listed historically
    # but rest_framework.authtoken was never installed, so any request
    # carrying an "Authorization: Token …" header would 500 — and Vigil's
    # agents use their own Bearer scheme (apps.hosts.authentication), not
    # DRF tokens.
    "DEFAULT_AUTHENTICATION_CLASSES": [
        # A personal read-only token ("Bearer vpt_…", #109), and it must be
        # the FIRST class: DRF stops at the first authenticator that answers,
        # and a presented-but-invalid vpt_ must be refused outright rather
        # than fall through to the session riding along on the same request
        # (the house doctrine, see jackil.integration_auth). It answers only
        # for its own prefix, so sessions and every existing request fall
        # straight through to the classes below, unchanged — including the
        # 403-anonymous behaviour, kept by a context-sensitive
        # authenticate_header.
        "apps.accounts.api_tokens.PersonalTokenAuthentication",
        "rest_framework.authentication.SessionAuthentication",
        # A Business scoped API key ("Bearer vsk_…") on the general API. It
        # answers only for its own prefix, so agent tokens and the Jackil
        # integration key still never reach a session endpoint.
        *(["apps_business.apikeys.auth.ScopedKeyAuthentication"]
          if BUSINESS_API_KEYS else []),
    ],
    "DEFAULT_PERMISSION_CLASSES": [
        "rest_framework.permissions.IsAuthenticated",
        # The token's read-only contract (see vigil.urls' note beside the
        # denylist in apps/accounts/api_tokens.py). The authentication class
        # applies the same check to views that override this list.
        "apps.accounts.api_tokens.ReadOnlyTokenPermission",
    ],
    "DEFAULT_THROTTLE_CLASSES": [
        "apps.accounts.api_tokens.PersonalTokenThrottle",
    ],
    "DEFAULT_THROTTLE_RATES": {
        # Per token, decided on #109: comfortably above any dashboard's poll
        # rate, far below what a person's session traffic needs.
        "personal_token": "600/min",
        # Per account, on the endpoints that mint (create and regenerate).
        # Ten tokens is the ceiling on what may exist, so this is nowhere near
        # a person naming their dashboards — it is the loop that fills the
        # account with tokens nobody can identify, or spends a stolen session.
        "personal_token_create": "5/min",
    },
    "DEFAULT_PAGINATION_CLASS": "rest_framework.pagination.PageNumberPagination",
    "PAGE_SIZE": 50,
    "DEFAULT_SCHEMA_CLASS": "vigil.schema.VigilAutoSchema",
}

# The OpenAPI schema of /api/v1/ (sprint M5). Served to admins only, at
# /api/schema/ (YAML) and /api/docs/ (Redoc): it maps every endpoint, which is
# reconnaissance an anonymous visitor should not get for free.
SPECTACULAR_SETTINGS = {
    "TITLE": "Vigil API",
    "DESCRIPTION": "The /api/v1/ endpoints of a Vigil instance.",
    "SERVE_INCLUDE_SCHEMA": False,
    "SCHEMA_PATH_PREFIX": r"/api/v1",
    "SERVE_PERMISSIONS": ["apps.accounts.permissions.IsAdmin"],
    "COMPONENT_SPLIT_REQUEST": True,
    "REDOC_DIST": "SIDECAR",
    "PREPROCESSING_HOOKS": ["vigil.schema.drop_legacy_routes"],
    # Both log-watch serializers expose the same two-kind choice set.
    "ENUM_NAME_OVERRIDES": {"LogWatchKind": ["eventlog", "logwatch"],
                            "MachineTarget": "apps.hosts.targets.Targeted.Target"},
}

# ---------------------------------------------------------------------------
# Celery — Redis broker
# ---------------------------------------------------------------------------
CELERY_BROKER_URL = os.environ.get("CELERY_BROKER_URL", "redis://localhost:6379/0")
# Where live-session sockets hand bytes to each other: "redis" (any number of
# workers) or "memory" (single process — tests and runserver only).
VIGIL_SESSION_BUS = os.environ.get("VIGIL_SESSION_BUS", "redis")
# The shared cache. Several web workers serve one dashboard, and things one
# request stores for another (a rebuild's enrolment and config tokens, a
# security key's one-time confirmation) must be visible to every worker, so it
# is Redis whenever a deployment names one. VIGIL_CACHE_URL wins; otherwise
# the broker's Redis on database 1. Tests and a bare runserver keep the
# default in-process cache.
def _cache_url() -> str:
    explicit = os.environ.get("VIGIL_CACHE_URL", "")
    if explicit:
        return explicit
    broker = os.environ.get("CELERY_BROKER_URL", "")
    if not broker.startswith(("redis://", "rediss://")):
        return ""
    base, _, db = broker.rpartition("/")
    return f"{base}/1" if db.isdigit() else broker


if _cache_url():
    CACHES = {"default": {"BACKEND": "django.core.cache.backends.redis.RedisCache",
                          "LOCATION": _cache_url(),
                          # JSON, never pickle: a value read back can only be data.
                          "OPTIONS": {"serializer": "vigil.cache_json.JSONSerializer"}}}
# Web RDP (QA-59). Empty address means the feature is off and the Connect menu
# says so; it is set to the compose service's name when the rdp profile runs.
VIGIL_GUACD_ADDR = os.environ.get("VIGIL_GUACD_ADDR", "")
# The name guacd uses to reach *this* container for its RDP connection back.
VIGIL_RDP_BRIDGE_HOST = os.environ.get("VIGIL_RDP_BRIDGE_HOST", "web")
# Where guacd writes recordings, as seen inside the guacd container.
VIGIL_RDP_RECORDING_PATH = os.environ.get("VIGIL_RDP_RECORDING_PATH", "/recordings")
# RustDesk remote control (issue #97). Optional and off by default: the relay
# container only runs under --profile rustdesk (docs/rustdesk.md), and while
# RUSTDESK_ENABLED is false no RustDesk endpoint or agent instruction is
# offered. Read at call time through apps.instance.config, so the settings
# page changes them without a restart.
RUSTDESK_ENABLED = os.environ.get("RUSTDESK_ENABLED", "false").lower() in ("1", "true", "yes")
RUSTDESK_RELAY_HOST = os.environ.get("RUSTDESK_RELAY_HOST", "")
RUSTDESK_RELAY_KEY = os.environ.get("RUSTDESK_RELAY_KEY", "")
CELERY_RESULT_BACKEND = os.environ.get("CELERY_RESULT_BACKEND", "redis://localhost:6379/0")
CELERY_ACCEPT_CONTENT = ["json"]
CELERY_TASK_SERIALIZER = "json"
CELERY_RESULT_SERIALIZER = "json"
CELERY_TIMEZONE = "UTC"
CELERY_BEAT_SCHEDULER = "django_celery_beat.schedulers:DatabaseScheduler"
# Vigil's beat tasks are fire-and-forget — don't accumulate results in Redis.
CELERY_TASK_IGNORE_RESULT = True

# ---------------------------------------------------------------------------
# Image job durability (issue #68)
# ---------------------------------------------------------------------------
def _image_limit(name: str, default: int) -> int:
    """An image-job duration in seconds: 0 means no limit."""
    return max(int(os.environ.get(name, str(default))), 0)


#: Hard/soft kill for the ISO fetch. The soft limit raises SoftTimeLimitExceeded
#: inside the task, which the fetcher's blanket handler turns into a FAILED row;
#: the hard limit is one hour behind it because a SIGKILL lands wherever it
#: lands and skips that reporting entirely.
VIGIL_IMAGE_FETCH_SOFT_TIME_LIMIT_SECONDS = _image_limit(
    "VIGIL_IMAGE_FETCH_SOFT_TIME_LIMIT_SECONDS", 4 * 3600)
VIGIL_IMAGE_FETCH_TIME_LIMIT_SECONDS = _image_limit(
    "VIGIL_IMAGE_FETCH_TIME_LIMIT_SECONDS",
    VIGIL_IMAGE_FETCH_SOFT_TIME_LIMIT_SECONDS + 3600)

#: Same pair for the import, which is disk- and CPU-bound rather than network-
#: bound: a full ISO extraction is slower than most downloads.
VIGIL_IMAGE_IMPORT_SOFT_TIME_LIMIT_SECONDS = _image_limit(
    "VIGIL_IMAGE_IMPORT_SOFT_TIME_LIMIT_SECONDS", 6 * 3600)
VIGIL_IMAGE_IMPORT_TIME_LIMIT_SECONDS = _image_limit(
    "VIGIL_IMAGE_IMPORT_TIME_LIMIT_SECONDS",
    VIGIL_IMAGE_IMPORT_SOFT_TIME_LIMIT_SECONDS + 3600)

#: How long an image may sit in DOWNLOADING/IMPORTING before the stall sweep
#: calls it dead. The worker that owned the job is gone and never reports, so
#: this deadline is the only thing that lands such a row on a terminal state —
#: which makes too small a value the one way to fail an honest slow fetch under
#: the worker still doing it. Clears both time limits above twice over.
VIGIL_IMAGE_STALL_TIMEOUT_SECONDS = _image_limit(
    "VIGIL_IMAGE_STALL_TIMEOUT_SECONDS", 24 * 3600)

#: Redis re-delivers a task that has not been acked once this elapses. The
#: image tasks now ack only when they finish (`acks_late`), so this must clear
#: their hard time limits, or a long ISO fetch would be handed to a second
#: worker while the first is still running it. An explicit
#: VIGIL_CELERY_VISIBILITY_TIMEOUT_SECONDS wins. Side effect: tasks a crashed
#: worker had prefetched wait this long before another worker gets them.
CELERY_BROKER_TRANSPORT_OPTIONS = {
    "visibility_timeout": _image_limit(
        "VIGIL_CELERY_VISIBILITY_TIMEOUT_SECONDS",
        max(VIGIL_IMAGE_FETCH_TIME_LIMIT_SECONDS,
            VIGIL_IMAGE_IMPORT_TIME_LIMIT_SECONDS) + 3600),
}

CELERY_BEAT_SCHEDULE = {
    "nightly-backup": {
        "task": "instance.backup_tick",
        # Hourly: the task itself checks whether backups are on and whether
        # this is the hour Settings names, so changing the hour needs no
        # restart.
        "schedule": 3600.0,
    },
    "upgrade-waves": {
        "task": "instance.upgrade_waves_tick",
        # Every minute. The runner reads what the agents reported and moves
        # each live wave's batch along; with no wave running it does nothing.
        "schedule": 60.0,
    },
    "refresh-license": {
        "task": "licensing.refresh",
        # Every six hours. It only calls out when a license is new, not yet
        # held by this install, or within three weeks of expiry.
        "schedule": 6 * 3600.0,
    },
    "refresh-warranties": {
        "task": "hosts.refresh_all_warranties",
        # Weekly. Each host's own task re-checks the licence, the vendor
        # keys and the seven-day freshness window, so an install with
        # nothing set sends nothing.
        "schedule": 7 * 24 * 3600.0,
    },
    "reconcile-playbooks": {
        "task": "playbooks.reconcile",
        # Every 5 minutes. A host that gains a targeted tag should pick the
        # playbook up soon after, without a reconcile pass running constantly
        # against the whole fleet.
        "schedule": 300.0,
    },
    "run-configuration-baselines": {
        "task": "baselines.run_due_baselines",
        # Every 5 minutes; each baseline's own cron decides whether it is due.
        "schedule": 300.0,
    },
    "evaluate-alert-rules": {
        "task": "alerts.evaluate_alert_rules",
        "schedule": 60.0,  # every 60 seconds
    },
    "evaluate-service-requirements": {
        "task": "alerts.evaluate_service_requirements",
        "schedule": 60.0,  # every 60 seconds — #101 service-not-running checks
    },
    "sweep-remote-sessions": {
        "task": "remote.sweep_stale",
        # Every 60 seconds: a dead session row holds one of the user's three slots.
        "schedule": 60.0,
    },
    "reprovision-deadline-sweep": {
        "task": "reprovision.sweep_deadlines",
        "schedule": 60.0,  # every 60s — a stuck rebuild should surface fast
    },
    "reprovision-image-stall-sweep": {
        "task": "reprovision.sweep_image_stalls",
        # Every 5 minutes. An image stuck at DOWNLOADING/IMPORTING is only
        # ever reached by this sweep — the worker that owned it is gone and
        # nothing else touches those two states.
        "schedule": 300.0,
    },
    "expire-alert-acknowledgements": {
        "task": "alerts.expire_acknowledgements",
        "schedule": 60.0,  # every 60 seconds — re-fire lapsed timed acks promptly
    },
    "renotify-unacknowledged": {
        "task": "alerts.renotify_unacknowledged",
        # Every 60 seconds so a channel's minutes are met close enough; the
        # task is a single query and returns when no channel sets an interval.
        "schedule": 60.0,
    },
    "run-escalations": {
        "task": "alerts.run_escalations",
        # Every 60 seconds: an alert still FIRING after a policy step's delay
        # moves to that step's channels. A no-op when no policy is configured.
        "schedule": 60.0,
    },
    "mark-stale-hosts-offline": {
        "task": "alerts.mark_stale_hosts_offline",
        "schedule": 120.0,  # every 2 minutes
    },
    "prune-old-metric-points": {
        "task": "metrics.prune_old_metric_points",
        "schedule": 3600.0,  # every hour
    },
    "sample-host-uptime": {
        "task": "statuspage.sample_uptime",
        "schedule": 300.0,  # every 5 minutes — feeds the status-page uptime bars
    },
    "prune-old-alerts": {
        "task": "alerts.prune_old_alerts",
        "schedule": 86400.0,  # daily — nothing pruned alerts_alert before
    },
    "prune-old-score-history": {
        "task": "vulns.prune_old_score_history",
        "schedule": 86400.0,  # daily; the model deferred this to "a future task"
    },
    "prune-old-uptime-samples": {
        "task": "statuspage.prune_old_uptime_samples",
        "schedule": 86400.0,  # once daily
    },
    "prune-old-log-entries": {
        "task": "logs.prune_old_log_entries",
        "schedule": 86400.0,  # once daily, after the log store's retention
    },
    "run-due-log-reviews": {
        "task": "logs.run_due_log_reviews",
        "schedule": 60.0,  # each review keeps its own crontab; this asks which are due
    },
    "prune-expired-transfers": {
        "task": "filetransfer.prune_expired_transfers",
        "schedule": 3600.0,  # hourly: staged files expire daily, tickets hourly
    },
    "sync-vulns": {
        "task": "vulns.sync_vulns",
        "schedule": 3600.0,  # every hour — iterates every configured scanner
    },
    "snapshot-vuln-scores": {
        "task": "vulns.snapshot_scores",
        "schedule": 86400.0,  # once daily — powers score sparklines + trend
    },
    "sync-package-catalog": {
        "task": "catalog.sync",
        "schedule": 86400.0,  # once daily — no-op unless VIGIL_CATALOG_SYNC is on
    },
    "refresh-kev-catalogue": {
        "task": "vulns.refresh_kev",
        "schedule": 86400.0,  # once daily — no-op unless VIGIL_KEV_LIVE_REFRESH
    },
    "check-docker-image-updates": {
        "task": "alerts.check_docker_image_updates",
        "schedule": 600.0,  # every 10 minutes
    },
    "container-auto-update-sweep": {
        "task": "stacks.container_auto_update_sweep",
        "schedule": 300.0,  # every 5 minutes — windowed auto-updates (upd.1)
    },
    "volume-backup-sweep": {
        "task": "stacks.volume_backup_sweep",
        "schedule": 600.0,  # every 10 minutes: backups no agent will report any more
    },
    "check-outdated-agents": {
        "task": "alerts.check_outdated_agents",
        "schedule": 3600.0,  # every hour
    },
    "check-agent-window": {
        "task": "alerts.check_agent_window",
        "schedule": 3600.0,  # every hour — the supported-agent window (issue #67)
    },
    "evaluate-security-requirements": {
        "task": "alerts.evaluate_security_requirements",
        # Every 15 minutes: posture itself refreshes hourly, so a violation
        # pages within a quarter-hour of appearing and a fix clears soon after.
        "schedule": 900.0,
    },
    "evaluate-storage-health": {
        "task": "alerts.evaluate_storage_health",
        "schedule": 300.0,
    },
    "evaluate-backup-jobs": {
        "task": "alerts.evaluate_backup_jobs",
        "schedule": 300.0,
    },
    "evaluate-warranty-expiry": {
        "task": "alerts.evaluate_warranty_expiry",
        "schedule": 6 * 3600.0,
    },
    "expire-stale-tasks": {
        "task": "tasks.expire_stale_tasks",
        "schedule": 600.0,  # every 10 minutes — sweep wedged DISPATCHED tasks
    },
    "advance-rollouts": {
        "task": "tasks.advance_rollouts",
        "schedule": 300.0,  # every 5 minutes — advance/halt staged rollouts
    },
    "check-db-disk-usage": {
        "task": "metrics.check_db_disk_usage",
        # every hour — storage safety valve (self-monitoring)
        "schedule": 3600.0,
    },
    "weekly-compliance-scans": {
        "task": "compliance.weekly_scans",
        # Hourly, like the nightly backup: each pass decides for itself whether
        # a tag's window is open now and which hosts missed it, so editing
        # VIGIL_COMPLIANCE_SCHEDULES needs no restart and a host that was
        # offline through Sunday 02:00 is scanned later that day.
        "schedule": 3600.0,
    },
    "collect-recovery-keys": {
        "task": "escrow.weekly_collect",
        # Weekly (esc.1b). Hosts whose agent never advertised recovery_escrow
        # or never set allow_recovery_escrow are skipped inside the task.
        "schedule": 7 * 86400.0,
    },
    "place-ssh-keys": {
        "task": "sshkeys.reconcile",
        "schedule": 900.0,
    },
    "rotate-local-admin-passwords": {
        "task": "localadmin.rotate_due",
        "schedule": 3600.0,
    },
}
if BUSINESS_CLIENT_REPORTS:
    # Hourly: the task sends what is due and has not been sent.
    CELERY_BEAT_SCHEDULE["client-reports"] = {"task": "clientreports.send_due", "schedule": 3600.0}

# How long past its own TTL a dispatched task may stay silent before the
# expiry sweep marks it EXPIRED. Generous on purpose: TTL bounds when an
# agent may START a task, not how long it may run (a filesystem-wide
# Trivy scan legitimately takes minutes).
VIGIL_TASK_EXPIRY_GRACE_SECONDS = int(
    os.environ.get("VIGIL_TASK_EXPIRY_GRACE_SECONDS", "3600")
)

# ---------------------------------------------------------------------------
# Metric retention & TimescaleDB storage policies
# ---------------------------------------------------------------------------
# Raw metric retention horizon. On TimescaleDB this drives the native
# drop_chunks retention policy (migration metrics/0002); on SQLite/plain
# Postgres it drives the DELETE-based fallback prune task. Downsampled 1-hour
# and 1-day continuous-aggregate rollups are retained far longer
# (VIGIL_TS_HOURLY_RETENTION / VIGIL_TS_DAILY_RETENTION) so trend history
# survives raw expiry. Chunks older than VIGIL_TS_COMPRESS_AFTER are compressed
# (~10-20x). See docs/timescaledb-storage.md.
VIGIL_METRIC_RETENTION_DAYS = int(os.environ.get("VIGIL_METRIC_RETENTION_DAYS", "30"))

#: How long a *resolved* alert is kept. Firing and acknowledged alerts are live
#: state and are never pruned. 0 disables pruning entirely, for an operator who
#: wants the whole history and has the disk for it.
VIGIL_ALERT_RETENTION_DAYS = int(os.environ.get("VIGIL_ALERT_RETENTION_DAYS", "90"))

#: How many days before a host's warranty ends to raise an alert. 0 turns it off.
VIGIL_WARRANTY_ALERT_DAYS = int(os.environ.get("VIGIL_WARRANTY_ALERT_DAYS", "60"))

#: Nightly backup schedule. The phase 04b task reads these; Settings →
#: Retention & Limits writes them. Off until an operator turns it on.
VIGIL_BACKUP_ENABLED = os.environ.get("VIGIL_BACKUP_ENABLED", "false").lower() in ("1", "true", "yes")
VIGIL_BACKUP_HOUR = int(os.environ.get("VIGIL_BACKUP_HOUR", "2"))
VIGIL_BACKUP_KEEP = int(os.environ.get("VIGIL_BACKUP_KEEP", "14"))
#: The off-site copy (apps/instance/offsite.py): any S3-compatible store; each
#: copy is sealed with the passphrase first (apps/instance/sealing.py).
VIGIL_BACKUP_S3_URL = os.environ.get("VIGIL_BACKUP_S3_URL", "")
VIGIL_BACKUP_S3_BUCKET = os.environ.get("VIGIL_BACKUP_S3_BUCKET", "")
VIGIL_BACKUP_S3_REGION = os.environ.get("VIGIL_BACKUP_S3_REGION", "us-east-1")
VIGIL_BACKUP_S3_ACCESS_KEY = os.environ.get("VIGIL_BACKUP_S3_ACCESS_KEY", "")
VIGIL_BACKUP_S3_SECRET_KEY = os.environ.get("VIGIL_BACKUP_S3_SECRET_KEY", "")
VIGIL_BACKUP_PASSPHRASE = os.environ.get("VIGIL_BACKUP_PASSPHRASE", "")
#: Reads and writes stack volumes on the hosts. Only ever used by digest.
VIGIL_VOLUME_BACKUP_HELPER_IMAGE = os.environ.get(
    "VIGIL_VOLUME_BACKUP_HELPER_IMAGE",
    "alpine:3.23@sha256:469c9ea410b9215eaee7976ba6c0639039b444be8e5d638f7abbada189971eb2")

# Sign-in sessions (QA-14). Read at request time through apps.instance.config,
# so Settings → Account & Security can change them without a restart.
VIGIL_SESSION_IDLE_MINUTES = int(os.environ.get("VIGIL_SESSION_IDLE_MINUTES", "15"))
VIGIL_SESSION_MAX_HOURS = int(os.environ.get("VIGIL_SESSION_MAX_HOURS", "12"))

#: How long per-host vulnerability score snapshots are kept. One row per host
#: per day, so two years is ~36k rows at 50 hosts — generous on purpose, since
#: the value of this table is the long trend. 0 disables pruning.
VIGIL_SCORE_HISTORY_RETENTION_DAYS = int(os.environ.get(
    "VIGIL_SCORE_HISTORY_RETENTION_DAYS", "730"))

# ---------------------------------------------------------------------------
# Compliance: the weekly CIS benchmark scan (2027.1)
# ---------------------------------------------------------------------------
#: Off means a fleet nobody benchmarks, which is what an operator who has not
#: opted in expects; "Scan now" still works either way.
VIGIL_COMPLIANCE_SCHEDULE_ENABLED = os.environ.get(
    "VIGIL_COMPLIANCE_SCHEDULE_ENABLED", "true").strip().lower() in ("1", "true", "yes", "on")

#: Per-tag scan windows, defaulting to weekly (Sunday 02:00–05:59 local). Days
#: are the task language's own — names (`"sun"`) or indices 0..6, Monday first.
#: A JSON object of per-tag windows, read from the environment variable:
#:   VIGIL_COMPLIANCE_SCHEDULES='{"build": {"days": ["sat"], "start_hour": 22}}'
#: A tag absent here keeps the weekly default; a malformed entry is logged and
#: ignored by apps.compliance.schedule rather than stopping the fleet's scans.
#: Bad JSON in this one variable must not take the whole dashboard down, so an
#: unparseable value falls back to "no per-tag settings" with a log line.
def _compliance_schedules() -> dict:
    import json

    raw = os.environ.get("VIGIL_COMPLIANCE_SCHEDULES", "")
    if not raw.strip():
        return {}
    try:
        parsed = json.loads(raw)
    except ValueError:
        logging.getLogger("vigil.settings").warning(
            "ignoring VIGIL_COMPLIANCE_SCHEDULES: not a JSON object")
        return {}
    return parsed if isinstance(parsed, dict) else {}


VIGIL_COMPLIANCE_SCHEDULES = _compliance_schedules()

# Storage safety valve — metrics.check_db_disk_usage logs WARNING/ERROR when the
# database trends toward the disk limit. Set to 0 to disable a threshold.
VIGIL_DB_SIZE_WARN_GB = float(os.environ.get("VIGIL_DB_SIZE_WARN_GB", "20"))
VIGIL_DB_SIZE_CRIT_GB = float(os.environ.get("VIGIL_DB_SIZE_CRIT_GB", "40"))

# Server build version — surfaced on the About page and the /api/v1/about/
# endpoint. Bump this on every release; the Git tag (v2026.2.3, etc.) and
# this constant should stay in lockstep.
VIGIL_VERSION = "2027.1.0"
#: The release number alone, whatever the build. VIGIL_VERSION below becomes
#: the full build version when a tag build stamped one: CI writes the tag
#: (2026.17.0-rc1, 2026.17.0-ex2) to vigil/BUILD_VERSION, so About, the
#: licence report and backups say which candidate this is.
VIGIL_RELEASE = VIGIL_VERSION
try:
    _stamped = (BASE_DIR / "vigil" / "BUILD_VERSION").read_text(encoding="utf-8").strip()
except OSError:
    _stamped = ""
if _stamped.startswith(VIGIL_RELEASE + "-"):
    VIGIL_VERSION = _stamped
SPECTACULAR_SETTINGS["VERSION"] = VIGIL_VERSION

# Opt-in daily refresh of the CISA KEV catalogue. Off by default: a self-hosted
# install makes no outbound call unless its operator asks for one, and the
# bundled snapshot in apps/vulns/data/ works fine air-gapped.
VIGIL_KEV_LIVE_REFRESH = os.environ.get("VIGIL_KEV_LIVE_REFRESH", "") == "1"
#: The Store's package catalog (apps/catalog): fetch the public package
#: indexes the fleet needs, daily. Off by default, like the KEV refresh.
VIGIL_CATALOG_SYNC = os.environ.get("VIGIL_CATALOG_SYNC", "") == "1"

# ---------------------------------------------------------------------------
# Agent distribution — filesystem path where compiled binaries live.
# In the Docker image this is pre-populated by the multi-stage build.
# ---------------------------------------------------------------------------
VIGIL_AGENT_DIST_DIR = Path(os.environ.get("VIGIL_AGENT_DIST_DIR", str(BASE_DIR / "agent_dist")))


def _detect_agent_version() -> str:
    """Work out which agent version this build actually ships.

    This used to be ``os.environ.get("VIGIL_AGENT_VERSION", <a literal>)``, and
    every release had to remember to bump the literal here, the default in
    docker-compose.yml, and whatever each operator had in .env. Nobody did, so
    the three drifted — compose said 2026.3.8, settings said 2026.3.16, the
    wiki said 2026.2.2 — and because compose always passes the variable, its
    stale default silently won everywhere. check_outdated_agents compares each
    host against this value, so a wrong answer either alerts a whole fleet
    that is perfectly current or stays quiet while every host runs an agent
    too old to do its job.

    So it is detected rather than configured, most specific source first:

      1. ``VERSION`` beside the bundled binaries, stamped from the agent
         source at image build time — authoritative in Docker, where the
         agent source itself is not present;
      2. the agent source, for a checkout where ``server/`` and ``agent/``
         sit side by side (development, and the repo layout itself);
      3. the server's own version, since both ship from this one repo.

    Never raises: a version string is not worth failing startup over.
    """
    stamped = VIGIL_AGENT_DIST_DIR / "VERSION"
    try:
        version = stamped.read_text(encoding="utf-8").strip()
        if version:
            return version
    except OSError:
        pass

    source = BASE_DIR.parent / "agent" / "vigil_agent" / "__version__.py"
    try:
        import re as _re

        match = _re.search(r"""__version__\s*=\s*["']([^"']+)["']""",
                           source.read_text(encoding="utf-8"))
        if match:
            return match.group(1)
    except OSError:
        pass

    return VIGIL_VERSION


VIGIL_AGENT_VERSION = _detect_agent_version()


def _env_agent_min_supported(default: str) -> str:
    """The support-window minimum (issue #67), honouring an env override.

    Unlike VIGIL_AGENT_VERSION — where reading the environment is what let a
    stale compose default pin a whole fleet to a months-old agent — this one
    is honoured on purpose. There is no build-time source to detect a window
    from; it is whatever the release declares, and an override exists for
    tests and self-hosters who deliberately keep an old agent.

    An empty override falls back so VIGIL_AGENT_MIN_SUPPORTED= in compose
    does not erase the declared window.
    """
    return os.environ.get("VIGIL_AGENT_MIN_SUPPORTED", "").strip() or default


#: The lowest agent version this server release supports: the agent two minor
#: releases back, so the window covers the current release and the two before
#: it. Below the window an agent is flagged and alerted but keeps working —
#: the window refuses no task; the specific safety gates
#: (`_REBOOT_GATE_MIN_AGENT_VERSION`, the feature gate) stay deliberately
#: independent of this number. Bump one line per release alongside the agent;
#: check-in reports it to every agent as `agent_support`.
VIGIL_AGENT_MIN_SUPPORTED = _env_agent_min_supported("2026.16.0")

#: True when an operator still has VIGIL_AGENT_VERSION set. It is deliberately
#: ignored now — honouring it is what let a stale compose default pin the whole
#: fleet to a version that shipped months ago — but silently ignoring a
#: variable someone set on purpose is its own trap, so startup says so once.
VIGIL_AGENT_VERSION_ENV_IGNORED = bool(os.environ.get("VIGIL_AGENT_VERSION"))

#: What an agent's bearer token may do without a signature (issue #66):
#: "all", "unkeyed", "checkin" or "off"; apps/hosts/authentication.py says what
#: each means. "all" keeps every older agent working. A later release tightens
#: the default, so an install can move ahead of it here.
VIGIL_AGENT_LEGACY_BEARER = (os.environ.get("VIGIL_AGENT_LEGACY_BEARER", "").strip().lower()
                             or "all")
if VIGIL_AGENT_LEGACY_BEARER not in ("all", "unkeyed", "checkin", "off"):
    # A typo must not quietly leave tokens accepted.
    raise ImproperlyConfigured(
        "VIGIL_AGENT_LEGACY_BEARER must be all, unkeyed, checkin or off, "
        f"not {VIGIL_AGENT_LEGACY_BEARER!r}.")

# ---------------------------------------------------------------------------
# Display / locale
# ---------------------------------------------------------------------------
VIGIL_TIMEZONE = os.environ.get("VIGIL_TIMEZONE", "UTC")
VIGIL_TIME_FORMAT = os.environ.get("VIGIL_TIME_FORMAT", "12h")  # "12h" or "24h"

# ---------------------------------------------------------------------------
# Nessus / Tenable vulnerability integration
# ---------------------------------------------------------------------------
NESSUS_URL = os.environ.get("NESSUS_URL", "")
NESSUS_ACCESS_KEY = os.environ.get("NESSUS_ACCESS_KEY", "")
NESSUS_SECRET_KEY = os.environ.get("NESSUS_SECRET_KEY", "")
NESSUS_VERIFY_SSL = os.environ.get("NESSUS_VERIFY_SSL", "true").lower() in ("true", "1")

# ---------------------------------------------------------------------------
# Greenbone / OpenVAS vulnerability integration (BYO container)
# ---------------------------------------------------------------------------
# Talks GMP (XML over TLS) to a Greenbone Community Edition stack the
# user runs themselves. URL is host:port of the GMP listener (default
# 9390 for greenbone-community-container).
GREENBONE_URL = os.environ.get("GREENBONE_URL", "")
GREENBONE_USERNAME = os.environ.get("GREENBONE_USERNAME", "")
GREENBONE_PASSWORD = os.environ.get("GREENBONE_PASSWORD", "")
GREENBONE_VERIFY_SSL = os.environ.get("GREENBONE_VERIFY_SSL", "true").lower() in ("true", "1")
# Port list UUID for scan targets. Empty falls back to the well-known
# "All IANA assigned TCP" list; gvmd 20.8+ rejects targets with no port list.
GREENBONE_PORT_LIST_ID = os.environ.get("GREENBONE_PORT_LIST_ID", "")

# ---------------------------------------------------------------------------
# Jackil integration (alert -> ticket)
# ---------------------------------------------------------------------------
# Jackil is the SQSY helpdesk. When an alert fires, Vigil can open a ticket in
# it and post a note when the alert clears. Configured from Settings -> Jackil;
# these are the fallbacks, and setting one here makes it authoritative.
JACKIL_ENABLED = os.environ.get("JACKIL_ENABLED", "false").lower() in ("true", "1")
JACKIL_URL = os.environ.get("JACKIL_URL", "")
JACKIL_API_KEY = os.environ.get("JACKIL_API_KEY", "")
JACKIL_VERIFY_SSL = os.environ.get("JACKIL_VERIFY_SSL", "true").lower() in ("true", "1")
#: Lowest alert severity that opens a ticket. "critical" by default: a ticket
#: per info-level alert turns the helpdesk queue into a metrics feed.
JACKIL_MIN_SEVERITY = os.environ.get("JACKIL_MIN_SEVERITY", "critical")
JACKIL_REQUESTER_EMAIL = os.environ.get("JACKIL_REQUESTER_EMAIL", "")
JACKIL_TAGS = os.environ.get("JACKIL_TAGS", "vigil")
JACKIL_RESOLVE_ON_CLEAR = os.environ.get(
    "JACKIL_RESOLVE_ON_CLEAR", "true").lower() in ("true", "1")

# ---------------------------------------------------------------------------
# Notifications
# ---------------------------------------------------------------------------
VIGIL_NOTIFICATION_FROM_EMAIL = os.environ.get("VIGIL_NOTIFICATION_FROM_EMAIL", "vigil@localhost")
EMAIL_BACKEND = os.environ.get("EMAIL_BACKEND", "django.core.mail.backends.console.EmailBackend")
EMAIL_HOST = os.environ.get("EMAIL_HOST", "localhost")
EMAIL_PORT = int(os.environ.get("EMAIL_PORT", "587"))
EMAIL_USE_TLS = os.environ.get("EMAIL_USE_TLS", "true").lower() in ("true", "1")
EMAIL_HOST_USER = os.environ.get("EMAIL_HOST_USER", "")
EMAIL_HOST_PASSWORD = os.environ.get("EMAIL_HOST_PASSWORD", "")

# ---------------------------------------------------------------------------
# Logging
# ---------------------------------------------------------------------------
LOGGING = {
    "version": 1,
    "disable_existing_loggers": False,
    "filters": {
        "request_id": {"()": "vigil.requestid.RequestIdFilter"},
    },
    "formatters": {
        "verbose": {
            "format": "[{asctime}] {levelname} {name} [{request_id}] {message}",
            "style": "{",
        },
        "json": {"()": "vigil.jsonlog.JsonFormatter"},
    },
    "handlers": {
        "console": {
            "class": "logging.StreamHandler",
            "filters": ["request_id"],
            "formatter": (
                "json"
                if os.environ.get("VIGIL_LOG_FORMAT", "text").lower() == "json"
                else "verbose"
            ),
        },
    },
    "root": {
        "handlers": ["console"],
        "level": os.environ.get("DJANGO_LOG_LEVEL", "INFO"),
    },
    # Suppress chatty third-party loggers that otherwise flood syslog
    # via journald when the server runs as a systemd service.
    "loggers": {
        "urllib3": {"level": "WARNING", "propagate": True},
        "requests": {"level": "WARNING", "propagate": True},
        "django.db.backends": {"level": "WARNING", "propagate": True},
        "django_celery_beat": {"level": "WARNING", "propagate": True},
        "celery.beat": {"level": "WARNING", "propagate": True},
        "celery.worker": {"level": "WARNING", "propagate": True},
    },
}
