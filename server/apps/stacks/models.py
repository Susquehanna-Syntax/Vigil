"""Vigil-managed compose stacks (M11): the compose file and its .env, kept
in Vigil and deployed to one host by signed tasks.

Every save is a revision, so a bad edit can be rolled back to a version that
worked. The .env is Fernet-encrypted at rest (apps/hosts/crypto.py) and
never travels in a task: a deploy carries a one-time reference the agent
redeems over its own authenticated connection (EnvTicket, phase 09).
"""

import re
import uuid

from django.conf import settings
from django.db import models

from vigil.scoping import SiteScopedManager

#: A compose service name, as it may appear in a domain row.
_SERVICE_NAME_RE = re.compile(r"^[a-z0-9][a-z0-9_.-]{0,62}$")


class ManagedStack(models.Model):
    objects = SiteScopedManager(path="host__")

    id = models.UUIDField(primary_key=True, default=uuid.uuid4, editable=False)
    host = models.ForeignKey("hosts.Host", on_delete=models.CASCADE, related_name="managed_stacks")
    #: The compose project name — also the folder under /opt/vigil/stacks/.
    name = models.CharField(max_length=63)
    compose_yaml = models.TextField()
    env_encrypted = models.BinaryField(blank=True, default=b"")
    revision = models.PositiveIntegerField(default=1)
    #: The revision last sent to the host to deploy (pruning keeps it).
    deployed_revision = models.PositiveIntegerField(null=True, blank=True)
    #: Where the stack lives on the host: /opt/vigil/stacks/<name> for one
    #: Vigil created; the stack's own folder for an adopted one.
    working_dir = models.CharField(max_length=500, blank=True)
    adopted = models.BooleanField(default=False)
    #: The compose file's name in working_dir — compose.yaml for a stack Vigil
    #: created, the stack's own file name for an adopted one.
    compose_file = models.CharField(max_length=100, default="compose.yaml")
    #: What adoption found: {"match": [services], "recreate": [services]} — the
    #: services a deploy of this file would leave alone, and those it would
    #: recreate (their running config differs from the file's).
    adopt_report = models.JSONField(default=dict, blank=True)
    #: A stack whose compose file comes from a Git repository (2026.14.1).
    #: Blank = the compose file is edited in Vigil. Otherwise the repo is the
    #: source of truth: each pull that finds a new commit makes a revision
    #: recording that commit (StackRevision.git_commit), and the folder that
    #: holds the compose file is shipped to the host (SourceSnapshot) so
    #: ``build:`` contexts have their source. https:// or ssh only.
    git_url = models.CharField(max_length=500, blank=True)
    #: The branch to track; each deploy takes its latest commit.
    git_branch = models.CharField(max_length=200, blank=True, default="main")
    #: An exact commit (40 hex) or tag to hold the stack at instead. Blank =
    #: follow git_branch.
    git_pin = models.CharField(max_length=200, blank=True)
    #: The compose file's path inside the repo, e.g. deploy/compose.yaml. Its
    #: folder becomes the stack folder on the host.
    git_path = models.CharField(max_length=300, blank=True, default="compose.yaml")
    git_credential = models.ForeignKey("GitCredential", null=True, blank=True,
                                       on_delete=models.SET_NULL, related_name="stacks")
    created_by = models.ForeignKey(settings.AUTH_USER_MODEL, null=True, on_delete=models.SET_NULL,
                                   related_name="+")
    created_at = models.DateTimeField(auto_now_add=True)
    updated_at = models.DateTimeField(auto_now=True)

    class Meta:
        constraints = [models.UniqueConstraint(fields=("host", "name"), name="uniq_managed_stack")]
        ordering = ("name",)

    def __str__(self):
        return f"{self.name}@{self.host_id}"


class StackRevision(models.Model):
    stack = models.ForeignKey(ManagedStack, on_delete=models.CASCADE, related_name="revisions")
    number = models.PositiveIntegerField()
    compose_yaml = models.TextField()
    env_encrypted = models.BinaryField(blank=True, default=b"")
    note = models.CharField(max_length=200, blank=True)
    #: A name someone gave it ("before the 2.0 upgrade"). A named revision
    #: survives pruning by count; only deleting it by number removes it.
    name = models.CharField(max_length=80, blank=True, default="")
    #: The commit this revision's compose file came from (Git stacks only).
    git_commit = models.CharField(max_length=64, blank=True)
    created_by = models.ForeignKey(settings.AUTH_USER_MODEL, null=True, on_delete=models.SET_NULL,
                                   related_name="+")
    created_at = models.DateTimeField(auto_now_add=True)

    class Meta:
        constraints = [models.UniqueConstraint(fields=("stack", "number"), name="uniq_stack_revision")]
        ordering = ("-number",)


class DnsProviderCredential(models.Model):
    """A DNS provider token that lets the edge solve DNS-01 challenges (dom.2),
    encrypted at rest.

    Only the server ever decrypts it: the token travels solely inside the
    signed ``edge_apply`` task for the host that needs it, where the agent
    writes it into the 0600 env file Caddy reads (see ``edge.py``). It never
    enters a rendered config, a task result or a log.
    """

    objects = SiteScopedManager(field="site_id")

    class Provider(models.TextChoices):
        CLOUDFLARE = "cloudflare", "Cloudflare"
        ROUTE53 = "route53", "AWS Route 53"
        DIGITALOCEAN = "digitalocean", "DigitalOcean"
        HETZNER = "hetzner", "Hetzner"

    id = models.UUIDField(primary_key=True, default=uuid.uuid4, editable=False)
    #: business_sites.Site id as a plain UUID — Free never joins a Business
    #: table (see apps/statuspage/models.py). Null = global, every site sees it.
    site_id = models.UUIDField(null=True, blank=True)
    name = models.CharField(max_length=120)
    provider = models.CharField(max_length=20, choices=Provider.choices)
    #: api_token for the providers whose module takes one; empty for route53,
    #: which reads the standard AWS_* environment instead.
    token_encrypted = models.BinaryField(blank=True, default=b"")
    access_key_id = models.CharField(max_length=255, blank=True, default="")
    secret_access_key_encrypted = models.BinaryField(blank=True, default=b"")
    region = models.CharField(max_length=64, blank=True, default="")
    created_by = models.ForeignKey(settings.AUTH_USER_MODEL, null=True, on_delete=models.SET_NULL,
                                   related_name="+")
    created_at = models.DateTimeField(auto_now_add=True)

    class Meta:
        ordering = ("name",)

    def __str__(self):
        return f"dns-credential:{self.name} ({self.provider})"

    @property
    def token(self) -> str:
        from apps.hosts.crypto import decrypt_secret

        return decrypt_secret(bytes(self.token_encrypted))

    @property
    def secret_access_key(self) -> str:
        from apps.hosts.crypto import decrypt_secret

        return decrypt_secret(bytes(self.secret_access_key_encrypted))

    def clean(self):
        from django.core.exceptions import ValidationError

        errors = {}
        if self.provider not in self.Provider.values:
            errors["provider"] = f"{self.provider!r} is not a supported DNS provider"
        if self.provider == self.Provider.ROUTE53:
            if not self.access_key_id.strip() or not bytes(self.secret_access_key_encrypted):
                errors["secret_access_key"] = "route53 needs an access key id and a secret key"
            if bytes(self.token_encrypted):
                errors["token"] = "route53 uses the AWS keys, not an API token"
        elif not bytes(self.token_encrypted):
            errors["token"] = f"{self.provider} needs an API token"
        if errors:
            raise ValidationError(errors)


class StackDomain(models.Model):
    """One hostname routed to one service of a managed stack (dom.1).

    The rows are the source of truth for the host's edge proxy: the server
    renders them into a whole Caddy config on every change and hands it to
    the agent (``edge_apply``). A hostname is unique install-wide because two
    stacks answering one name would fight over the same Caddy route — with
    dom.2 the wildcard form of a name may exist beside the exact one, since
    Caddy serves the exact match first.
    """

    objects = SiteScopedManager(path="stack__host__")

    class TlsMode(models.TextChoices):
        #: Caddy's own automatic HTTPS: needs a public A record.
        HTTP01 = "http01", "HTTP-01 (public web)"
        #: Validate through the provider API — wildcards and LAN-only names.
        DNS01 = "dns01", "DNS-01 (provider API)"
        #: Caddy's built-in CA; browsers trust it only where its root is.
        INTERNAL = "internal", "Internal CA (LAN only)"

    id = models.UUIDField(primary_key=True, default=uuid.uuid4, editable=False)
    stack = models.ForeignKey(ManagedStack, on_delete=models.CASCADE, related_name="domains")
    #: The compose service this name routes to, inside the stack's file.
    service = models.CharField(max_length=63)
    #: The container port to dial — the service's own, not a published one.
    port = models.PositiveIntegerField()
    hostname = models.CharField(max_length=253)
    #: Optional path prefix ("docs" is stored "/docs"); blank routes the site root.
    path_prefix = models.CharField(max_length=200, blank=True, default="")
    #: Serve over HTTPS (Caddy's automatic certificates). Off = plain HTTP —
    #: the honest escape hatch for internal hosts a public CA will not sign.
    https = models.BooleanField(default=True)
    #: With HTTPS on, also answer :80 with a redirect here.
    redirect_http = models.BooleanField(default=False)
    tls_mode = models.CharField(max_length=8, choices=TlsMode.choices,
                                default=TlsMode.HTTP01)
    #: Issue ``*.hostname``; one certificate then covers every subdomain, and
    #: Caddy still prefers an exact route for names that have one of their own.
    wildcard = models.BooleanField(default=False)
    #: The provider token a DNS-01 route signs its challenges with. PROTECT:
    #: deleting it under a live route would silently change how it renews.
    dns_credential = models.ForeignKey(DnsProviderCredential, null=True, blank=True,
                                       on_delete=models.PROTECT, related_name="domains")
    #: Basic-auth users as ``[{"username", "hash"}]`` — bcrypt hashes only,
    #: the passwords are shown once at generation and never stored.
    basic_auth_users = models.JSONField(default=list, blank=True)
    #: CIDRs allowed to reach this route; empty allows everyone.
    ip_allowlist = models.JSONField(default=list, blank=True)
    #: Security-header preset toggles (see ``edge.HEADER_PRESETS``).
    headers = models.JSONField(default=dict, blank=True)
    #: Refuse request bodies above this many bytes; 0 lifts the limit.
    max_body_bytes = models.BigIntegerField(default=0)
    #: Status cache, refreshed whenever the domains are read: does the name
    #: resolve to this host yet? None = never checked.
    dns_ok = models.BooleanField(null=True, blank=True)
    #: What went wrong last time routes were applied to this host, if anything.
    last_error = models.CharField(max_length=500, blank=True, default="")
    created_at = models.DateTimeField(auto_now_add=True)
    updated_at = models.DateTimeField(auto_now=True)

    class Meta:
        constraints = [
            models.UniqueConstraint(fields=("hostname", "path_prefix", "wildcard"),
                                    name="uniq_stack_domain_route"),
        ]
        ordering = ("hostname", "path_prefix")

    def __str__(self):
        return self.hostname + (self.path_prefix or "")

    def clean(self):
        from django.core.exceptions import ValidationError

        from .edge import validate_hostname, validate_prefix
        from .validation import StackError

        errors = {}
        try:
            self.hostname = validate_hostname(self.hostname)
        except StackError as exc:
            errors["hostname"] = str(exc)
        try:
            self.path_prefix = validate_prefix(self.path_prefix)
        except StackError as exc:
            errors["path_prefix"] = str(exc)
        if not _SERVICE_NAME_RE.match(self.service or ""):
            errors["service"] = f"{self.service!r} is not a compose service name"
        if not isinstance(self.port, int) or not 1 <= (self.port or 0) <= 65535:
            errors["port"] = "port must be between 1 and 65535"
        if self.redirect_http and not self.https:
            errors["redirect_http"] = "redirect_http only means something with https on"
        if self.tls_mode not in self.TlsMode.values:
            errors["tls_mode"] = f"{self.tls_mode!r} is not a tls_mode"
        if self.wildcard and self.tls_mode == self.TlsMode.HTTP01:
            # HTTP-01 proves one exact name at a time; the wildcard form of a
            # name only ever comes out of a DNS-01 (or the internal CA).
            errors["wildcard"] = ("a wildcard certificate needs dns01 or internal — "
                                  "HTTP-01 validates one exact name at a time")
        if self.tls_mode == self.TlsMode.DNS01 and not self.dns_credential_id:
            errors["dns_credential"] = "a dns01 route needs a DNS provider credential"
        if self.tls_mode != self.TlsMode.HTTP01:
            # Both alternatives terminate TLS; asking for plain HTTP over a
            # certificate issuer would only render a confusing route.
            self.https = True
        if not isinstance(self.ip_allowlist, list) or not all(
                self._is_cidr(c) for c in self.ip_allowlist):
            errors["ip_allowlist"] = "ip_allowlist must be a list of CIDRs like 203.0.113.0/24"
        from .edge import HEADER_KEYS

        if (not isinstance(self.headers, dict)
                or not set(self.headers) <= set(HEADER_KEYS)
                or not all(isinstance(v, bool) for v in self.headers.values())):
            errors["headers"] = f"headers toggles must be booleans among {list(HEADER_KEYS)}"
        if isinstance(self.max_body_bytes, bool) or not isinstance(self.max_body_bytes, int) \
                or self.max_body_bytes < 0:
            errors["max_body_bytes"] = "max_body_bytes must be a number of bytes, 0 or more"
        if not isinstance(self.basic_auth_users, list) or not all(
                isinstance(u, dict) and isinstance(u.get("username"), str)
                and isinstance(u.get("hash"), str) and u["username"] and u["hash"]
                for u in self.basic_auth_users):
            errors["basic_auth_users"] = "basic_auth_users must be [{username, hash}] rows"
        if "hostname" not in errors and self.stack_id:
            # A name points at one host's address and holds one certificate,
            # so it may carry several path prefixes, but all on one host.
            elsewhere = (StackDomain.objects.filter(hostname=self.hostname)
                         .exclude(stack__host_id=self.stack.host_id).exclude(pk=self.pk))
            if elsewhere.exists():
                errors["hostname"] = (f"{self.hostname} is already routed on another host")
        if errors:
            raise ValidationError(errors)

    @staticmethod
    def _is_cidr(value) -> bool:
        import ipaddress

        if not isinstance(value, str):
            return False
        try:
            ipaddress.ip_network(value.strip(), strict=False)
        except ValueError:
            return False
        return True


class EnvTicket(models.Model):
    """A one-time reference to one revision's .env (M11).

    A deploy task carries only this id. The agent redeems it once, over its
    own authenticated connection, just before it writes the .env; after that,
    or after it expires, it is worthless. Task params are plaintext JSON —
    signing is not encryption — so the secrets themselves never ride in one.
    """

    TTL_HOURS = 24

    objects = SiteScopedManager(path="host__")

    id = models.UUIDField(primary_key=True, default=uuid.uuid4, editable=False)
    stack = models.ForeignKey(ManagedStack, on_delete=models.CASCADE, related_name="env_tickets")
    revision = models.PositiveIntegerField()
    host = models.ForeignKey("hosts.Host", on_delete=models.CASCADE, related_name="+")
    created_at = models.DateTimeField(auto_now_add=True)
    expires_at = models.DateTimeField()
    used_at = models.DateTimeField(null=True, blank=True)


class EdgeDnsTicket(models.Model):
    """A one-time reference to one host's DNS-01 provider tokens (dom.2).

    Like EnvTicket: the edge_apply task carries only this id, because task
    params are readable by anyone who can see the task. The agent redeems it
    once over its own authenticated connection and writes the tokens to the
    edge's 0600 env file. The map is sealed at rest like the credentials.
    """

    TTL_HOURS = 24

    objects = SiteScopedManager(path="host__")

    id = models.UUIDField(primary_key=True, default=uuid.uuid4, editable=False)
    host = models.ForeignKey("hosts.Host", on_delete=models.CASCADE, related_name="+")
    entries_encrypted = models.BinaryField(default=b"")
    created_at = models.DateTimeField(auto_now_add=True)
    expires_at = models.DateTimeField()
    used_at = models.DateTimeField(null=True, blank=True)


class AdoptTicket(models.Model):
    """A one-time slot for an agent to hand over an existing stack's files
    (M11) — over its own connection, because the .env holds secrets."""

    objects = SiteScopedManager(path="host__")

    TTL_HOURS = 24

    id = models.UUIDField(primary_key=True, default=uuid.uuid4, editable=False)
    host = models.ForeignKey("hosts.Host", on_delete=models.CASCADE, related_name="+")
    project = models.CharField(max_length=63)
    requested_by = models.ForeignKey(settings.AUTH_USER_MODEL, null=True, on_delete=models.SET_NULL,
                                     related_name="+")
    created_at = models.DateTimeField(auto_now_add=True)
    expires_at = models.DateTimeField()
    used_at = models.DateTimeField(null=True, blank=True)
    #: Why the files were refused, when they were (a compose file Vigil will
    #: not run, more than one compose file, …). Blank on success.
    error = models.CharField(max_length=500, blank=True)


class RegistryCredential(models.Model):
    """A private registry login (M11), encrypted at rest.

    Pulls through the engine API send it as X-Registry-Auth. An agent can
    fetch only the credentials for hosts this row covers — by tag, or every
    managed host when it names none — so one compromised host cannot read
    every registry password in the fleet.
    """

    objects = SiteScopedManager(field="site_id")

    id = models.UUIDField(primary_key=True, default=uuid.uuid4, editable=False)
    #: business_sites.Site id as a plain UUID — Free never joins a Business
    #: table (see apps/statuspage/models.py). Null = global, every site sees it.
    site_id = models.UUIDField(null=True, blank=True)
    #: The registry host as an image names it: ghcr.io, registry.example.com:5000.
    #: docker.io for Docker Hub.
    registry = models.CharField(max_length=255)
    username = models.CharField(max_length=255)
    password_encrypted = models.BinaryField()
    host_tags = models.JSONField(default=list, blank=True)
    created_by = models.ForeignKey(settings.AUTH_USER_MODEL, null=True, on_delete=models.SET_NULL,
                                   related_name="+")
    created_at = models.DateTimeField(auto_now_add=True)

    class Meta:
        ordering = ("registry",)


class GitCredential(models.Model):
    """How Vigil reaches a private Git repository (2026.14.1), encrypted at rest.

    Only the server ever uses it: the server fetches the repo and hands the
    host a packed copy, so no host holds a repository credential. ``token`` is
    an HTTPS access token (GitHub, GitLab, Gitea …) sent through GIT_ASKPASS,
    never on a command line; ``ssh_key`` is a deploy key, used only with the
    host keys pinned in ``known_hosts`` — an unknown or changed host key is
    refused, not trusted on first use.
    """

    objects = SiteScopedManager(field="site_id")

    class Kind(models.TextChoices):
        TOKEN = "token", "HTTPS token"
        SSH_KEY = "ssh_key", "SSH deploy key"

    id = models.UUIDField(primary_key=True, default=uuid.uuid4, editable=False)
    #: business_sites.Site id as a plain UUID — Free never joins a Business
    #: table (see apps/statuspage/models.py). Null = global, every site sees it.
    site_id = models.UUIDField(null=True, blank=True)
    name = models.CharField(max_length=120)
    kind = models.CharField(max_length=10, choices=Kind.choices)
    #: The one Git server this credential may be used with (github.com,
    #: gitea.lan). A stack pointed anywhere else is refused, so a credential
    #: cannot be handed to a server someone else runs.
    git_host = models.CharField(max_length=255, default="")
    #: For a token: the user name the host expects (x-access-token, oauth2 …).
    username = models.CharField(max_length=255, blank=True)
    secret_encrypted = models.BinaryField()
    #: For an SSH key: known_hosts lines for the Git server(s).
    known_hosts = models.TextField(blank=True)
    created_by = models.ForeignKey(settings.AUTH_USER_MODEL, null=True, on_delete=models.SET_NULL,
                                   related_name="+")
    created_at = models.DateTimeField(auto_now_add=True)

    class Meta:
        ordering = ("name",)

    def __str__(self):
        return f"git-credential:{self.name} ({self.kind})"


class SourceSnapshot(models.Model):
    """The packed folder of one Git revision (tar.gz of regular files only).

    Built once by the server at pull time; a deploy's signed task carries its
    sha256, so the host can tell it got exactly this archive. Kept small
    (gitsource.MAX_ARCHIVE_BYTES) and pruned to the last few per stack.
    """

    id = models.UUIDField(primary_key=True, default=uuid.uuid4, editable=False)
    stack = models.ForeignKey(ManagedStack, on_delete=models.CASCADE, related_name="snapshots")
    revision = models.PositiveIntegerField()
    commit = models.CharField(max_length=64)
    sha256 = models.CharField(max_length=64)
    size = models.PositiveIntegerField()
    data = models.BinaryField()
    created_at = models.DateTimeField(auto_now_add=True)

    class Meta:
        ordering = ("-created_at",)


class SourceTicket(models.Model):
    """A one-time reference to a SourceSnapshot for one deploy, like EnvTicket:
    redeemable once, by the stack's own host, before it expires."""

    objects = SiteScopedManager(path="host__", app="stacks")

    TTL_HOURS = 24

    id = models.UUIDField(primary_key=True, default=uuid.uuid4, editable=False)
    snapshot = models.ForeignKey(SourceSnapshot, on_delete=models.CASCADE, related_name="tickets")
    host = models.ForeignKey("hosts.Host", on_delete=models.CASCADE, related_name="+")
    created_at = models.DateTimeField(auto_now_add=True)
    expires_at = models.DateTimeField()
    used_at = models.DateTimeField(null=True, blank=True)


class ContainerUpdatePolicy(models.Model):
    """upd.1: keep some containers on the newest build of their tag — inside a
    maintenance window, and only as far as ``max_parallel`` at a time.

    The window is the patching window shape (policies.UpdatePolicy): cron
    fields say when it opens, window_hours how long it stays open. Exactly
    one target is set: a stack, a host (optionally narrowed by a container
    name pattern), or a host tag. ``notify`` never dispatches — it exists so
    the badge can say "watched, not touched"."""

    objects = SiteScopedManager(field="site_id")

    class Mode(models.TextChoices):
        NOTIFY = "notify", "Notify only"
        AUTO = "auto", "Auto-update"

    id = models.UUIDField(primary_key=True, default=uuid.uuid4, editable=False)
    name = models.CharField(max_length=120, unique=True)
    enabled = models.BooleanField(default=True)
    mode = models.CharField(max_length=10, choices=Mode.choices, default=Mode.AUTO)

    # -- target: exactly one of these three --
    stack = models.ForeignKey(ManagedStack, null=True, blank=True,
                              on_delete=models.CASCADE, related_name="update_policies")
    host = models.ForeignKey("hosts.Host", null=True, blank=True,
                             on_delete=models.CASCADE, related_name="update_policies")
    #: fnmatch pattern against container names; only with ``host``.
    container_pattern = models.CharField(max_length=200, blank=True, default="")
    #: Host tag; every host carrying it is a target.
    tag = models.CharField(max_length=120, blank=True, default="")
    #: business_sites.Site id as a plain UUID (Free never joins the Business
    #: table). Null = every site.
    site_id = models.UUIDField(null=True, blank=True)

    # -- the maintenance window, same fields as policies.UpdatePolicy --
    cron_minute = models.CharField(max_length=64, default="0")
    cron_hour = models.CharField(max_length=64, default="2")
    cron_dow = models.CharField(max_length=64, default="*")
    window_hours = models.PositiveSmallIntegerField(default=4)

    #: How long the new build gets to prove itself before a rollback.
    health_wait_seconds = models.PositiveSmallIntegerField(default=120)
    #: Updates in flight at once for this policy.
    max_parallel = models.PositiveSmallIntegerField(default=1)
    #: Container names this policy must never touch (fnmatch).
    exclude_patterns = models.JSONField(default=list, blank=True)

    created_by = models.ForeignKey(settings.AUTH_USER_MODEL, null=True,
                                   on_delete=models.SET_NULL, related_name="+")
    created_at = models.DateTimeField(auto_now_add=True)
    updated_at = models.DateTimeField(auto_now=True)

    class Meta:
        ordering = ("name",)

    def __str__(self) -> str:
        return f"container-update-policy:{self.name}"


class ContainerUpdateRun(models.Model):
    """One container's turn under a policy — the row the history lists read."""

    objects = SiteScopedManager(path="host__", app="stacks")

    class State(models.TextChoices):
        QUEUED = "queued", "Queued"
        RUNNING = "running", "Running"
        SUCCEEDED = "succeeded", "Succeeded"
        ROLLED_BACK = "rolled_back", "Rolled back"
        FAILED = "failed", "Failed"

    id = models.UUIDField(primary_key=True, default=uuid.uuid4, editable=False)
    policy = models.ForeignKey(ContainerUpdatePolicy, on_delete=models.CASCADE,
                               related_name="runs")
    host = models.ForeignKey("hosts.Host", on_delete=models.CASCADE,
                             related_name="container_update_runs")
    container = models.CharField(max_length=200)
    state = models.CharField(max_length=12, choices=State.choices, default=State.QUEUED)
    #: The signed task carrying the container_update step (once dispatched).
    task = models.ForeignKey("tasks.Task", null=True, blank=True,
                             on_delete=models.SET_NULL, related_name="+")
    old_image_digest = models.CharField(max_length=300, blank=True)
    new_image_digest = models.CharField(max_length=300, blank=True)
    #: The agent's step log — why a rollback happened, verbatim.
    log = models.TextField(blank=True)
    started_at = models.DateTimeField(null=True, blank=True)
    finished_at = models.DateTimeField(null=True, blank=True)
    created_at = models.DateTimeField(auto_now_add=True)

    class Meta:
        ordering = ("-created_at",)
        indexes = [models.Index(fields=["policy", "state"])]

    def __str__(self) -> str:
        return f"{self.container}:{self.state}"


class BackupStore(models.Model):
    """A named place backups go to: one S3 bucket and its login. Only a full
    admin may set it up, and nobody is shown the secret again."""

    id = models.UUIDField(primary_key=True, default=uuid.uuid4, editable=False)
    name = models.CharField(max_length=80, unique=True)
    s3_url = models.CharField(max_length=300)
    s3_bucket = models.CharField(max_length=120)
    s3_region = models.CharField(max_length=60, blank=True)
    s3_access_key = models.CharField(max_length=200, blank=True)
    s3_secret_encrypted = models.BinaryField(blank=True, default=b"")
    #: Whether the admins of every site may choose it, or only full admins.
    shared = models.BooleanField(default=True)
    created_by = models.ForeignKey(settings.AUTH_USER_MODEL, null=True,
                                   on_delete=models.SET_NULL, related_name="+")
    created_at = models.DateTimeField(auto_now_add=True)

    class Meta:
        ordering = ["name"]

    def __str__(self):
        return self.name


class VolumeBackupPolicy(models.Model):
    """What is backed up on one machine, when, and where to: folders of the machine
    itself, or the Docker volumes of one of its stacks (vbk.1)."""

    objects = SiteScopedManager(path="host__")

    id = models.UUIDField(primary_key=True, default=uuid.uuid4, editable=False)
    name = models.CharField(max_length=120, blank=True)
    host = models.ForeignKey("hosts.Host", on_delete=models.CASCADE,
                             related_name="backup_policies")
    #: Set for Docker volumes. A plan without one is about ``folders``.
    stack = models.ForeignKey(ManagedStack, null=True, blank=True, on_delete=models.CASCADE,
                              related_name="backup_policies")
    #: Full paths on the machine.
    folders = models.JSONField(default=list, blank=True)
    #: Names from the compose file's ``volumes:``. Empty: all the stack's own.
    volumes = models.JSONField(default=list, blank=True)
    cron = models.CharField(max_length=120, default="0 3 * * *")
    #: How many good backups to keep of each volume.
    retention = models.PositiveIntegerField(default=14)
    #: Empty: the storage Vigil's own backups go to.
    store = models.ForeignKey(BackupStore, null=True, blank=True, on_delete=models.PROTECT,
                              related_name="policies")
    #: One command inside one service, before and after:
    #: {"service": "db", "argv": ["pg_dump", "-f", "/data/dump"]}.
    pre_hook = models.JSONField(null=True, blank=True)
    post_hook = models.JSONField(null=True, blank=True)
    #: Stop the stack while its files are read, so that they belong together.
    stop_services = models.BooleanField(default=False)
    enabled = models.BooleanField(default=True)
    created_by = models.ForeignKey(settings.AUTH_USER_MODEL, null=True,
                                   on_delete=models.SET_NULL, related_name="+")
    created_at = models.DateTimeField(auto_now_add=True)
    updated_at = models.DateTimeField(auto_now=True)

    class Meta:
        ordering = ["created_at"]

    def __str__(self):
        return f"backups of {self.label}"

    def save(self, *args, **kwargs):
        if self.stack_id:
            self.host_id = self.stack.host_id
        super().save(*args, **kwargs)

    @property
    def label(self) -> str:
        """What people call it."""
        if self.name:
            return self.name
        return self.stack.name if self.stack_id else f"folders of {self.host.hostname}"


class VolumeJob(models.Model):
    """What a backup and a restore have in common: the agent's work on one volume,
    which the agent reports itself and not through the task that started it."""

    class State(models.TextChoices):
        PENDING = "pending", "Pending"
        RUNNING = "running", "Running"
        SUCCESS = "success", "Success"
        FAILED = "failed", "Failed"
        PRUNED = "pruned", "Pruned"

    OPEN = (State.PENDING, State.RUNNING)

    id = models.UUIDField(primary_key=True, default=uuid.uuid4, editable=False)
    task = models.ForeignKey("tasks.Task", null=True, on_delete=models.SET_NULL,
                             related_name="+")
    state = models.CharField(max_length=12, choices=State.choices, default=State.PENDING,
                             db_index=True)
    created_at = models.DateTimeField(auto_now_add=True)
    started_at = models.DateTimeField(null=True, blank=True)
    #: When the agent was last heard from about it.
    active_at = models.DateTimeField(null=True, blank=True)
    finished_at = models.DateTimeField(null=True, blank=True)
    error = models.TextField(blank=True)
    #: It worked, but something needs a look: a container that did not start again.
    warning = models.TextField(blank=True)

    class Meta:
        abstract = True
        ordering = ["-created_at", "-id"]


class VolumeBackup(VolumeJob):
    """One volume or folder, one attempt, and what is needed to open the file again."""

    objects = SiteScopedManager(path="policy__host__")

    policy = models.ForeignKey(VolumeBackupPolicy, on_delete=models.CASCADE,
                               related_name="backups")
    #: The volume's name in the compose file, or the folder's full path.
    volume = models.CharField(max_length=255)
    #: Where the file is. Kept here because the settings may point elsewhere later.
    s3_url = models.CharField(max_length=300)
    s3_bucket = models.CharField(max_length=120)
    s3_region = models.CharField(max_length=60, blank=True)
    object_key = models.CharField(max_length=500)
    upload_id = models.CharField(max_length=1100, blank=True)
    #: The size and checksum of the encrypted file.
    size = models.BigIntegerField(null=True, blank=True)
    sha256 = models.CharField(max_length=64, blank=True)
    #: The file's own AES key, sealed. Without it the file cannot be opened.
    key_encrypted = models.BinaryField()


class VolumeRestore(VolumeJob):
    """One backup written back, in place or to a new volume (vbk.2)."""

    objects = SiteScopedManager(path="backup__policy__host__")

    backup = models.ForeignKey(VolumeBackup, on_delete=models.CASCADE, related_name="restores")
    in_place = models.BooleanField(default=False)
    #: The volume or folder it went to, as the host names it.
    target = models.CharField(max_length=255, blank=True)
    requested_by = models.ForeignKey(settings.AUTH_USER_MODEL, null=True,
                                     on_delete=models.SET_NULL, related_name="+")
