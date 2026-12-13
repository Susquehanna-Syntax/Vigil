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


class StackDomain(models.Model):
    """One hostname routed to one service of a managed stack (dom.1).

    The rows are the source of truth for the host's edge proxy: the server
    renders them into a whole Caddy config on every change and hands it to
    the agent (``edge_apply``). A hostname is unique install-wide because two
    stacks answering one name would fight over the same Caddy route.
    """

    objects = SiteScopedManager(path="stack__host__")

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
    #: Status cache, refreshed whenever the domains are read: does the name
    #: resolve to this host yet? None = never checked.
    dns_ok = models.BooleanField(null=True, blank=True)
    #: What went wrong last time routes were applied to this host, if anything.
    last_error = models.CharField(max_length=500, blank=True, default="")
    created_at = models.DateTimeField(auto_now_add=True)
    updated_at = models.DateTimeField(auto_now=True)

    class Meta:
        constraints = [
            models.UniqueConstraint(fields=("hostname", "path_prefix"),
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
        if "hostname" not in errors and self.stack_id:
            # A name points at one host's address and holds one certificate,
            # so it may carry several path prefixes, but all on one host.
            elsewhere = (StackDomain.objects.filter(hostname=self.hostname)
                         .exclude(stack__host_id=self.stack.host_id).exclude(pk=self.pk))
            if elsewhere.exists():
                errors["hostname"] = (f"{self.hostname} is already routed on another host")
        if errors:
            raise ValidationError(errors)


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
