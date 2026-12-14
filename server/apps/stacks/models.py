"""Vigil-managed compose stacks (M11): the compose file and its .env, kept
in Vigil and deployed to one host by signed tasks.

Every save is a revision, so a bad edit can be rolled back to a version that
worked. The .env is Fernet-encrypted at rest (apps/hosts/crypto.py) and
never travels in a task: a deploy carries a one-time reference the agent
redeems over its own authenticated connection (EnvTicket, phase 09).
"""

import uuid

from django.conf import settings
from django.db import models

from vigil.scoping import SiteScopedManager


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
