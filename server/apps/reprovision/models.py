"""Remote OS reprovisioning. See docs/reprovisioning.md.

The job state machine outlives the tasks it dispatches: a rebuild has the
agent vanish for ~40 minutes and return as a different operating system,
which the request/response Task model cannot express.
"""
import uuid

from django.conf import settings
from django.db import models
from django.utils.timezone import now as _now

from apps.hosts.models import Host, TagRowSyncMixin
from vigil.scoping import SiteScopedManager


class OSImage(models.Model):
    """A catalog entry.

    The ISO is discarded after import (§6) — the extracted tree and the
    kernel/initrd pair are what get served; the digest is the record that the
    bytes were what they claimed to be.
    """

    class Family(models.TextChoices):
        UBUNTU = "ubuntu", "Ubuntu"
        DEBIAN = "debian", "Debian"
        RHEL = "rhel", "RHEL family"

    class Status(models.TextChoices):
        DOWNLOADING = "downloading", "Downloading"
        IMPORTING = "importing", "Importing"
        READY = "ready", "Ready"
        FAILED = "failed", "Failed"

    id = models.UUIDField(primary_key=True, default=uuid.uuid4, editable=False)
    name = models.CharField(max_length=160)
    os_family = models.CharField(max_length=16, choices=Family.choices)
    version = models.CharField(max_length=40)
    architecture = models.CharField(max_length=32, default="x86_64")
    sha256 = models.CharField(max_length=64)
    size_bytes = models.BigIntegerField(default=0)
    status = models.CharField(max_length=12, choices=Status.choices,
                              default=Status.IMPORTING)
    import_error = models.TextField(blank=True)
    kernel_path = models.CharField(max_length=512, blank=True)
    initrd_path = models.CharField(max_length=512, blank=True)
    tree_path = models.CharField(max_length=512, blank=True)
    # Set when the image was pulled rather than uploaded. Kept so the library
    # can show where an image came from, and so a failed pull can be retried
    # without the operator re-finding the URL.
    source_url = models.URLField(blank=True, default="", max_length=1000)
    bytes_downloaded = models.BigIntegerField(default=0)
    #: When a download or import last showed signs of life: set on entering
    #: DOWNLOADING or IMPORTING and on every progress write. The stall sweep
    #: (fetcher.sweep_stalled_images) fails a row that stops moving, which is
    #: what a worker restart mid-job looks like from here.
    progress_at = models.DateTimeField(null=True, blank=True)
    created_by = models.ForeignKey(settings.AUTH_USER_MODEL, null=True,
                                   on_delete=models.SET_NULL,
                                   related_name="os_images")
    created_at = models.DateTimeField(auto_now_add=True)

    IN_PROGRESS = (Status.DOWNLOADING, Status.IMPORTING)

    class Meta:
        ordering = ["os_family", "-version"]

    def __str__(self):
        return f"{self.name} ({self.architecture})"

    def save(self, *args, **kwargs):
        # Every way a row enters DOWNLOADING or IMPORTING goes through save(),
        # so stamping here covers new pulls, uploads and in-place retries
        # without each caller remembering to.
        if self.status in self.IN_PROGRESS:
            update_fields = kwargs.get("update_fields")
            if update_fields is None or "status" in update_fields:
                self.progress_at = _now()
                if update_fields is not None:
                    kwargs["update_fields"] = {*update_fields, "progress_at"}
        super().save(*args, **kwargs)


class InstallProfile(TagRowSyncMixin, models.Model):
    """Typed settings for an image, plus a verbatim escape hatch (§6)."""

    objects = SiteScopedManager(field="site_id")

    tag_sync_fields = [("completion_tags", "completion_tag_rows")]

    class NetworkMode(models.TextChoices):
        DHCP = "dhcp", "DHCP"
        STATIC = "static", "Static"

    id = models.UUIDField(primary_key=True, default=uuid.uuid4, editable=False)
    #: business_sites.Site id as a plain UUID — Free never joins a Business
    #: table (see apps/statuspage/models.py). Null = global, every site sees it.
    site_id = models.UUIDField(null=True, blank=True)
    name = models.CharField(max_length=120)
    image = models.ForeignKey(OSImage, on_delete=models.CASCADE,
                              related_name="profiles")
    disk_target = models.CharField(max_length=120)
    partition_scheme = models.CharField(max_length=40, default="lvm")
    filesystem = models.CharField(max_length=20, default="ext4")
    network_mode = models.CharField(max_length=10, choices=NetworkMode.choices,
                                    default=NetworkMode.DHCP)
    static_address = models.CharField(max_length=64, blank=True)
    gateway = models.CharField(max_length=64, blank=True)
    dns = models.CharField(max_length=160, blank=True)
    timezone = models.CharField(max_length=64, default="UTC")
    locale = models.CharField(max_length=32, default="en_US.UTF-8")
    keyboard = models.CharField(max_length=32, default="us")
    admin_username = models.CharField(max_length=64)
    # Crypt hash of the admin password — never plaintext, and the answer file
    # only ever carries the hash (§4.2). Encrypted at rest on top of that.
    admin_password_encrypted = models.BinaryField(blank=True, default=b"")
    ssh_authorized_keys = models.TextField(blank=True)
    extra_packages = models.JSONField(default=list, blank=True)
    raw_append = models.TextField(blank=True)
    # Tags applied to the host once a rebuild using this profile finishes and
    # the machine checks back in. RebuildJob.completion_tag is the one-off
    # equivalent typed into a single ceremony; this is the standing one, so
    # "every box built from this profile is role:web" is stated once.
    #
    # Read at completion rather than snapshotted onto the job, matching how
    # post_playbook already behaves: editing the profile mid-rebuild changes
    # what lands. The window is one rebuild and the effect is a tag.
    completion_tags = models.JSONField(default=list, blank=True)
    #: Row-backed mirror of ``completion_tags`` — see Host.tag_rows.
    completion_tag_rows = models.ManyToManyField("hosts.Tag", blank=True,
                                                 related_name="install_profiles")
    #: The agent settings a rebuilt machine installs with (QA-62). Null means
    #: the installer's own defaults, exactly as before this existed.
    agent_profile = models.ForeignKey("agentprofiles.AgentProfile", null=True,
                                      blank=True, on_delete=models.SET_NULL,
                                      related_name="install_profiles")
    deadline_minutes = models.IntegerField(default=60)
    created_by = models.ForeignKey(settings.AUTH_USER_MODEL, null=True,
                                   on_delete=models.SET_NULL,
                                   related_name="install_profiles")
    created_at = models.DateTimeField(auto_now_add=True)

    class Meta:
        ordering = ["name"]

    def __str__(self):
        return self.name


class RebuildJob(models.Model):
    """One host, one rebuild. See §3.3 for the state machine."""

    objects = SiteScopedManager(path="host__", app="reprovision")

    class State(models.TextChoices):
        PENDING = "pending", "Pending"
        STAGING = "staging", "Staging"
        STAGED = "staged", "Staged"
        REBOOTING = "rebooting", "Rebooting"
        INSTALLING = "installing", "Installing"
        ENROLLING = "enrolling", "Enrolling"
        COMPLETED = "completed", "Completed"
        FAILED = "failed", "Failed"
        ABORTED = "aborted", "Aborted"
        TIMED_OUT = "timed_out", "Timed out"

    #: States from which nothing further happens.
    TERMINAL_STATES = frozenset({"completed", "failed", "aborted", "timed_out"})

    #: States in which the answer file is servable (§4.2). Outside this the
    #: URL 404s, including after the job completes.
    ANSWER_SERVABLE_STATES = frozenset({"rebooting", "installing"})

    id = models.UUIDField(primary_key=True, default=uuid.uuid4, editable=False)
    host = models.ForeignKey(Host, on_delete=models.CASCADE,
                             related_name="rebuild_jobs")
    # PROTECT, not CASCADE: deleting an image or profile mid-rebuild would
    # strand an installer that is already wiping a disk.
    image = models.ForeignKey(OSImage, on_delete=models.PROTECT,
                              related_name="jobs")
    profile = models.ForeignKey(InstallProfile, on_delete=models.PROTECT,
                                related_name="jobs")
    requested_by = models.ForeignKey(settings.AUTH_USER_MODEL, null=True,
                                     on_delete=models.SET_NULL,
                                     related_name="rebuild_jobs")
    requested_at = models.DateTimeField(auto_now_add=True)
    confirmed_ip = models.GenericIPAddressField(null=True, blank=True)

    state = models.CharField(max_length=12, choices=State.choices,
                             default=State.PENDING)
    state_changed_at = models.DateTimeField(auto_now_add=True)
    deadline = models.DateTimeField()
    failure_reason = models.TextField(blank=True)

    # Tokens are stored hashed only (§4.2): a database read must not yield a
    # usable credential. 256-bit random values, so a plain SHA-256 is right —
    # there is nothing to brute-force and no need for a slow KDF.
    answer_token_hash = models.CharField(max_length=64, db_index=True, blank=True)
    answer_fetched_at = models.DateTimeField(null=True, blank=True)
    answer_fetch_ip = models.GenericIPAddressField(null=True, blank=True)
    enroll_token_hash = models.CharField(max_length=64, db_index=True, blank=True)
    enroll_consumed_at = models.DateTimeField(null=True, blank=True)

    preflight = models.JSONField(default=dict, blank=True)
    completion_tag = models.CharField(max_length=120, blank=True)
    #: Row-backed mirror of the singular ``completion_tag``. A FK, not an M2M —
    #: a job carries at most one one-off tag.
    completion_tag_row = models.ForeignKey(
        "hosts.Tag", null=True, blank=True, on_delete=models.SET_NULL,
        related_name="rebuild_jobs")
    post_playbook = models.ForeignKey(
        "baselines.Playbook", null=True, blank=True,
        on_delete=models.SET_NULL, related_name="rebuild_jobs")
    post_run = models.ForeignKey(
        "tasks.TaskRun", null=True, blank=True,
        on_delete=models.SET_NULL, related_name="rebuild_jobs")

    class Meta:
        ordering = ["-requested_at"]

    def __str__(self):
        return f"rebuild {self.host.hostname} → {self.image.name} [{self.state}]"

    @property
    def is_terminal(self) -> bool:
        return self.state in self.TERMINAL_STATES
