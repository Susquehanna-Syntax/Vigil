import base64
import binascii
import hashlib
import re
import uuid

from django.conf import settings
from django.db import models
from django.utils import timezone

from vigil.scoping import SiteScopedManager

#: Agent tokens are kept as a SHA-256, never in the clear: a database dump must
#: not hand out a working credential for every machine (architect review,
#: 2026-10-08). The hex part doubles as the agent fingerprint that v2 task
#: signatures bind to (vigil/signing.py), since the agent hashes its own token.
TOKEN_PREFIX = "sha256$"
#: The shape a token presented at registration or enrolment must have.
TOKEN_RE = re.compile(r"^[A-Za-z0-9_-]{16,128}$")


def hash_agent_token(raw: str) -> str:
    """The stored form of a plaintext token. Always hashes: a caller holding a
    stored value must not be able to present it as if it were the token."""
    return TOKEN_PREFIX + hashlib.sha256(str(raw).encode()).hexdigest()


def agent_key_id(public_key_b64: str) -> str:
    """The short id of an agent's Ed25519 public key (issue #66): first 16 hex
    of SHA-256 over the raw 32 bytes, or "" when this is not a base64 32-byte
    key.

    Must match `agent/vigil_agent/agentkey.py:key_id` — an agent names the key
    it signed with by this id, so a disagreement is an unverifiable request.
    Empty rather than raised for anything that is not a key: the caller decides
    what to do with one it cannot identify instead of storing a guess.
    """
    raw = parse_agent_pubkey(public_key_b64)
    if raw is None:
        return ""
    return hashlib.sha256(raw).hexdigest()[:16]


def parse_agent_pubkey(public_key_b64: str) -> bytes | None:
    """The 32 raw key bytes behind a base64 agent public key, or None.

    Registration carries this from an unauthenticated caller, so it is checked
    on the way in: what the views store is always exactly 32 bytes' base64.
    """
    if not isinstance(public_key_b64, str):
        return None
    try:
        raw = base64.b64decode(public_key_b64, validate=True)
    except (binascii.Error, ValueError):
        return None
    return raw if len(raw) == 32 else None


class HostManager(SiteScopedManager):
    """Hosts, narrowed to the active site scope (vigil/scoping.py)."""

    def by_token(self, raw: str):
        """Hosts whose token is *raw* (the plaintext an agent presents)."""
        return self.filter(agent_token=hash_agent_token(raw))

    def by_fingerprint(self, fingerprint: str):
        """Hosts whose token has this SHA-256. A name, not a credential: the
        caller must still check a signature."""
        return self.filter(agent_token=TOKEN_PREFIX + fingerprint)


class Host(models.Model):
    objects = HostManager(app="hosts")

    class Status(models.TextChoices):
        PENDING = "pending", "Pending Enrollment"
        ONLINE = "online", "Online"
        OFFLINE = "offline", "Offline"
        REJECTED = "rejected", "Rejected"

    class Mode(models.TextChoices):
        MONITOR = "monitor", "Monitor"
        MANAGED = "managed", "Managed"
        FULL_CONTROL = "full_control", "Full Control"

    id = models.UUIDField(primary_key=True, default=uuid.uuid4, editable=False)
    hostname = models.CharField(max_length=255)
    os = models.CharField(max_length=100, blank=True)
    kernel = models.CharField(max_length=100, blank=True)
    ip_address = models.GenericIPAddressField(blank=True, null=True)
    agent_token = models.CharField(max_length=255, unique=True, db_index=True)
    # A stable per-machine id (systemd machine-id / Windows MachineGuid / macOS
    # IOPlatformUUID) reported by the agent. Not unique and not a credential: it
    # identifies the machine well enough to spot a re-enrolment of a host we
    # already have, which an admin then confirms. Empty when the platform gives none.
    machine_id = models.CharField(max_length=200, blank=True, default="", db_index=True)
    status = models.CharField(max_length=20, choices=Status.choices, default=Status.PENDING)
    mode = models.CharField(max_length=20, choices=Mode.choices, default=Mode.MONITOR)
    tags = models.JSONField(default=list, blank=True)
    #: Row-backed mirror of ``tags``. Populated alongside the strings during
    #: the migration to database-defined tags; the strings stay authoritative
    #: until the switch-over, and a consistency test asserts the two agree.
    tag_rows = models.ManyToManyField("hosts.Tag", blank=True, related_name="hosts")

    #: (string field, row relation) pairs kept in step on save.
    tag_sync_fields = [("tags", "tag_rows")]

    def save(self, *args, **kwargs):
        # A plaintext token set anywhere (registration, enrolment, tests) is
        # stored hashed; one that already is stays as it is.
        if self.agent_token and not self.agent_token.startswith(TOKEN_PREFIX):
            # The plaintext stays on this in-memory instance only (never stored,
            # never read by the server) so whoever just set it, a test or an
            # enrolment flow, can still hand it to the agent.
            self.raw_agent_token = self.agent_token
            self.agent_token = hash_agent_token(self.agent_token)
        super().save(*args, **kwargs)
        # Defined below this class, hence the local import.
        for string_field, relation in self.tag_sync_fields:
            sync_tag_rows(self, string_field, relation)
    @property
    def token_fingerprint(self) -> str:
        """SHA-256 hex of the agent's token: what a v2 signature binds to."""
        return self.agent_token[len(TOKEN_PREFIX):] if self.agent_token.startswith(TOKEN_PREFIX) else ""

    agent_version = models.CharField(max_length=50, blank=True, default="")
    #: Task-language features the agent said it understands at check-in.
    #: The server refuses to hand a task to a host that lacks a feature the
    #: task needs — a pre-`relevant:` agent would ignore the block and run
    #: the fix on every host.
    agent_features = models.JSONField(default=list, blank=True)
    #: Where the agent's log tails stopped, per source, as last reported at
    #: log ingest (apps.logs): {"journald": "s=…:i=…", "syslog": "/var/log/x+n"}.
    #: Server stores it verbatim and hands it back at check-in time, so a
    #: restart resumes instead of re-reading.
    log_cursors = models.JSONField(default=dict, blank=True)
    #: The ship window the server last metered for this host (apps.logs):
    #: {"minute": "YYYYMMDDTHHMM", "sent": n, "dropped": m}. Null until
    #: the agent's first delivery.
    log_ship_state = models.JSONField(null=True, blank=True)
    # The agent's mode allowlist as it last reported it (M7): None until an
    # agent new enough to report it checks in — unknown, which is not "refuses".
    agent_allowlist = models.JSONField(null=True, blank=True)
    agent_allow_reprovision = models.BooleanField(default=False)
    # lock.1b: the same local opt-in for the lost-device actions. Written only
    # by the agent's check-in, like every other allow_* flag.
    agent_allow_device_lock = models.BooleanField(default=False)
    agent_allow_device_wipe = models.BooleanField(default=False)
    # QA-56: what the agent opted into on its own machine. Only the agent's
    # check-in writes these, so the dashboard can never open a shell on a host
    # whose operator did not turn the feature on locally.
    agent_allow_remote_shell = models.BooleanField(default=False)
    agent_allow_remote_desktop = models.BooleanField(default=False)
    # esc.1b: the same local opt-in for recovery-key escrow (agent.yml
    # allow_recovery_escrow). Written only from the agent's check-in.
    agent_allow_recovery_escrow = models.BooleanField(default=False)
    #: agent.yml's allow_local_admin, written only from the agent's check-in.
    agent_allow_local_admin = models.BooleanField(default=False)
    #: agent.yml's allow_baseline_enforce, likewise.
    agent_allow_baseline_enforce = models.BooleanField(default=False)
    # Whether the agent's process runs as root, as it last reported it (QA-08):
    # None until an agent new enough to report it checks in.
    agent_runs_as_root = models.BooleanField(null=True, blank=True)
    # Whether this agent's own agent.yml says ``poller: true`` (S9): written only
    # from the agent's check-in, never by the dashboard, like agent_allow_remote_shell.
    agent_poller = models.BooleanField(default=False)
    #: How this agent's last self-update ended, as the agent reported it
    #: (sprint M8): {"state": "confirmed" | "rolled_back" | "not_applied",
    #: "from_version", "to_version", "running", "reason", "at"}. Null until an
    #: agent with the update guard reports one. A rollback stays here until a
    #: later update is confirmed, so a failed agent release is still visible
    #: after the host is healthy again.
    agent_update = models.JSONField(null=True, blank=True)
    last_checkin = models.DateTimeField(null=True, blank=True)
    #: The next task-signing key this agent holds (sprint M3 phase 3): the
    #: public key it reported as ``key_ack``, which it accepts only after
    #: checking the server's rotation statement with the key it already
    #: trusts. ``manage.py signing_key rotate`` waits until every recently
    #: seen approved host has acknowledged. Blank until it has one.
    signing_key_ack = models.CharField(max_length=64, blank=True, default="")
    # ── Per-agent Ed25519 key (issue #66) ────────────────────────────────────
    #: The host's own public key, standard base64 of the raw 32 bytes. Empty
    #: for an agent too old to have one. Never in an API response: id and
    #: registered-at are what an admin needs (66.7).
    agent_pubkey = models.CharField(max_length=100, blank=True, default="")
    #: Whether a check-in may still enrol this host's first key (issue #66).
    #: The first accepted key shuts it. Revoking a key leaves it shut until an
    #: admin opens it again (apps.hosts.agent_keys).
    agent_key_enrol_open = models.BooleanField(default=True)
    #: `agent_key_id(agent_pubkey)`, stored so a signature's kid can be looked
    #: up without decoding the key on every request. Blank with no key.
    agent_key_id = models.CharField(max_length=16, blank=True, default="", db_index=True)
    #: When the key on file arrived. Null with no key.
    agent_key_registered_at = models.DateTimeField(null=True, blank=True)
    #: An admin asked for a new key: the agent is told at check-in, and only
    #: while this is set may a signed check-in replace the key on file.
    agent_key_rotation_due = models.BooleanField(default=False)
    #: Ids of this host's revoked keys, which are never accepted again.
    agent_keys_revoked = models.JSONField(default=list, blank=True)
    #: Which relay this host last checked in through (QA-52). Null means the
    #: dashboard itself — the built-in relay.
    last_relay = models.ForeignKey("relays.Relay", null=True, blank=True,
                                   on_delete=models.SET_NULL, related_name="+")
    #: The host this one sits behind: a switch, firewall or hypervisor. While
    #: it is offline this host's offline alert is created but not sent, so one
    #: outage is one page (apps.alerts.tasks). Same site only; no loops.
    depends_on = models.ForeignKey("self", null=True, blank=True,
                                   on_delete=models.SET_NULL, related_name="dependents")
    #: What this machine is missing, as the agent last counted it:
    #: {"pending", "critical", "important", "reboot_required"}. Null means no
    #: agent has ever counted — not Windows, too old to report, or the scan
    #: failed — which is a different thing from zero and displayed differently.
    windows_updates = models.JSONField(null=True, blank=True)
    #: Container engines the agent found (M11):
    #: [{"kind": "docker"|"podman", "version", "api_version", "rootless", "uid"?}].
    #: Null until an agent reports; [] is never stored (no engine = absent key).
    container_engines = models.JSONField(null=True, blank=True)
    windows_updates_at = models.DateTimeField(null=True, blank=True)

    #: Antivirus, disk encryption and local administrators as the agent last
    #: probed them (103.1): {"av"?, "encryption"?, "local_admins"?}. Null
    #: means never reported, which the UI shows as "not reported" — never as
    #: compliant or failed. A section an agent omits keeps its previous value,
    #: so a macOS host does not erase its last AV report by existing.
    security_posture = models.JSONField(null=True, blank=True)
    security_posture_at = models.DateTimeField(null=True, blank=True)

    #: Disk health and RAID state as the agent last read them (102.1); the shape
    #: is apps.hosts.storage_health's. Null = never reported, which is not healthy.
    storage_health = models.JSONField(null=True, blank=True)
    storage_health_at = models.DateTimeField(null=True, blank=True)

    #: When the agent last sent a docker_containers payload — including an
    #: empty one. Distinguishes "this host currently runs no containers" from
    #: "this agent does not report docker", which look identical in the
    #: container table and decide whether a container alert may be resolved.
    docker_snapshot_at = models.DateTimeField(null=True, blank=True)
    # Alert suppression window. A rebuild takes ~40 minutes, and without this
    # the first one pages everyone and teaches people to ignore the alerts.
    # Set by RebuildJob entering REBOOTING, cleared on every terminal state.
    maintenance_until = models.DateTimeField(null=True, blank=True)
    # Agent-reported "a reboot is pending" (e.g. after installing updates).
    # An absent check-in field means the agent is too old to report it, so
    # the checkin ingest only writes this when the key is present.
    reboot_required = models.BooleanField(default=False)
    created_at = models.DateTimeField(auto_now_add=True)
    updated_at = models.DateTimeField(auto_now=True)

    class Meta:
        ordering = ["hostname"]

    def __str__(self):
        return f"{self.hostname} ({self.status})"

    def agent_requests_pq(self) -> bool:
        """Whether to sign this host's payloads with ML-DSA too (pq.3).

        The answer is what the agent last said it understands, so a wake ticket —
        minted away from any check-in view — can honour the same rule the lists
        do. ``signed_v2`` is required alongside: a v1 payload has no dispatch time
        or agent identity to sign twice, exactly as at check-in."""
        features = self.agent_features or []
        return "signed_pq" in features and "signed_v2" in features


class ADConfig(models.Model):
    """LDAP / Active Directory connection settings for fleet import.

    A singleton in practice — only one AD source per Vigil instance — but
    modelled as a regular row so admins can disable without deleting. The
    bind password is stored using Django's symmetric encryption (Fernet)
    keyed off SECRET_KEY; see ``encrypt_secret`` / ``decrypt_secret``.
    """

    ldap_url = models.CharField(max_length=512, blank=True)
    bind_dn = models.CharField(max_length=512, blank=True)
    bind_password_encrypted = models.BinaryField(blank=True, default=b"")
    base_dn = models.CharField(max_length=512, blank=True)
    computer_ou = models.CharField(max_length=512, blank=True)
    enabled = models.BooleanField(default=False)
    last_sync = models.DateTimeField(null=True, blank=True)
    last_sync_status = models.CharField(max_length=255, blank=True)
    created_at = models.DateTimeField(auto_now_add=True)
    updated_at = models.DateTimeField(auto_now=True)

    def __str__(self):
        return f"AD: {self.ldap_url or 'unset'}"


class TransportAck(models.Model):
    """A standing acknowledgement that this instance is served over plain HTTP.

    Singleton (pk=1). Vigil hands out secrets that only TLS protects — the
    rebuild answer file carries an admin password hash, SSH keys and an
    enrolment token — so the rebuild ceremony refuses to proceed on plain HTTP
    unless someone says they understand that. Ticking that box inside every
    rebuild made the acknowledgement part of the ceremony, where it reads as
    another box to clear rather than a decision about the instance. Recorded
    here instead: made once, by a named admin, visible in Settings, and
    revocable.

    Who and when are kept because this records a deliberate downgrade of the
    instance's security posture, and "who agreed to this" is the question
    asked afterwards.
    """

    acknowledged = models.BooleanField(default=False)
    acknowledged_by = models.ForeignKey(
        settings.AUTH_USER_MODEL, null=True, blank=True,
        on_delete=models.SET_NULL, related_name="+")
    acknowledged_at = models.DateTimeField(null=True, blank=True)

    @classmethod
    def load(cls):
        obj, _ = cls.objects.get_or_create(pk=1)
        return obj

    def save(self, *args, **kwargs):
        self.pk = 1
        super().save(*args, **kwargs)

    def __str__(self):
        return f"plaintext transport acknowledged: {self.acknowledged}"


class HostAccount(models.Model):
    """One local account as last reported by a host agent.

    A report replaces the host's rows wholesale. ``uid`` is a string because
    Linux reports numeric ids while Windows reports a SID. ``keys`` normally
    holds a list of fingerprint/comment objects; an unreadable authorized_keys
    file is represented by ``{"items": [], "unreadable": true}`` so that state
    is not confused with an empty file.
    """

    objects = SiteScopedManager(path="host__", app="inventory")

    host = models.ForeignKey(Host, on_delete=models.CASCADE, related_name="accounts")
    name = models.CharField(max_length=255)
    uid = models.CharField(max_length=128)
    admin = models.BooleanField(default=False)
    disabled = models.BooleanField(null=True, blank=True, default=None)
    shell = models.CharField(max_length=255, blank=True)
    last_login = models.DateTimeField(null=True, blank=True)
    keys = models.JSONField(default=list, blank=True)
    reported_at = models.DateTimeField(default=timezone.now)

    class Meta:
        constraints = [
            models.UniqueConstraint(fields=["host", "name"], name="host_account_once"),
        ]
        indexes = [
            models.Index(fields=["name"]),
            models.Index(fields=["admin"]),
        ]

    def __str__(self):
        return f"{self.name} on {self.host.hostname}"


class HostInventory(models.Model):
    """Hardware inventory snapshot for a host.

    Populated by the agent on a slow cadence (hourly by default) since
    hardware changes infrequently. ``custom_columns`` is a free-form bag of
    values populated by tasks marked ``collect:`` in their YAML — those
    appear as additional columns on the Inventory page.
    """

    objects = SiteScopedManager(path="host__", app="inventory")

    host = models.OneToOneField(Host, on_delete=models.CASCADE, related_name="inventory")
    mac_addresses = models.JSONField(default=dict, blank=True)
    ram_total_bytes = models.BigIntegerField(null=True, blank=True)
    cpu_model = models.CharField(max_length=255, blank=True)
    cpu_cores = models.IntegerField(null=True, blank=True)
    service_tag = models.CharField(max_length=120, blank=True)
    manufacturer = models.CharField(max_length=120, blank=True)
    model_name = models.CharField(max_length=160, blank=True)
    os_name = models.CharField(max_length=200, blank=True)
    os_version = models.CharField(max_length=120, blank=True)
    kernel_version = models.CharField(max_length=120, blank=True)
    architecture = models.CharField(max_length=32, blank=True)
    uptime_seconds = models.BigIntegerField(null=True, blank=True)
    last_logged_user = models.CharField(max_length=120, blank=True)
    bios_version = models.CharField(max_length=120, blank=True)
    bios_date = models.CharField(max_length=50, blank=True)
    system_timezone = models.CharField(max_length=80, blank=True)
    disks = models.JSONField(default=list, blank=True)
    #: [{name, mac, ipv4, prefix, broadcast}] — per-interface addressing for
    #: Wake-on-LAN (2027.1 wol.1a): the server matches a sleeping host's last
    #: known subnet against these rows to pick an online peer that can reach it.
    interfaces = models.JSONField(default=list, blank=True)
    custom_columns = models.JSONField(default=dict, blank=True)
    updated_at = models.DateTimeField(auto_now=True)

    def __str__(self):
        return f"Inventory: {self.host.hostname}"


class HostLifecycle(models.Model):
    """What an operator knows about a host as an asset: bought, covered,
    assigned, and where it stands in its life.

    The agent cannot report any of this, so the row is made by the first save
    and edited by hand from the host's Lifecycle card. The serial is
    deliberately absent: the agent already reports it as
    ``HostInventory.service_tag``, and a second copy is a second truth to keep
    in step. ``warranty_status`` and ``warranty_checked_at`` are filled by the
    vendor lookup (Business), which nothing writes yet.
    """

    objects = SiteScopedManager(path="host__", app="hosts")

    class State(models.TextChoices):
        IN_STOCK = "in_stock", "In Stock"
        DEPLOYED = "deployed", "Deployed"
        RETIRING = "retiring", "Retiring"
        RETIRED = "retired", "Retired"

    class Provider(models.TextChoices):
        MANUAL = "manual", "Entered by hand"
        DELL = "dell", "Dell"
        LENOVO = "lenovo", "Lenovo"
        HP = "hp", "HP"
        APPLE = "apple", "Apple"
        FRAMEWORK = "framework", "Framework"
        MICROSOFT = "microsoft", "Microsoft"
        OTHER = "other", "Other"

    host = models.OneToOneField(Host, on_delete=models.CASCADE, related_name="lifecycle")
    purchase_date = models.DateField(null=True, blank=True)
    warranty_end = models.DateField(null=True, blank=True)
    #: Who the warranty date came from: typed in, or which vendor's lookup
    #: filled it (phase 2).
    warranty_provider = models.CharField(max_length=40, choices=Provider.choices, blank=True)
    assigned_user = models.CharField(max_length=200, blank=True,
                                     help_text="A name or an email address.")
    state = models.CharField(max_length=20, choices=State.choices, default=State.DEPLOYED)
    notes = models.TextField(blank=True)
    warranty_checked_at = models.DateTimeField(null=True, blank=True)
    warranty_status = models.CharField(max_length=20, blank=True)
    updated_at = models.DateTimeField(auto_now=True)

    def __str__(self):
        return f"Lifecycle: {self.host.hostname} ({self.state})"


class DockerContainer(models.Model):
    """One Docker container running on a host, from the agent's snapshot.

    Refreshed wholesale on each checkin that carries a ``docker_containers``
    payload: the host's existing rows are replaced, so this table always
    reflects the latest snapshot rather than history.
    """

    objects = SiteScopedManager(path="host__", app="inventory")

    host = models.ForeignKey(
        Host, on_delete=models.CASCADE, related_name="docker_containers"
    )
    container_id = models.CharField(max_length=64)
    name = models.CharField(max_length=200)
    image = models.CharField(max_length=255, blank=True)
    state = models.CharField(max_length=20, blank=True)  # running, exited, paused, ...
    status = models.CharField(max_length=120, blank=True)  # "Up 3 hours"
    stack = models.CharField(max_length=200, blank=True)  # compose project
    service = models.CharField(max_length=200, blank=True)  # compose service
    cpu_percent = models.FloatField(null=True, blank=True)
    mem_usage_bytes = models.BigIntegerField(null=True, blank=True)
    mem_limit_bytes = models.BigIntegerField(null=True, blank=True)
    mem_percent = models.FloatField(null=True, blank=True)
    ports = models.JSONField(default=list, blank=True)
    # Stack inventory (M11).
    image_id = models.CharField(max_length=80, blank=True)
    #: The image's repo digest (``repo@sha256:…``) — what a rollback pins to.
    image_digest = models.CharField(max_length=300, blank=True)
    restart_policy = models.CharField(max_length=40, blank=True)
    #: compose's own hash of the service config; a change means drift.
    config_hash = models.CharField(max_length=80, blank=True)
    #: [{name, ip, network_id}] — the networks it sits on (14.3; the edges a
    #: topology view draws).
    networks = models.JSONField(default=list, blank=True)
    #: [{type, name, source, destination, rw}] — what it mounts.
    mounts = models.JSONField(default=list, blank=True)
    updated_at = models.DateTimeField(auto_now=True)

    class Meta:
        ordering = ["stack", "name"]
        indexes = [models.Index(fields=["host", "stack"])]

    def __str__(self):
        return f"{self.host.hostname}/{self.name}"


class DockerImage(models.Model):
    """One image on a host, from the check-in (14.3). Replaced wholesale on
    each check-in that carries ``docker_resources``, like DockerContainer."""

    objects = SiteScopedManager(path="host__", app="inventory")

    host = models.ForeignKey(Host, on_delete=models.CASCADE, related_name="docker_images")
    image_id = models.CharField(max_length=80)
    tags = models.JSONField(default=list, blank=True)
    digests = models.JSONField(default=list, blank=True)
    size_bytes = models.BigIntegerField(default=0)
    created = models.DateTimeField(null=True, blank=True)


class HostNetwork(models.Model):
    """The last network snapshot an agent reported (14.4): interface
    addresses, listening sockets, and live connections to other machines.

    The topology page reads it, along with QA-31's topology API. Replaced
    wholesale on each check-in that carries a ``network`` block — one row per
    host, since a topology view wants what is true now, not history.
    """

    objects = SiteScopedManager(path="host__", app="inventory")

    host = models.OneToOneField(Host, on_delete=models.CASCADE, related_name="network")
    #: [{name, up, mac, addrs: [{family, address, prefix}]}]
    interfaces = models.JSONField(default=list, blank=True)
    #: [{proto, address, port, process}] — what accepts traffic here.
    listening = models.JSONField(default=list, blank=True)
    #: [{proto, direction, remote_ip, remote_port, local_port, process, count}]
    connections = models.JSONField(default=list, blank=True)
    #: True when the agent could not read the socket table (needs root on macOS).
    partial = models.BooleanField(default=False)
    collected_at = models.DateTimeField()

    def __str__(self):
        return f"{self.host.hostname} network @ {self.collected_at:%Y-%m-%d %H:%M}"


class DockerVolume(models.Model):
    objects = SiteScopedManager(path="host__", app="inventory")

    host = models.ForeignKey(Host, on_delete=models.CASCADE, related_name="docker_volumes")
    name = models.CharField(max_length=255)
    driver = models.CharField(max_length=64, blank=True)
    mountpoint = models.CharField(max_length=500, blank=True)
    created = models.CharField(max_length=40, blank=True)
    #: The compose project that made it, when one did.
    stack = models.CharField(max_length=200, blank=True)


class DockerNetwork(models.Model):
    objects = SiteScopedManager(path="host__", app="inventory")

    host = models.ForeignKey(Host, on_delete=models.CASCADE, related_name="docker_networks")
    network_id = models.CharField(max_length=64)
    name = models.CharField(max_length=255)
    driver = models.CharField(max_length=64, blank=True)
    scope = models.CharField(max_length=16, blank=True)
    internal = models.BooleanField(default=False)
    subnets = models.JSONField(default=list, blank=True)
    stack = models.CharField(max_length=200, blank=True)


class HostDockerUsage(models.Model):
    """The last ``docker_disk_usage`` reading for a host: totals, and each
    image's and volume's size (the check-in lists carry no volume sizes)."""

    objects = SiteScopedManager(path="host__", app="inventory")

    host = models.OneToOneField(Host, on_delete=models.CASCADE, related_name="docker_usage")
    read_at = models.DateTimeField()
    images_size = models.BigIntegerField(default=0)
    images_reclaimable = models.BigIntegerField(default=0)
    containers_size = models.BigIntegerField(default=0)
    volumes_size = models.BigIntegerField(default=0)
    volumes_reclaimable = models.BigIntegerField(default=0)
    build_cache_size = models.BigIntegerField(default=0)
    build_cache_reclaimable = models.BigIntegerField(default=0)
    build_cache_count = models.PositiveIntegerField(default=0)
    #: {volume name: bytes or null}
    volume_sizes = models.JSONField(default=dict, blank=True)
    #: {image id: containers using it}
    image_containers = models.JSONField(default=dict, blank=True)


class UnmanagedDevice(models.Model):
    """A device on the network that does NOT run a Vigil agent.

    A plain manual registry — routers, switches, printers, NAS boxes, IoT
    gear — so an operator can keep an inventory of everything on the network,
    not just agent-enrolled hosts. Deliberately manual and static: automated
    discovery / SNMP polling is out of scope for Community.
    """

    objects = SiteScopedManager(field="site_id", app="devices")

    class DeviceType(models.TextChoices):
        ROUTER = "router", "Router"
        SWITCH = "switch", "Switch"
        FIREWALL = "firewall", "Firewall"
        ACCESS_POINT = "access_point", "Access Point"
        PRINTER = "printer", "Printer"
        NAS = "nas", "NAS"
        SERVER = "server", "Server"
        WORKSTATION = "workstation", "Workstation"
        CAMERA = "camera", "Camera"
        UPS = "ups", "UPS"
        IOT = "iot", "IoT Device"
        OTHER = "other", "Other"

    id = models.UUIDField(primary_key=True, default=uuid.uuid4, editable=False)
    #: business_sites.Site id as a plain UUID — Free never joins a Business
    #: table (see apps/statuspage/models.py). Null = global, every site sees it.
    site_id = models.UUIDField(null=True, blank=True)
    name = models.CharField(max_length=200)
    device_type = models.CharField(
        max_length=20, choices=DeviceType.choices, default=DeviceType.OTHER,
    )
    ip_address = models.GenericIPAddressField(blank=True, null=True)
    mac_address = models.CharField(max_length=17, blank=True)
    vendor = models.CharField(max_length=120, blank=True)
    location = models.CharField(max_length=160, blank=True)
    serial = models.CharField(max_length=120, blank=True)
    warranty_end = models.DateField(null=True, blank=True)
    owner = models.CharField(max_length=200, blank=True,
                             help_text="A name or an email address.")
    #: Free-form facts as {"Rack": "B4"} — the field Jackil items carry, so a
    #: device shared with Jackil keeps whatever an operator typed on either side.
    extra = models.JSONField(default=dict, blank=True)
    notes = models.TextField(blank=True)
    created_at = models.DateTimeField(auto_now_add=True)
    updated_at = models.DateTimeField(auto_now=True)

    class Meta:
        ordering = ["name"]

    def __str__(self):
        return f"{self.name} ({self.device_type})"


class DeviceCheck(models.Model):
    """A check an agent-less device is polled with (S9).

    The server hands each enabled check to one poller of the device's site
    inside that poller's check-in response, signed (device_checks.py). A null
    ``poller`` means "any poller of the device's site": the server picks the
    lowest-id online poller, so a poller going offline moves its checks.
    """

    # Scoped by the device's own site_id column, through the relation: a path
    # scope would look for a site_assignment, which only host-like rows have.
    objects = SiteScopedManager(field="device__site_id", app="devices")

    class Kind(models.TextChoices):
        ICMP = "icmp", "Ping"
        TCP = "tcp", "TCP port"
        HTTP = "http", "HTTP(S)"
        DNS = "dns", "DNS"
        SNMP = "snmp", "SNMP"
        # Config backup (S9 08, Business): log in with a key, run one command,
        # keep what it printed. The private key is the check's secret.
        SSH = "ssh", "SSH config backup"

    id = models.UUIDField(primary_key=True, default=uuid.uuid4, editable=False)
    device = models.ForeignKey(UnmanagedDevice, on_delete=models.CASCADE,
                               related_name="checks")
    kind = models.CharField(max_length=10, choices=Kind.choices)
    params = models.JSONField(default=dict, blank=True)
    interval_seconds = models.PositiveIntegerField(default=60)
    enabled = models.BooleanField(default=True)
    poller = models.ForeignKey(Host, on_delete=models.SET_NULL, null=True, blank=True,
                               related_name="assigned_checks")
    # Fernet ciphertext (crypto.encrypt_secret) of the SNMP community or passwords, or an SSH
    # check's private key; never in params, never in an API answer.
    secret = models.BinaryField(blank=True, default=b"", editable=False)
    created_at = models.DateTimeField(auto_now_add=True)

    class Meta:
        ordering = ["created_at", "id"]

    def __str__(self):
        return f"{self.kind} check on {self.device_id}"


class CheckResult(models.Model):
    """One result a poller sent for a DeviceCheck. Pruned by the retention job."""

    objects = SiteScopedManager(field="device_check__device__site_id", app="devices")

    id = models.BigAutoField(primary_key=True)
    # Not named "check": that would shadow Model.check(), Django's system-check hook.
    device_check = models.ForeignKey(DeviceCheck, on_delete=models.CASCADE, related_name="results")
    time = models.DateTimeField(db_index=True)
    ok = models.BooleanField()
    latency_ms = models.FloatField(null=True, blank=True)
    detail = models.CharField(max_length=300, blank=True, default="")
    extra = models.JSONField(default=dict, blank=True)

    class Meta:
        ordering = ["-time"]
        indexes = [models.Index(fields=["device_check", "-time"], name="checkresult_check_time")]


class InterfaceSample(models.Model):
    """One interface of one SNMP result (S9 05d): counters as the device reported them.

    Rates are worked out on read, between consecutive samples — a device that
    reboots and resets its counters is then a missing rate rather than a huge
    false one. ``up`` is tri-state: an agent that answers no ifOperStatus does
    not know, which is not the same answer as down.

    ``views.hosts._rate`` owns the way out of these columns — one interface's
    bits per second over an interval — so a rate is never worked out twice and
    the rule for a missing pair lives in that one function.
    """

    objects = SiteScopedManager(field="device_check__device__site_id", app="devices")

    id = models.BigAutoField(primary_key=True)
    device_check = models.ForeignKey(DeviceCheck, on_delete=models.CASCADE,
                                     related_name="interface_samples")
    time = models.DateTimeField()
    if_index = models.PositiveIntegerField()
    name = models.CharField(max_length=100, blank=True, default="")
    up = models.BooleanField(null=True)
    speed_mbps = models.BigIntegerField(null=True)
    in_octets = models.BigIntegerField(null=True)
    out_octets = models.BigIntegerField(null=True)

    class Meta:
        ordering = ["-time"]
        indexes = [models.Index(fields=["device_check", "if_index", "-time"],
                                 name="ifsample_check_index_time")]

    def __str__(self):
        return f"if{self.if_index} of check {self.device_check_id} @ {self.time:%Y-%m-%d %H:%M}"


class DiscoveryScan(models.Model):
    """A network discovery scan one poller is asked to run (S9 06b).

    The server hands the oldest queued or sent scan of a poller to it inside
    that poller's check-in response, signed like the device-check list
    (discovery.py). The answer comes back in a later check-in and becomes
    DiscoveredHost rows. A ``sent`` scan nobody answers fails on its own time-
    out — nothing but a check-in drives this state machine.
    """

    objects = SiteScopedManager(field="site_id", app="devices")

    class State(models.TextChoices):
        QUEUED = "queued", "Queued"
        SENT = "sent", "Sent"
        DONE = "done", "Done"
        FAILED = "failed", "Failed"

    id = models.UUIDField(primary_key=True, default=uuid.uuid4, editable=False)
    poller = models.ForeignKey(Host, on_delete=models.CASCADE, related_name="discovery_scans")
    #: The poller's site when the scan was made (null: global), so a scan and
    #: its results are scoped like a device of that site. A plain UUID for the
    #: same reason UnmanagedDevice.site_id is one: Free never joins a Business
    #: table (see apps/statuspage/models.py).
    site_id = models.UUIDField(null=True, blank=True)
    cidr = models.CharField(max_length=43)
    ports = models.JSONField(default=list)
    # Fernet ciphertext (crypto.encrypt_secret) of the SNMP community; never in an API answer or a log line.
    secret = models.BinaryField(blank=True, default=b"", editable=False)
    requested_by = models.ForeignKey(settings.AUTH_USER_MODEL, null=True, blank=True,
                                     on_delete=models.SET_NULL, related_name="+")
    state = models.CharField(max_length=8, choices=State.choices, default=State.QUEUED)
    created_at = models.DateTimeField(auto_now_add=True)
    sent_at = models.DateTimeField(null=True, blank=True)
    finished_at = models.DateTimeField(null=True, blank=True)
    error = models.CharField(max_length=200, blank=True, default="")
    scanned = models.PositiveIntegerField(default=0)
    truncated = models.BooleanField(default=False)

    class Meta:
        ordering = ["-created_at"]
        indexes = [models.Index(fields=["poller", "state", "created_at"])]

    def __str__(self):
        return f"discovery of {self.cidr} by poller {self.poller_id} ({self.state})"


class DiscoveredHost(models.Model):
    """One host a discovery scan answered with (S9 06b). Rows of a finished scan."""

    objects = SiteScopedManager(field="scan__site_id", app="devices")

    id = models.BigAutoField(primary_key=True)
    scan = models.ForeignKey(DiscoveryScan, on_delete=models.CASCADE, related_name="hosts")
    ip = models.GenericIPAddressField(protocol="IPv4")
    #: How the poller saw it: "ping" for an ICMP reply, "tcp" for a connection.
    alive_by = models.CharField(max_length=4)
    latency_ms = models.FloatField(null=True, blank=True)
    open_ports = models.JSONField(default=list)
    name = models.CharField(max_length=100, blank=True, default="")
    sys_name = models.CharField(max_length=100, blank=True, default="")
    sys_descr = models.CharField(max_length=100, blank=True, default="")

    class Meta:
        ordering = ["scan", "id"]
        constraints = [models.UniqueConstraint(fields=["scan", "ip"],
                                               name="discovered_host_once_per_scan")]

    def __str__(self):
        return f"{self.ip} from scan {self.scan_id}"


class HostFirewall(models.Model):
    """The last firewall snapshot read from a host.

    One row per host, overwritten on each read: current state is the point,
    not history. Changes are already recorded as tasks in the audit trail.

    ``enabled`` is tri-state: on Windows a failed profile read reports
    ``None`` (unknown) rather than ``False`` (disabled) -- collapsing an
    unread state to "disabled" would be a confident wrong answer, which is
    worse than admitting the read failed. ``defaults`` values can likewise be
    the string ``"unknown"`` for the same reason, not just "allow"/"deny".
    ``unparsed`` holds anything a backend could not parse (ufw app-profile
    rules, firewalld port ranges, Windows rules with non-integer ports, or a
    whole-payload read failure) so a firewall view can admit what it did not
    understand rather than silently showing fewer rules than the host has.
    """

    objects = SiteScopedManager(path="host__", app="inventory")

    host = models.OneToOneField(Host, on_delete=models.CASCADE,
                                related_name="firewall")
    tool = models.CharField(max_length=32, blank=True, default="")
    supported = models.BooleanField(default=True)
    enabled = models.BooleanField(null=True, default=None)
    defaults = models.JSONField(default=dict, blank=True)
    profiles = models.JSONField(default=list, blank=True)
    rules = models.JSONField(default=list, blank=True)
    unparsed = models.JSONField(default=list, blank=True)
    fetched_at = models.DateTimeField(auto_now=True)

    def __str__(self) -> str:
        return f"{self.host.hostname} firewall ({self.tool or 'none'})"


class Tag(models.Model):
    """A tag as a row, rather than a string repeated across every model.

    **Canonicalisation is by lowercasing only — never by stripping.** That is
    not an aesthetic choice, it is what makes the migration from string tags
    behaviour-preserving:

      * ``Prod`` / ``prod`` / ``PROD`` already matched each other, because every
        matcher folded case. They become one row and nothing changes.
      * ``prod`` / ``prod `` never matched, because no matcher stripped. They
        stay two rows and nothing changes.

    If two spellings did not match before, they must not start matching now.
    A trailing space therefore makes a genuinely different tag, exactly as it
    does today — visible and odd, which is better than silently merged.
    """

    class Kind(models.TextChoices):
        MANUAL = "manual", "Set by an operator"
        AUTO = "auto", "Derived from inventory"
        AGENT = "agent", "Advertised by the agent"

    #: Namespaces the server owns. An operator may not create or edit a tag in
    #: these, because the next check-in would overwrite it — and because
    #: ``agent:*`` exists so a compromised agent cannot impersonate an
    #: operator-set tag. Mirrors _AUTO_TAG_PREFIXES / _AGENT_TAG_PREFIX in
    #: apps/hosts/views/; keep the two in step.
    RESERVED_PREFIXES = ("os:", "os_family:", "pkg:", "arch:", "agent:")

    name = models.CharField(max_length=120)
    #: ``name.lower()``. Whitespace deliberately preserved — see the class
    #: docstring. Unique, so case variants cannot diverge into two rows.
    key = models.CharField(max_length=120, unique=True, db_index=True)
    kind = models.CharField(max_length=8, choices=Kind.choices, default=Kind.MANUAL)
    description = models.CharField(max_length=255, blank=True, default="")
    created_at = models.DateTimeField(auto_now_add=True)
    #: The site that owns this tag (S1 04h, decisions-06 item 18), or None for
    #: a global tag. Names stay unique across the install (``key``), so the
    #: manager is deliberately not site-scoped: a lookup by name must find a
    #: clash whatever site holds it. Who may see, apply and change a tag is
    #: enforced in the tag views (apps/hosts/views/, tag_visible).
    site_id = models.UUIDField(null=True, blank=True, db_index=True)

    class Meta:
        ordering = ["key"]

    def __str__(self):
        return self.name

    @staticmethod
    def canonical_key(name) -> str:
        """The comparison key for a tag name. Lowercase; whitespace kept."""
        return str(name).lower()

    @classmethod
    def kind_for(cls, name) -> str:
        lowered = str(name).lower()
        if lowered.startswith("agent:"):
            return cls.Kind.AGENT
        if lowered.startswith(("os:", "os_family:", "pkg:", "arch:")):
            return cls.Kind.AUTO
        return cls.Kind.MANUAL

    @classmethod
    def is_reserved(cls, name) -> bool:
        return str(name).lower().startswith(cls.RESERVED_PREFIXES)

    def save(self, *args, **kwargs):
        self.key = self.canonical_key(self.name)
        if not self.kind or self.kind == self.Kind.MANUAL:
            self.kind = self.kind_for(self.name)
        super().save(*args, **kwargs)

    @classmethod
    def get_or_create_by_name(cls, name):
        """Fetch or create the tag for ``name``, matching on the canonical key.

        Returns ``(tag, created)``. Raises ``ValueError`` for a blank name —
        an empty tag matches nothing and is never what the caller meant.
        """
        if not str(name).strip():
            raise ValueError("a tag needs a name")
        key = cls.canonical_key(name)
        existing = cls.objects.filter(key=key).first()
        if existing:
            return existing, False
        return cls.objects.create(name=str(name), kind=cls.kind_for(name)), True


def sync_tag_rows(instance, string_field: str, relation: str) -> bool:
    """Reconcile a row relation with the string list it mirrors.

    Strings stay the write interface — six different places assign
    ``host.tags`` and it would be a losing game to convert them all — so the
    rows are derived here instead, on save. Returns True when something
    changed.

    Cheap when nothing moved: one query for the current set, and no writes.
    That matters because this runs on every check-in for every host.
    """
    names = [str(n) for n in (getattr(instance, string_field, None) or [])
             if str(n).strip()]
    wanted_keys = {Tag.canonical_key(n) for n in names}
    manager = getattr(instance, relation)
    current = {t.key: t for t in manager.all()}
    if wanted_keys == set(current):
        return False

    tags = []
    for name in names:
        key = Tag.canonical_key(name)
        tag = current.get(key) or Tag.objects.filter(key=key).first()
        if tag is None:
            tag = Tag.objects.create(name=name, kind=Tag.kind_for(name))
        tags.append(tag)
    manager.set(tags)
    return True


class TagRowSyncMixin:
    """Keeps a model's row relation in step with its string field on save.

    ``tag_sync_fields`` is a list of ``(string_field, relation)`` pairs.
    """

    tag_sync_fields: list = []

    def save(self, *args, **kwargs):
        super().save(*args, **kwargs)
        for string_field, relation in self.tag_sync_fields:
            sync_tag_rows(self, string_field, relation)


class ContainerStack(models.Model):
    """A compose stack on one host (M11) — found from its containers' labels
    at check-in, or deployed by Vigil.

    ``ownership`` says who is in charge of it: ``managed`` — Vigil holds its
    compose file and deploys it; ``adopted`` — an existing stack Vigil has
    taken over where it stands; ``external`` — merely seen running.
    """

    objects = SiteScopedManager(path="host__", app="stacks")

    class Ownership(models.TextChoices):
        MANAGED = "managed", "Managed by Vigil"
        ADOPTED = "adopted", "Adopted"
        EXTERNAL = "external", "External"

    host = models.ForeignKey(Host, on_delete=models.CASCADE, related_name="container_stacks")
    project = models.CharField(max_length=200)
    config_files = models.JSONField(default=list, blank=True)
    working_dir = models.CharField(max_length=500, blank=True)
    ownership = models.CharField(max_length=10, choices=Ownership.choices,
                                 default=Ownership.EXTERNAL)
    engine = models.CharField(max_length=10, blank=True)
    container_count = models.PositiveIntegerField(default=0)
    running_count = models.PositiveIntegerField(default=0)
    #: Last seen at a check-in; a managed stack keeps its row when stopped.
    seen_at = models.DateTimeField(null=True, blank=True)
    created_at = models.DateTimeField(auto_now_add=True)

    class Meta:
        constraints = [models.UniqueConstraint(fields=("host", "project"),
                                               name="uniq_container_stack")]
        ordering = ("project",)

    def __str__(self):
        return f"{self.project} on {self.host_id}"


class LogTailSession(models.Model):
    """One open log view (M11): the lines an agent streamed while someone
    watched. The agent stops when ``viewer_seen_at`` goes stale or the
    session is closed; nothing here is kept once the view is gone."""

    objects = SiteScopedManager(path="host__")

    #: The viewer is gone when it has not polled for this long.
    VIEWER_TIMEOUT_SECONDS = 15
    #: A tail never outlives this, watched or not.
    MAX_SECONDS = 600
    MAX_LINES = 2000

    id = models.UUIDField(primary_key=True, default=uuid.uuid4, editable=False)
    host = models.ForeignKey(Host, on_delete=models.CASCADE, related_name="log_tails")
    container_name = models.CharField(max_length=200)
    task = models.ForeignKey("tasks.Task", null=True, blank=True, on_delete=models.SET_NULL,
                             related_name="+")
    requested_by = models.ForeignKey(settings.AUTH_USER_MODEL, null=True, on_delete=models.SET_NULL,
                                     related_name="+")
    lines = models.JSONField(default=list, blank=True)   # [[seq, line], …]
    next_seq = models.PositiveIntegerField(default=1)
    closed = models.BooleanField(default=False)
    created_at = models.DateTimeField(auto_now_add=True)
    viewer_seen_at = models.DateTimeField(auto_now_add=True)

    def alive(self, at) -> bool:
        return (not self.closed
                and (at - self.viewer_seen_at).total_seconds() < self.VIEWER_TIMEOUT_SECONDS
                and (at - self.created_at).total_seconds() < self.MAX_SECONDS)


class ContainerImageHistory(models.Model):
    """The image a container ran before an update (M11) — what one-click
    rollback goes back to. Recorded from each completed update_container."""

    objects = SiteScopedManager(path="host__", app="stacks")

    host = models.ForeignKey(Host, on_delete=models.CASCADE, related_name="container_image_history")
    container_name = models.CharField(max_length=200)
    image_ref = models.CharField(max_length=255, blank=True)
    image_id = models.CharField(max_length=80)
    #: repo@sha256:… when the snapshot knew it — a digest survives a prune
    #: of the local image; an id does not.
    image_digest = models.CharField(max_length=300, blank=True)
    recorded_at = models.DateTimeField(auto_now_add=True)

    class Meta:
        ordering = ("-recorded_at", "-id")
        indexes = [models.Index(fields=("host", "container_name"))]


class ContainerRollback(models.Model):
    """A container currently rolled back (M11); cleared by its next update."""

    objects = SiteScopedManager(path="host__", app="stacks")

    host = models.ForeignKey(Host, on_delete=models.CASCADE, related_name="container_rollbacks")
    container_name = models.CharField(max_length=200)
    image = models.CharField(max_length=300)
    created_at = models.DateTimeField(auto_now_add=True)

    class Meta:
        constraints = [models.UniqueConstraint(fields=("host", "container_name"),
                                               name="uniq_container_rollback")]


class HostPin(models.Model):
    """One host one user pinned (GitHub #81). A pin is personal — it says what
    *this* operator watches, nothing about the host — so it needs no site, no
    role, and removing it is not a destructive host change. Deleting the user
    or the host takes the pin with it."""

    user = models.ForeignKey(settings.AUTH_USER_MODEL, on_delete=models.CASCADE,
                             related_name="host_pins")
    host = models.ForeignKey(Host, on_delete=models.CASCADE, related_name="pins")
    created_at = models.DateTimeField(auto_now_add=True)

    class Meta:
        unique_together = [("user", "host")]

    def __str__(self):
        return f"{self.user} pinned {self.host_id}"


class SigningKeyEpoch(models.Model):
    """One switch of the task-signing key (sprint M3 phase 3), kept forever.

    The active key is the newest epoch whose ``effective_at`` has passed; with
    no epoch at all it is ``VIGIL_SIGNING_KEY_SEED``, as before rotation
    existed. A key is identified by its public half, never by which variable
    holds its seed, so an operator can tidy ``.env`` after a switch. A key
    that was ever active is never offered to agents as a next key again.
    Install-wide, like the key itself: no site.
    """

    public_key = models.CharField(max_length=64)
    effective_at = models.DateTimeField()
    created_at = models.DateTimeField(auto_now_add=True)
    note = models.CharField(max_length=200, blank=True, default="")

    class Meta:
        ordering = ["-effective_at", "-id"]

    def __str__(self):
        return f"{self.public_key[:12]}... from {self.effective_at:%Y-%m-%d %H:%M}"


class DangerousActionApproval(models.Model):
    """A request for an irreversible action that a second admin must confirm
    (lock.1b) — today only ``device_wipe``.

    A wipe destroys the machine, so one admin's 2FA is not enough: the request
    stands until *another* admin approves it, and lapses unapproved after
    ``expires_at`` (24 hours from the request). The requester approving their
    own request is refused in the view, never by a constraint here, so the
    refusal can explain itself.
    """

    requester = models.ForeignKey(settings.AUTH_USER_MODEL, on_delete=models.CASCADE,
                                  related_name="dangerous_action_requests")
    approver = models.ForeignKey(settings.AUTH_USER_MODEL, on_delete=models.SET_NULL,
                                 null=True, blank=True, related_name="dangerous_action_approvals")
    host = models.ForeignKey(Host, on_delete=models.CASCADE, related_name="dangerous_approvals")
    action = models.CharField(max_length=50)
    created_at = models.DateTimeField(auto_now_add=True)
    approved_at = models.DateTimeField(null=True, blank=True)
    expires_at = models.DateTimeField()

    class Meta:
        ordering = ["-created_at"]

    def __str__(self):
        return f"{self.action} on {self.host_id} by {self.requester_id}"

    @property
    def pending(self) -> bool:
        """Still waiting on a second admin: approved is over, and a passed
        expiry can never be revived by approving it late."""
        return self.approved_at is None and timezone.now() < self.expires_at


class SecurityRequirement(models.Model):
    """What compliance means for a site's hosts (103.2): the checks
    ``alerts.evaluate_security_requirements`` runs against each reported
    posture. A host violates at most one alert per check (av, encryption,
    admins).

    ``site_id`` references business_sites.Site as a plain UUID — Free never
    joins a Business table (see apps/statuspage/models.py). Null = global:
    it covers every site that has no row of its own; a site's row replaces
    the global one wholesale, it does not extend it.
    """

    id = models.UUIDField(primary_key=True, default=uuid.uuid4, editable=False)
    site_id = models.UUIDField(null=True, blank=True, db_index=True)
    #: AV required on, and its signatures at most *max_signature_age_days*
    #: old. The age belongs to the AV check: with require_av off nothing
    #: about antivirus is demanded.
    require_av = models.BooleanField(default=False)
    max_signature_age_days = models.IntegerField(default=7)
    require_encryption = models.BooleanField(default=False)
    #: None = no cap on local administrators. A host over the cap is one
    #: alert; a host that never counted its admins is not.
    max_local_admins = models.IntegerField(null=True, blank=True)
    enabled = models.BooleanField(default=True)
    created_at = models.DateTimeField(auto_now_add=True)

    class Meta:
        ordering = ["created_at"]

    def __str__(self):
        scope = "global" if self.site_id is None else str(self.site_id)
        return f"security requirement ({scope})"
