import uuid

from django.conf import settings
from django.db import models

from vigil.scoping import SiteScopedManager


def os_family(os_name: str) -> str:
    """"windows", "macos" or "linux", from the OS string an agent reported.

    It decides which desktop protocol a session speaks: Windows and Linux (via
    xrdp) are RDP, a Mac's built-in Screen Sharing is VNC.
    """
    name = (os_name or "").lower()
    if "windows" in name:
        return "windows"
    if "darwin" in name or "macos" in name or "mac os" in name:
        return "macos"
    return "linux"


class RemoteSession(models.Model):
    """One live session: a browser and an agent, piped together by Vigil.

    The row is the whole authority on state — neither socket decides open or
    closed, only the server does, so a compromised agent cannot mark its own
    session closed to stop the audit.
    """

    objects = SiteScopedManager(path="host__")

    class Kind(models.TextChoices):
        SHELL = "shell", "Shell"
        CONTAINER = "container", "Container shell"
        RDP = "rdp", "Remote desktop"
        # dx.2: a live Docker channel. No terminal and no recording; opened
        # only by the docker socket, never by the session-create endpoint.
        DOCKER = "docker", "Live Docker"
        # logs.3: a live log tail, opened only by its own socket.
        LOGTAIL = "logtail", "Live log"
        # 98.3: a live read-only file browser over the shell's channel.
        FILES = "files", "File browser"

    class State(models.TextChoices):
        PENDING = "pending", "Pending"
        OPEN = "open", "Open"
        CLOSED = "closed", "Closed"
        REFUSED = "refused", "Refused"
        EXPIRED = "expired", "Expired"

    id = models.UUIDField(primary_key=True, default=uuid.uuid4, editable=False)
    host = models.ForeignKey("hosts.Host", on_delete=models.CASCADE,
                             related_name="remote_sessions")
    user = models.ForeignKey(settings.AUTH_USER_MODEL, null=True, blank=True,
                             on_delete=models.SET_NULL, related_name="remote_sessions")
    # Denormalised for the audit trail: a user deleted afterwards must still be
    # attributable in every row that mentions them.
    username = models.CharField(max_length=150)
    kind = models.CharField(max_length=10, choices=Kind.choices)
    container = models.CharField(max_length=128, blank=True, default="")
    state = models.CharField(max_length=10, choices=State.choices, default=State.PENDING)
    #: Per-session randomness, carried in the ticket so no two tickets for the
    #: same session ever look alike.
    nonce = models.CharField(max_length=64)
    client_ip = models.GenericIPAddressField(null=True, blank=True)
    created_at = models.DateTimeField(auto_now_add=True)
    opened_at = models.DateTimeField(null=True, blank=True)
    closed_at = models.DateTimeField(null=True, blank=True)
    #: the live socket's heartbeat; a stale one means nobody is attached
    last_seen = models.DateTimeField(null=True, blank=True)
    close_reason = models.CharField(max_length=120, blank=True, default="")
    #: browser → agent
    bytes_in = models.BigIntegerField(default=0)
    #: agent → browser
    bytes_out = models.BigIntegerField(default=0)
    #: Path under MEDIA_ROOT, Business only (see apps.remote.recording).
    recording = models.CharField(max_length=255, blank=True, default="")

    class Meta:
        ordering = ("-created_at",)

    def __str__(self) -> str:
        return f"{self.kind} {self.host_id} {self.state}"


class RustdeskSession(models.Model):
    """One attended RustDesk session: a one-time id and password, and the end
    user's say-so in between.

    The row is the authority on state just as ``RemoteSession`` is — the agent
    reports what happened, it does not decide it. Only the SHA-256 of the
    password is kept: the plaintext goes out once, to the technician's create
    response and to the agent inside the signed ticket, and exists nowhere else
    on the server.
    """

    objects = SiteScopedManager(path="host__")

    class State(models.TextChoices):
        REQUESTED = "requested", "Requested"
        CONSENT_PENDING = "consent_pending", "Waiting for consent"
        CONSENTED = "consented", "Consented"
        CONNECTED = "connected", "Connected"
        ENDED = "ended", "Ended"
        REFUSED = "refused", "Refused"
        EXPIRED = "expired", "Expired"
        FAILED = "failed", "Failed"

    id = models.UUIDField(primary_key=True, default=uuid.uuid4, editable=False)
    host = models.ForeignKey("hosts.Host", on_delete=models.CASCADE,
                             related_name="rustdesk_sessions")
    requested_by = models.ForeignKey(settings.AUTH_USER_MODEL, null=True, blank=True,
                                     on_delete=models.SET_NULL,
                                     related_name="rustdesk_sessions")
    state = models.CharField(max_length=15, choices=State.choices,
                             default=State.REQUESTED)
    #: The one-time RustDesk id the client is told to answer on: nine digits,
    #: the shape a RustDesk peer id always has.
    session_id = models.CharField(max_length=9)
    password_hash = models.CharField(max_length=64)
    created_at = models.DateTimeField(auto_now_add=True)
    expires_at = models.DateTimeField()
    #: When its agent last reported on it. Empty until the first report.
    seen_at = models.DateTimeField(null=True, blank=True)
    ended_at = models.DateTimeField(null=True, blank=True)
    end_reason = models.CharField(max_length=120, blank=True, default="")

    class Meta:
        ordering = ("-created_at",)

    def __str__(self) -> str:
        return f"rustdesk {self.host_id} {self.state}"

    #: The wake ticket's kind, so ``make_ticket`` reads the same either way.
    kind = "rustdesk"
