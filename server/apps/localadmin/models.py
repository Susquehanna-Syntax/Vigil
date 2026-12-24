"""Local admin passwords, chosen by Vigil and changed on a schedule."""

from __future__ import annotations

from django.conf import settings
from django.core.validators import MaxValueValidator, MinValueValidator
from django.db import models

from apps.hosts.crypto import decrypt_secret, encrypt_secret
from apps.hosts.models import Host
from apps.hosts.targets import Targeted
from vigil.scoping import SiteScopedManager

#: The account used when a policy names none.
DEFAULT_WINDOWS_ACCOUNT = "Administrator"
DEFAULT_LINUX_ACCOUNT = "vigiladmin"


class LocalAdminPolicy(Targeted):
    """Which account, on which machines, how often. When two enabled policies name
    the same account of a machine, the first by name looks after it."""

    name = models.CharField(max_length=120, unique=True)
    enabled = models.BooleanField(default=True)
    #: Blank leaves the machines of that system alone.
    windows_account = models.CharField(max_length=20, blank=True, default=DEFAULT_WINDOWS_ACCOUNT)
    linux_account = models.CharField(max_length=32, blank=True, default=DEFAULT_LINUX_ACCOUNT)
    length = models.PositiveSmallIntegerField(
        default=24, validators=[MinValueValidator(14), MaxValueValidator(64)])
    rotate_days = models.PositiveSmallIntegerField(
        default=30, validators=[MinValueValidator(1), MaxValueValidator(365)])
    create_if_missing = models.BooleanField(default=False)
    #: Replace a password soon after somebody has seen it.
    change_after_reveal = models.BooleanField(default=True)
    #: One password for all its machines, instead of one for each.
    same_everywhere = models.BooleanField(default=False)
    shared_password = models.BinaryField(null=True, blank=True)
    shared_since = models.DateTimeField(null=True, blank=True)
    shared_until = models.DateTimeField(null=True, blank=True)
    #: When the first machine confirmed a password. Until then one machine is tried
    #: at a time, so a wrong account name does not fail on all of them.
    proven_at = models.DateTimeField(null=True, blank=True)
    created_by = models.ForeignKey(settings.AUTH_USER_MODEL, null=True, blank=True,
                                   on_delete=models.SET_NULL, related_name="+")
    created_at = models.DateTimeField(auto_now_add=True)

    class Meta:
        ordering = ("name",)

    def __str__(self) -> str:
        return self.name

    def account_for(self, host) -> str:
        from apps.remote.models import os_family

        return self.windows_account if os_family(host.os) == "windows" else self.linux_account


class LocalAdminSecret(models.Model):
    """One password, sealed with the instance key.

    A password is written here before any host is told it, and is only dropped
    once a later one is known to work. Whatever happens to a task on the way, the
    password that opens the machine is in one of these rows.
    """

    objects = SiteScopedManager(path="host__", app="inventory")

    class State(models.TextChoices):
        PENDING = "pending", "Being set"
        CURRENT = "current", "Current"
        #: Sent to the host, which did not say it worked. It may be in use.
        UNCONFIRMED = "unconfirmed", "Not confirmed"
        #: Replaced. Kept for a machine restored from an older disk image.
        PREVIOUS = "previous", "Previous"

    host = models.ForeignKey(Host, on_delete=models.CASCADE, related_name="local_admin_secrets")
    account = models.CharField(max_length=32)
    policy = models.ForeignKey(LocalAdminPolicy, null=True, blank=True, on_delete=models.SET_NULL,
                               related_name="secrets")
    sealed_password = models.BinaryField()
    #: Other machines were given this same password, maybe on other sites. Kept here,
    #: as the policy may change or go while the password still opens them.
    shared = models.BooleanField(default=False)
    state = models.CharField(max_length=12, choices=State.choices, default=State.PENDING)
    task = models.OneToOneField("tasks.Task", null=True, blank=True, on_delete=models.SET_NULL,
                                related_name="local_admin_secret")
    created_at = models.DateTimeField(auto_now_add=True)
    set_at = models.DateTimeField(null=True, blank=True)
    #: When the password is to be replaced (current ones only).
    rotation_due = models.DateTimeField(null=True, blank=True)
    revealed_at = models.DateTimeField(null=True, blank=True)
    revealed_by = models.ForeignKey(settings.AUTH_USER_MODEL, null=True, blank=True,
                                    on_delete=models.SET_NULL, related_name="+")

    class Meta:
        ordering = ("-created_at", "-pk")
        constraints = [  # noqa: RUF012
            models.UniqueConstraint(fields=["host", "account"], condition=models.Q(state="current"),
                                    name="localadmin_one_current"),
            models.UniqueConstraint(fields=["host", "account"], condition=models.Q(state="pending"),
                                    name="localadmin_one_pending"),
        ]

    def __str__(self) -> str:
        return f"{self.state} password of {self.account} on host {self.host_id}"

    def set_password(self, plaintext: str) -> None:
        self.sealed_password = encrypt_secret(plaintext)

    def get_password(self) -> str:
        return decrypt_secret(bytes(self.sealed_password))
