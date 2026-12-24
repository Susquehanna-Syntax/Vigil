"""One local admin password per host, chosen by Vigil and changed on a schedule."""

from __future__ import annotations

from django.conf import settings
from django.core.validators import MaxValueValidator, MinValueValidator
from django.db import models

from apps.hosts.crypto import decrypt_secret, encrypt_secret
from apps.hosts.models import Host
from vigil.scoping import SiteScopedManager

#: The account used when a policy names none.
DEFAULT_WINDOWS_ACCOUNT = "Administrator"
DEFAULT_LINUX_ACCOUNT = "vigiladmin"


class LocalAdminPolicy(models.Model):
    """Which hosts, which account, how often. A host follows the first enabled
    policy, by name, whose tag it carries."""

    name = models.CharField(max_length=120, unique=True)
    enabled = models.BooleanField(default=True)
    #: Never blank: a policy for every host has to be a decision, made with a tag.
    tag = models.CharField(max_length=120)
    windows_account = models.CharField(max_length=20, default=DEFAULT_WINDOWS_ACCOUNT)
    linux_account = models.CharField(max_length=32, default=DEFAULT_LINUX_ACCOUNT)
    length = models.PositiveSmallIntegerField(
        default=24, validators=[MinValueValidator(14), MaxValueValidator(64)])
    rotate_days = models.PositiveSmallIntegerField(
        default=30, validators=[MinValueValidator(1), MaxValueValidator(365)])
    create_if_missing = models.BooleanField(default=False)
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
    sealed_password = models.BinaryField()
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
            models.UniqueConstraint(fields=["host"], condition=models.Q(state="current"),
                                    name="localadmin_one_current"),
            models.UniqueConstraint(fields=["host"], condition=models.Q(state="pending"),
                                    name="localadmin_one_pending"),
        ]

    def __str__(self) -> str:
        return f"{self.state} password of {self.account} on host {self.host_id}"

    def set_password(self, plaintext: str) -> None:
        self.sealed_password = encrypt_secret(plaintext)

    def get_password(self) -> str:
        return decrypt_secret(bytes(self.sealed_password))
