"""Recovery-key escrow (esc.1b): sealed disk-encryption keys, one row per protector."""

from __future__ import annotations

from django.conf import settings
from django.db import models
from django.utils.timezone import now

from apps.hosts.crypto import decrypt_secret, encrypt_secret
from apps.hosts.models import Host
from vigil.scoping import SiteScopedManager


class RecoveryKey(models.Model):
    """One recovery key, sealed with the instance key at rest.

    One row per (host, volume, protector). Re-collecting the same protector
    overwrites it; a rotate result replaces the volume's rows outright.
    ``revealed_at``/``revealed_by`` mark keys that were unsealed on screen,
    which is when a rotate is worth offering — the disclosed key is the one
    an attacker may now hold.

    The plaintext has no business existing anywhere else: not in this row's
    column, not in a task result, not in ``__str__``.
    """

    objects = SiteScopedManager(path="host__", app="inventory")

    host = models.ForeignKey(Host, on_delete=models.CASCADE, related_name="recovery_keys")
    volume = models.CharField(max_length=200)
    #: BitLocker's KeyProtectorId, or FileVault's constant "personal".
    protector_id = models.CharField(max_length=200, blank=True)
    sealed_key = models.BinaryField(default=b"")
    collected_at = models.DateTimeField(default=now)
    revealed_at = models.DateTimeField(null=True, blank=True)
    revealed_by = models.ForeignKey(
        settings.AUTH_USER_MODEL, null=True, blank=True,
        on_delete=models.SET_NULL, related_name="+")

    class Meta:
        constraints = [  # noqa: RUF012
            models.UniqueConstraint(fields=["host", "volume", "protector_id"],
                                    name="escrow_key_per_protector"),
        ]
        ordering = ["volume", "protector_id"]  # noqa: RUF012

    def __str__(self) -> str:
        return f"recovery key for {self.volume} on host {self.host_id}"

    def __repr__(self) -> str:
        return (f"<RecoveryKey {self.pk} host={self.host_id} volume={self.volume} "
                f"protector={self.protector_id}>")

    def set_key(self, plaintext: str) -> None:
        self.sealed_key = encrypt_secret(plaintext)

    def get_key(self) -> str:
        return decrypt_secret(bytes(self.sealed_key or b""))
