import uuid

from django.db import models


class AgentBinary(models.Model):
    class Platform(models.TextChoices):
        LINUX_AMD64 = "linux-amd64", "Linux (x86-64)"
        LINUX_ARM64 = "linux-arm64", "Linux (ARM64)"
        WINDOWS_AMD64 = "windows-amd64", "Windows (x86-64)"
        # Unsigned MSI for Group Policy, Intune and SCCM (issue #99).
        # A separate platform, not a second file on windows-amd64: install.ps1
        # consumes the zip, and each row is one artifact with one digest.
        WINDOWS_MSI = "windows-msi", "Windows (MSI)"
        # Kept so rows uploaded before 2026.15 still load; Intel Macs are no
        # longer built or offered (Apple Silicon only).
        DARWIN_AMD64 = "darwin-amd64", "macOS (Intel)"
        DARWIN_ARM64 = "darwin-arm64", "macOS (Apple Silicon)"
        # Unsigned PKG for Jamf, Kandji and other MDMs (issue #99).
        # A separate platform, not a second file on darwin-arm64: the PKG is
        # the one artifact an MDM pushes, and each row is one artifact with
        # one digest, as for windows-msi.
        DARWIN_PKG = "darwin-pkg", "macOS (PKG)"
        FREEBSD_AMD64 = "freebsd-amd64", "FreeBSD (x86-64)"

    id = models.UUIDField(primary_key=True, default=uuid.uuid4, editable=False)
    platform = models.CharField(max_length=30, choices=Platform.choices, unique=True)
    version = models.CharField(max_length=50, blank=True)
    binary = models.FileField(upload_to="agent_binaries/")
    sha256 = models.CharField(max_length=64, blank=True)
    uploaded_at = models.DateTimeField(auto_now_add=True)
    updated_at = models.DateTimeField(auto_now=True)

    class Meta:
        ordering = ["platform"]
        verbose_name = "Agent binary"
        verbose_name_plural = "Agent binaries"

    def __str__(self):
        return f"{self.platform} v{self.version or '?'}"
