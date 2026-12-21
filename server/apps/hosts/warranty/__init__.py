"""Vendor warranty lookup: the ``WarrantyProvider`` registry.

Importing this package imports every vendor module, which is what fills
:data:`PROVIDERS` (each module calls ``base.register`` on import). Nothing
here reaches the network; the callers are ``refresh.py`` and the Celery
tasks in ``apps.hosts.tasks``.
"""

from . import apple, dell, framework, hp, lenovo, microsoft  # noqa: F401
from .base import (PROVIDERS, Unsupported, VendorError, WarrantyProvider,
                   WarrantyResult, provider_for_manufacturer)

__all__ = ["PROVIDERS", "Unsupported", "VendorError", "WarrantyProvider",
           "WarrantyResult", "provider_for_manufacturer"]
