"""Apple warranty lookup: not available.

Apple has no public warranty API: coverage is only in GSX, for Apple
authorised service providers. So this provider is never configured and never queries: a lookup says
``unsupported`` rather than send keys to an address nobody has verified.
Checked 2026-12-21; if Apple publishes a usable API, add its keys in
``apps/instance/registry.py`` and give this module a real ``lookup``.
"""
from __future__ import annotations

from .base import Unsupported, WarrantyResult, register


class AppleProvider:
    name = "apple"

    def configured(self) -> bool:
        return False

    def lookup(self, serial) -> WarrantyResult | None:
        raise Unsupported("Apple has no public warranty API")

    def parse(self, payload) -> WarrantyResult | None:
        return None


provider = AppleProvider()
register(provider)
