"""Microsoft warranty lookup: not available.

Microsoft has no public warranty-by-serial API: Surface coverage is shown
only to a signed-in Microsoft account. So this provider is never configured and never queries: a lookup says
``unsupported`` rather than send keys to an address nobody has verified.
Checked 2026-12-21; if Microsoft publishes a usable API, add its keys in
``apps/instance/registry.py`` and give this module a real ``lookup``.
"""
from __future__ import annotations

from .base import Unsupported, WarrantyResult, register


class MicrosoftProvider:
    name = "microsoft"

    def configured(self) -> bool:
        return False

    def lookup(self, serial) -> WarrantyResult | None:
        raise Unsupported("Microsoft has no public warranty API")

    def parse(self, payload) -> WarrantyResult | None:
        return None


provider = MicrosoftProvider()
register(provider)
