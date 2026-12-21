"""Framework warranty lookup. Framework (the modular laptop) exposes no public
warranty-by-serial API — coverage is handled through its own support channel —
so this provider is permanently unconfigured and never queries: a lookup says
``unsupported`` rather than dialing a URL that does not exist. If Framework ever
ships a documented warranty API, give it keys in ``registry.py`` and replace the
body of ``lookup``.
"""
from __future__ import annotations

from .base import Unsupported, WarrantyResult, register


class FrameworkProvider:
    name = "framework"

    def configured(self) -> bool:
        return False  # no keys exist for a vendor we cannot call

    def lookup(self, serial) -> WarrantyResult | None:
        raise Unsupported("Framework has no public warranty API")

    def parse(self, payload) -> WarrantyResult | None:
        return None


provider = FrameworkProvider()
register(provider)
