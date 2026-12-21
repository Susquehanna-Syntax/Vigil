"""HP warranty lookup: not available.

HP Inc.'s warranty API is a batch service: submit a job, poll it, then
fetch the results, with a client id and secret approved by HP. That needs a
job queue of its own, not a single lookup, and HPE servers are not in it. So this provider is never configured and never queries: a lookup says
``unsupported`` rather than send keys to an address nobody has verified.
Checked 2026-12-21; if HP publishes a usable API, add its keys in
``apps/instance/registry.py`` and give this module a real ``lookup``.
"""
from __future__ import annotations

from .base import Unsupported, WarrantyResult, register


class HpProvider:
    name = "hp"

    def configured(self) -> bool:
        return False

    def lookup(self, serial) -> WarrantyResult | None:
        raise Unsupported("HP's warranty API is a batch-job service Vigil does not use yet")

    def parse(self, payload) -> WarrantyResult | None:
        return None


provider = HpProvider()
register(provider)
