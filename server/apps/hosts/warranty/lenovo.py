"""Lenovo warranty lookup.

One GET to ``/v2.5/warranty`` with the serial, and the ClientID Lenovo
issues through an account representative or the Partner Program in a
``ClientID`` header. Coverage items are under ``Warranty``; the one that
runs furthest out wins. Checked 2026-12-21 against the integrations that use
it (ServiceNow's Lenovo spoke, PoshLenovo); Lenovo publishes no public
reference for it.
"""
from __future__ import annotations

from .base import WarrantyResult, as_date, http_json, register

WARRANTY_URL = "https://supportapi.lenovo.com/v2.5/warranty"


class LenovoProvider:
    name = "lenovo"

    def configured(self) -> bool:
        from apps.instance import config

        return config.is_set("LENOVO_WARRANTY_API_KEY")

    def lookup(self, serial):
        from apps.instance import config

        payload = http_json("GET", WARRANTY_URL,
                            headers={"ClientID": config.setting("LENOVO_WARRANTY_API_KEY")},
                            params={"Serial": serial})
        return self.parse(payload)

    def parse(self, payload) -> WarrantyResult | None:
        """``{"Serial", "Warranty": [{"Name", "Start", "End"}]}``."""
        if not isinstance(payload, dict):
            return None
        items = [i for i in (payload.get("Warranty") or []) if isinstance(i, dict)]
        dated = [(as_date(i.get("End")), i) for i in items]
        dated = [(end, i) for end, i in dated if end is not None]
        if not dated:
            return None
        end, best = max(dated, key=lambda pair: pair[0])
        return WarrantyResult(end=end, start=as_date(best.get("Start")),
                              service_level=str(best.get("Name") or ""))


provider = LenovoProvider()
register(provider)
