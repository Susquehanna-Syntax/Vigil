"""Dell warranty lookup, through TechDirect.

Keys come from TechDirect (Services > APIs), and Dell must approve them for
the Warranty API. Two calls: an OAuth2 client-credentials token (a form
post), then ``asset-entitlements`` for the service tag with that token. Each
asset lists its entitlements; the one that runs furthest out wins.
Endpoints checked 2026-12-21 against Dell's community answers and the
integrations that use them (OpenManage Enterprise 3.8 moved to v5).
"""
from __future__ import annotations

from .base import VendorError, WarrantyResult, as_date, http_json, register

TOKEN_URL = "https://apigtwb2c.us.dell.com/auth/oauth/v2/token"
WARRANTY_URL = "https://apigtwb2c.us.dell.com/PROD/sbil/eapi/v5/asset-entitlements"


class DellProvider:
    name = "dell"

    def configured(self) -> bool:
        from apps.instance import config

        return config.is_set("DELL_CLIENT_ID") and config.is_set("DELL_CLIENT_SECRET")

    def lookup(self, serial):
        from apps.instance import config

        token = http_json("POST", TOKEN_URL, data={
            "grant_type": "client_credentials",
            "client_id": config.setting("DELL_CLIENT_ID"),
            "client_secret": config.setting("DELL_CLIENT_SECRET"),
        })
        access = (token or {}).get("access_token") if isinstance(token, dict) else None
        if not access:
            raise VendorError("Dell returned no access token: check the client id and secret")
        payload = http_json("GET", WARRANTY_URL,
                            headers={"Authorization": f"Bearer {access}"},
                            params={"servicetags": serial})
        return self.parse(payload)

    def parse(self, payload) -> WarrantyResult | None:
        """``[{"serviceTag", "invalid", "entitlements": [{"startDate",
        "endDate", "serviceLevelDescription"}]}]``."""
        if not isinstance(payload, list):
            return None
        entitlements = [e for asset in payload
                        if isinstance(asset, dict) and not asset.get("invalid")
                        for e in (asset.get("entitlements") or []) if isinstance(e, dict)]
        dated = [(as_date(e.get("endDate")), e) for e in entitlements]
        dated = [(end, e) for end, e in dated if end is not None]
        if not dated:
            return None
        end, best = max(dated, key=lambda pair: pair[0])
        return WarrantyResult(end=end, start=as_date(best.get("startDate")),
                              service_level=str(best.get("serviceLevelDescription") or ""))


provider = DellProvider()
register(provider)
